package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// browser is one device: an admin's browser, which follows redirects, or a
// tablet, which returns the redirect response itself.
type browser struct {
	client *http.Client
	// kiosk is the kiosk's address, which is in the names of the state files
	// with the session cookie and with the setup code.
	kiosk string
	// host is the name under which it opens the kiosk's paths, where that is
	// not the kiosk's first name.
	host string
}

// trust returns a pool that holds only the lab's CA certificate.
func trust() *x509.CertPool {
	pool := x509.NewCertPool()
	want(pool.AppendCertsFromPEM([]byte(readFile(filepath.Join(lab, "pki", "ca.pem")))), "the lab's CA file pki/ca.pem contains no PEM certificate")
	return pool
}

func readFile(path string) string {
	body, err := os.ReadFile(path)
	must(err)
	return string(body)
}

// dialer resolves the lab's host names: the kiosk's two to the kiosk
// address, and the identity provider's to 127.0.0.1.
func dialer(kiosk string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		switch host {
		case kioskHost, tabletHost:
			host = kiosk
		case idpHost:
			host = "127.0.0.1"
		}
		return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, net.JoinHostPort(host, port))
	}
}

func newBrowser(kiosk string, follow bool) *browser {
	jar, err := cookiejar.New(nil)
	must(err)
	client := &http.Client{
		Jar:     jar,
		Timeout: 5 * time.Minute,
		Transport: &http.Transport{
			DialContext:        dialer(kiosk),
			TLSClientConfig:    &tls.Config{RootCAs: trust()},
			ForceAttemptHTTP2:  true,
			DisableCompression: true,
		},
	}
	if !follow {
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	return &browser{client: client, kiosk: kiosk}
}

// acceptAlso keeps the browser working under the lab's name once the kiosk
// serves a certificate from another CA (Let's Encrypt): the chain must lead
// to the lab's CA or to root, and the certificate must name the lab's name or
// name. The session cookie stays the lab name's.
func (b *browser) acceptAlso(root []byte, name string) {
	roots := trust()
	want(roots.AppendCertsFromPEM(root), "the other CA's root certificate cannot be read")
	transport := b.client.Transport.(*http.Transport)
	transport.CloseIdleConnections()
	transport = transport.Clone()
	transport.TLSClientConfig = &tls.Config{
		// The connection is checked below, against both names, in place of
		// the one name the request carries.
		InsecureSkipVerify: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			intermediates := x509.NewCertPool()
			for _, cert := range state.PeerCertificates[1:] {
				intermediates.AddCert(cert)
			}
			var err error
			for _, host := range []string{kioskHost, name} {
				options := x509.VerifyOptions{DNSName: host, Roots: roots, Intermediates: intermediates}
				if _, err = state.PeerCertificates[0].Verify(options); err == nil {
					return nil
				}
			}
			return err
		},
	}
	b.client.Transport = transport
}

// page is a response with its body already read.
type page struct {
	*http.Response
	body string
}

// returned fails the run unless the response has the status, and returns
// it. It is the whole check of a response without a notice: a redirect, an
// answer to the tablet, a page of a single statement.
func (p page) returned(what string, status int) page {
	want(p.StatusCode == status, "%s: status %d, want %d; body: %s", what, p.StatusCode, status, p.body)
	return p
}

// slots matches the layout's two notice slots, which a staff page and the
// sign-in page always have, empty or not: the alert slot, then the status
// slot.
var slots = regexp.MustCompile(`<p class="problem" role="alert">([^<]*)</p>\s*<p class="ok" role="status">([^<]*)</p>`)

// standing matches the notice that an Administrator page keeps while visit
// data is stored only on the server: in the layout's notice area, after any
// alerts, the one notice without a link.
var standing = regexp.MustCompile(`<div class="said">\s*(?:<p class="alert" role="alert">[^<]*</p>\s*)*<p class="notice">[^<]+</p>`)

// shows fails the run unless the page has the status, a notice in the slot
// the status calls for (below 400 the status slot, from 400 the alert slot)
// and nothing in the other, and returns the page. The handler tests pin the
// words of notices, so texts are given only where they say what the lab's
// stand-ins answered, which no handler test knows: the counts of a
// directory sync, the collector's refusal of a TLS connection. The notice
// must contain each.
func (p page) shows(what string, status int, texts ...string) page {
	p.returned(what, status)
	m := slots.FindStringSubmatch(p.body)
	want(m != nil, "%s: the page has no notice slots; body: %s", what, p.body)
	slot, notice, other := "status", m[2], m[1]
	if status >= http.StatusBadRequest {
		slot, notice, other = "alert", m[1], m[2]
	}
	notice = html.UnescapeString(notice)
	ok, wanted := notice != "" && other == "", "a notice in the "+slot+" slot alone"
	for _, text := range texts {
		ok = ok && strings.Contains(notice, text)
		wanted += ` with "` + text + `"`
	}
	want(ok, "%s: want %s; alert slot %q, status slot %q; body: %s", what, wanted, m[1], m[2], p.body)
	return p
}

func (b *browser) do(method, path, contentType string, body io.Reader, header ...string) page {
	p, err := b.try(method, path, contentType, body, header...)
	must(err)
	return p
}

// try sends one request and reads the whole response. It returns the error
// of a request that meets a restart, for the caller to judge.
func (b *browser) try(method, path, contentType string, body io.Reader, header ...string) (page, error) {
	target := path
	if strings.HasPrefix(path, "/") {
		target = "https://" + cmp.Or(b.host, kioskHost) + path
	}
	req, err := http.NewRequest(method, target, body)
	must(err)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return page{}, err
	}
	defer resp.Body.Close()
	text, err := io.ReadAll(resp.Body)
	return page{Response: resp, body: string(text)}, err
}

// enrolled returns a tablet with the cookie of the tablet that the scene
// first enrolled, which is all an enrolled tablet stores.
func enrolled(kiosk string) *browser {
	tablet := newBrowser(kiosk, false)
	name, value, _ := strings.Cut(state("tablet"), "=")
	tablet.client.Jar.SetCookies(&url.URL{Scheme: "https", Host: kioskHost, Path: "/"},
		[]*http.Cookie{{Name: name, Value: value, Path: "/", Secure: true}})
	return tablet
}

// stay returns a copy of the browser, with the same cookies, that does not
// follow redirects.
func (b *browser) stay() *browser {
	client := *b.client
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &browser{client: &client, kiosk: b.kiosk, host: b.host}
}

func (b *browser) get(path string, header ...string) page {
	return b.do(http.MethodGet, path, "", nil, header...)
}

func (b *browser) post(path string, form url.Values, header ...string) page {
	return b.do(http.MethodPost, path, "application/x-www-form-urlencoded", strings.NewReader(form.Encode()), header...)
}

func (b *browser) json(method, path string, body any) page {
	encoded, err := json.Marshal(body)
	must(err)
	return b.do(method, path, "application/json", bytes.NewReader(encoded))
}

// upload posts a multipart form with a file. parts lists field names and
// values in turn, in order. The value of the field "file" is the path of
// the file to upload.
func (b *browser) upload(path string, parts ...string) page {
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	for i := 0; i+1 < len(parts); i += 2 {
		if parts[i] != "file" {
			must(form.WriteField(parts[i], parts[i+1]))
			continue
		}
		part, err := form.CreateFormFile("file", filepath.Base(parts[i+1]))
		must(err)
		_, err = part.Write([]byte(readFile(parts[i+1])))
		must(err)
	}
	must(form.Close())
	return b.do(http.MethodPost, path, form.FormDataContentType(), &body)
}

// health is the response body of the kiosk's status route, /healthz.
type health struct {
	Status  string   `json:"status"`
	Version string   `json:"version"`
	NDA     any      `json:"nda"` // names the published agreement; a check-in repeats it
	Alerts  []string `json:"alerts"`
}

// agreement reports whether an agreement is published. The previous release
// names it by a number, zero for none.
func (h health) agreement() bool {
	return h.NDA != nil && h.NDA != "" && h.NDA != 0.0
}

// ask reads the status route. A kiosk that is restarting does not respond,
// and ask then returns false instead of failing the scene.
func (b *browser) ask() (health, bool) {
	var h health
	p, err := b.try(http.MethodGet, "/healthz", "", nil)
	if err != nil || p.StatusCode != http.StatusOK || json.Unmarshal([]byte(p.body), &h) != nil {
		return health{}, false
	}
	return h, true
}

// calm fails the run unless the status route answers and reports no
// alert. after names the step it follows in the message.
func (b *browser) calm(after string) {
	h, ok := b.ask()
	want(ok && len(h.Alerts) == 0, "status route after %s: %+v, want a response with no alerts", after, h)
}

// eventually polls yes once a second until it returns true. If the timeout
// (patience) passes first, it fails the run with the message said returns.
func eventually(patience time.Duration, yes func() bool, said func() string) {
	for deadline := time.Now().Add(patience); !yes(); time.Sleep(time.Second) {
		if time.Now().After(deadline) {
			fail("%s", said())
		}
	}
}

// until polls the status route until its response satisfies wanted.
func (b *browser) until(patience time.Duration, what string, wanted func(health) bool) health {
	var h, last health
	eventually(patience, func() bool {
		var ok bool
		if h, ok = b.ask(); ok {
			last = h
		}
		return ok && wanted(h)
	}, func() string {
		return fmt.Sprintf("timed out after %s waiting for the status route to report %s; its last response: %+v", patience, what, last)
	})
	return h
}

// The first account that the service creates on a new installation.
const firstAccount = "admin"

// signIn signs the browser in as the first account, or reuses the session
// an earlier scene saved: sign-ins are limited to five per name in ten
// minutes, and the run has more scenes. Sessions are kept per kiosk, since
// the run plays several kiosks at once.
func (b *browser) signIn() {
	at := &url.URL{Scheme: "https", Host: kioskHost, Path: "/"}
	if kept, err := os.ReadFile(filepath.Join(lab, "state", "session-"+b.kiosk)); err == nil {
		b.client.Jar.SetCookies(at, []*http.Cookie{{Name: "__Host-admin", Value: string(kept), Path: "/", Secure: true}})
		if p := b.stay().get("/admin/visits"); p.StatusCode == http.StatusOK {
			return
		}
	}
	b.signInAnew()
	for _, cookie := range b.client.Jar.Cookies(at) {
		if cookie.Name == "__Host-admin" {
			keep("session-"+b.kiosk, cookie.Value)
		}
	}
}

// signInAnew signs in with the name and the lab's admin password. If the
// account does not have that password yet, the browser first does what a user
// must do: it sets it, with the setup code that the run has issued.
func (b *browser) signInAnew() {
	p := b.stay().post("/admin/login", url.Values{"name": {firstAccount}, "password": {state("admin-password")}})
	want(p.StatusCode == http.StatusSeeOther || p.StatusCode == http.StatusUnauthorized, "sign-in as the first account with the lab's admin password: status %d, want 303 or 401; body: %s", p.StatusCode, p.body)
	if p.StatusCode == http.StatusUnauthorized {
		b.claim()
	}
	p = b.get("/admin/visits")
	want(p.StatusCode == http.StatusOK && p.Request.URL.Path == "/admin/visits", "GET /admin/visits after the sign-in ended at %s with status %d, want /admin/visits with 200; body: %s", p.Request.URL, p.StatusCode, p.body)
}

// claim sets the first account's password, the lab's admin password, with the
// setup code that the run has issued on this kiosk, which signs the browser
// in. The code works once; it is kept as the one used, for the search of the
// logs.
func (b *browser) claim() {
	issued, labs := "setup-"+b.kiosk, state("admin-password")
	code := state(issued)
	form := url.Values{"code": {strings.TrimSpace(code)}, "new": {labs}, "again": {labs}}
	b.stay().post("/admin/setup", form).returned("the setup page with the code that root issued", http.StatusSeeOther)
	newBrowser(b.kiosk, true).post("/admin/setup", form).shows("the setup page with a code that was used", http.StatusUnauthorized)
	must(os.Rename(filepath.Join(lab, "state", issued), filepath.Join(lab, "state", "used-"+b.kiosk)))
	say("the first account got its password with a setup code, which works no second time")
}

// signInWithMicrosoft signs a browser in through the identity provider and
// checks that it lands back on the kiosk.
func (b *browser) signInWithMicrosoft() {
	p := b.get("/admin/login/oidc")
	want(p.StatusCode == http.StatusOK && p.Request.URL.Path == "/admin/" && p.Request.URL.Host == kioskHost,
		"sign-in through Microsoft ended at %s with status %d, want /admin/ on the kiosk with 200; body: %s", p.Request.URL, p.StatusCode, p.body)
}

// find returns the submatches of a pattern in a page, HTML-unescaped as a
// browser would show them (for example an escaped + or quote).
func find(body, pattern, what string) []string {
	m := regexp.MustCompile(pattern).FindStringSubmatch(body)
	want(m != nil, "the response body does not contain %s:\n%s", what, body)
	for i := range m {
		m[i] = html.UnescapeString(m[i])
	}
	return m
}

// userRows returns the rows of the Users page's table that show a name.
func userRows(body, name string) []string {
	var rows []string
	for row := range strings.SplitSeq(body, "<tr>") {
		if strings.Contains(row, "<strong>"+name+"</strong>") {
			rows = append(rows, row)
		}
	}
	return rows
}

// head reads the chain head from the Verify page.
func head(body string) (seq int64, hash string) {
	m := find(body, `<dt>Sequence number</dt><dd><code>(\d+)</code></dd>\s*<dt>Hash</dt><dd><code id="head">([0-9a-f]{64})</code>`, "the chain head (sequence number and hash)")
	seq, err := strconv.ParseInt(m[1], 10, 64)
	must(err)
	return seq, m[2]
}

// verified fails the run unless the page is the Verify page's report of a
// record that verifies, and returns the page. The report is part of the
// page, not of the notice slots before it: a success in a status element,
// a failure in an alert element.
func (p page) verified(what string) page {
	p.returned(what, http.StatusOK)
	_, report, _ := strings.Cut(p.body, `<main id="main">`)
	want(strings.Contains(report, `role="status">`) && !strings.Contains(report, `role="alert"`), "%s: the page does not report a successful verification:\n%s", what, p.body)
	return p
}

// verify verifies the record on the Verify page, fails the run unless the
// record verifies, and returns the page.
func (b *browser) verify() page {
	return b.post("/admin/verify", url.Values{}).verified("verifying the record")
}

// keepHead verifies the record, keeps its chain head for the scene that
// restores the record elsewhere, and returns the head's sequence number.
func (b *browser) keepHead() int64 {
	seq, hash := head(b.verify().body)
	keep("head", fmt.Sprintf("%d %s", seq, hash))
	return seq
}

// signInAsHost signs the browser in as the directory's Host.
func (b *browser) signInAsHost() {
	b.post("/admin/login", url.Values{"name": {adHost}, "password": {state("directory-password")}}).returned("sign-in as the directory Host", http.StatusSeeOther)
}

// today returns today's date at the user's first site: the date the
// Expected page proposes for a new entry. The field's earliest date is the
// earliest today of all sites, which is yesterday at a site further east
// in the hours after its midnight.
func (b *browser) today() string {
	return find(b.get("/admin/expected").body, `name="day"[^>]* value="(\d{4}-\d{2}-\d{2})"`, "today's date in the day field of the Expected page")[1]
}

func visitID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// backupForm returns the backup page's form with the given schedule, time
// and destination, and every other field empty or at its default.
func backupForm(schedule, at, destination string) url.Values {
	return url.Values{
		"schedule": {schedule}, "time": {at}, "destination": {destination},
		"ssh_host": {""}, "ssh_port": {"22"}, "ssh_user": {""}, "ssh_folder": {""},
		"smb_server": {""}, "smb_share": {""}, "smb_folder": {""}, "smb_user": {""}, "smb_domain": {""},
	}
}

// backedUp waits for the scheduler to complete a backup to the destination.
// It fails as soon as the page shows a failed backup.
func (b *browser) backedUp(destination string, patience time.Duration) {
	eventually(patience, func() bool {
		p := b.get("/admin/backup")
		want(p.StatusCode == http.StatusOK, "GET /admin/backup: status %d, want 200", p.StatusCode)
		if strings.Contains(p.body, "<dd>Failed: ") {
			fail("the backup page shows a failed backup: %s", find(p.body, `<dd>Failed: ([^<]*)`, "the reason for the failed backup")[1])
		}
		return strings.Contains(p.body, "<dd>Succeeded</dd>") &&
			strings.Contains(strings.ToLower(find(p.body, `<dt>Destination</dt><dd>([^<]*)</dd>`, "the backup destination")[1]), destination)
	}, func() string {
		return fmt.Sprintf("timed out after %s waiting for the backup page to show a successful scheduled backup to %s", patience, destination)
	})
}

// handshake connects to the kiosk with a server name, as a client that
// supports no TLS version newer than max (zero means the newest) and, if
// groups are named, only those key exchange groups, and returns the
// negotiated connection state.
func handshake(kiosk, name string, max uint16, groups ...tls.CurveID) (tls.ConnectionState, error) {
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", net.JoinHostPort(kiosk, "443"),
		&tls.Config{RootCAs: trust(), ServerName: name, MaxVersion: max, CurvePreferences: groups})
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close()
	return conn.ConnectionState(), nil
}

// offer connects to the kiosk with TLS 1.3 and one cipher suite, which Go's
// client cannot be told, and returns whether that worked and what OpenSSL
// said.
func offer(kiosk, suite string) (bool, string) {
	said, err := exec.Command("openssl", "s_client", "-connect", net.JoinHostPort(kiosk, "443"), "-servername", kioskHost,
		"-CAfile", filepath.Join(lab, "pki", "ca.pem"), "-verify_return_error", "-tls1_3", "-ciphersuites", suite, "-brief").CombinedOutput()
	return err == nil, string(said)
}

// overHTTP3 reports whether the kiosk responds over HTTP/3, for which Go's
// library has no client, to one that has only this cipher suite.
func overHTTP3(kiosk, suite string) bool {
	said, _ := exec.Command("curl", "--http3-only", "--silent", "--max-time", "5", "--cacert", filepath.Join(lab, "pki", "ca.pem"),
		"--resolve", kioskHost+":443:"+kiosk, "--tls13-ciphers", suite, "--output", "/dev/null",
		"--write-out", "%{http_version} %{http_code}", "https://"+kioskHost+"/healthz").Output()
	return string(said) == "3 200"
}

// answers reports whether the kiosk responds to a request for the given
// host name or address.
func answers(kiosk, host string) bool {
	_, ok := reach(kiosk, host)
	return ok
}

// altSvc returns the Alt-Svc header of the kiosk's health response, which
// advertises HTTP/3 while it is on.
func altSvc(kiosk string) string {
	header, _ := reach(kiosk, kioskHost)
	return header.Get("Alt-Svc")
}

// spoken requests the health route as a client that offers one HTTP version
// alone, HTTP/2 if second and HTTP/1.1 otherwise, and returns the version of
// the answer, or "" when the kiosk gave none.
func spoken(kiosk string, second bool) string {
	only := new(http.Protocols)
	only.SetHTTP1(!second)
	only.SetHTTP2(second)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		Protocols: only, TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: kioskHost},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, net.JoinHostPort(kiosk, "443"))
		},
	}}
	defer client.CloseIdleConnections()
	resp, err := client.Get("https://" + kioskHost + "/healthz")
	if err != nil {
		return ""
	}
	resp.Body.Close()
	return resp.Proto
}

// reach requests the health route under a host name or address, and returns
// the response's header and whether it was a success. It does not verify
// the certificate, because the tests are about the name and the header. It
// offers HTTP/2 and HTTP/1.1, as a browser does, so it is answered whichever
// of the two the kiosk has.
func reach(kiosk, host string) (http.Header, bool) {
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		ForceAttemptHTTP2: true,
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, ServerName: host},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, net.JoinHostPort(kiosk, "443"))
		},
	}}
	defer client.CloseIdleConnections()
	resp, err := client.Get("https://" + host + "/healthz")
	if err != nil {
		return http.Header{}, false
	}
	resp.Body.Close()
	return resp.Header, resp.StatusCode == http.StatusOK
}

// confirm confirms the change the Web server page waits for, as the
// Administrator's browser does over a connection to the new settings.
func (b *browser) confirm() {
	p := b.get("/admin/web")
	m := regexp.MustCompile(`action="/admin/web/confirm"[^>]*>\s*<input type="hidden" name="serial" value="(\d+)">`).FindStringSubmatch(p.body)
	want(m != nil, "the Web server page does not ask to confirm the change that narrows the settings:\n%s", p.body)
	b.post("/admin/web/confirm", url.Values{"serial": {m[1]}}).shows("confirming the change", http.StatusOK)
	b.applied("/admin/web")
	p = b.get("/admin/web")
	want(!strings.Contains(p.body, `action="/admin/web/confirm"`), "the Web server page still asks to confirm the change after it was confirmed:\n%s", p.body)
}

// applied waits until the root job has processed the change a page just
// requested, and checks that it was applied. The web server restarts in the
// meantime, so a failed request is retried.
func (b *browser) applied(path string) {
	// The root job watches throughout each minute, so the result arrives
	// within seconds. The page marks a change the root job has not answered.
	eventually(30*time.Second, func() bool {
		p, err := b.try(http.MethodGet, path, "", nil)
		if err != nil || p.StatusCode != http.StatusOK || strings.Contains(p.body, `id="answer" data-live`) {
			return false
		}
		// The layout always contains the notice element, even when it is
		// empty, so remove the empty one before checking for a problem.
		said := strings.ReplaceAll(p.body, `<p class="problem" role="alert"></p>`, "")
		want(!strings.Contains(said, `class="problem"`), "the root job reported a problem with the change requested on %s:\n%s", path, p.body)
		return true
	}, func() string {
		return "timed out after 30 seconds waiting for the root job to apply the change requested on " + path
	})
}

// asked makes one request to the kiosk as a client that is no browser: over
// TLS with the given server name, or over port 80 with none, under the given
// Host header and with any other headers, named and valued in turn. It
// follows no redirect and does not verify the certificate, because the tests
// are about what the web server answers. A client names no server for an
// address. A header named twice is sent as two lines. It returns nil when the
// kiosk gave no answer.
func asked(kiosk, name, host, path string, header ...string) *http.Response {
	scheme, port := "https", "443"
	if name == "" {
		scheme, port = "http", "80"
	}
	client := &http.Client{Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: name},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, net.JoinHostPort(kiosk, port))
			},
		}}
	defer client.CloseIdleConnections()
	request, err := http.NewRequest(http.MethodGet, scheme+"://"+host+path, nil)
	must(err)
	for i := 0; i+1 < len(header); i += 2 {
		request.Header.Add(header[i], header[i+1])
	}
	response, err := client.Do(request)
	if err != nil {
		return nil
	}
	response.Body.Close()
	return response
}

package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/agentoranger/belvedere/internal/system"
)

// tabletHost is the second name of the kiosk, which serves the tablet alone
// while the hostnames are separate.
const tabletHost = "tablet.lab.test"

// issuer is a certificate authority of the scene, made for one run and kept
// in memory: its key signs the client certificates that the scene presents.
type issuer struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func (i issuer) pem() string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: i.cert.Raw}))
}

// issue signs a certificate for a new key. A nil parent makes it its own
// issuer.
func issue(parent *issuer, template *x509.Certificate) issuer {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	must(err)
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	must(err)
	template.SerialNumber = serial
	if template.NotBefore.IsZero() {
		template.NotBefore, template.NotAfter = time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour)
	}
	signer, by := crypto.Signer(key), template
	if parent != nil {
		signer, by = parent.key, parent.cert
	}
	der, err := x509.CreateCertificate(rand.Reader, template, by, key.Public(), signer)
	must(err)
	cert, err := x509.ParseCertificate(der)
	must(err)
	return issuer{cert: cert, key: key}
}

// authority makes a CA for client certificates.
func authority(name string) issuer {
	return issue(nil, &x509.Certificate{Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign})
}

// client issues a certificate for a client, with its chain behind it.
func (i issuer) client(name string, usage x509.ExtKeyUsage, from, until time.Time, chain ...issuer) *tls.Certificate {
	leaf := issue(&i, &x509.Certificate{Subject: pkix.Name{CommonName: name}, NotBefore: from, NotAfter: until,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}})
	held := &tls.Certificate{Certificate: [][]byte{leaf.cert.Raw}, PrivateKey: leaf.key}
	for _, link := range chain {
		held.Certificate = append(held.Certificate, link.cert.Raw)
	}
	return held
}

// labAuthority reads the lab's CA, which issued the kiosk's certificate.
func labAuthority() issuer {
	block, _ := pem.Decode([]byte(readFile(filepath.Join(lab, "pki", "ca.pem"))))
	want(block != nil, "the lab's CA file pki/ca.pem contains no PEM certificate")
	cert, err := x509.ParseCertificate(block.Bytes)
	must(err)
	block, _ = pem.Decode([]byte(readFile(filepath.Join(lab, "pki", "ca.key"))))
	want(block != nil, "the lab's CA key pki/ca.key contains no PEM block")
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	must(err)
	signer, ok := key.(crypto.Signer)
	want(ok, "the lab's CA key pki/ca.key is no key that signs")
	return issuer{cert: cert, key: signer}
}

// presenting has the browser present a client certificate from now on, or
// none for nil, on new connections.
func (b *browser) presenting(certificate *tls.Certificate) {
	transport := b.client.Transport.(*http.Transport)
	transport.CloseIdleConnections()
	transport = transport.Clone()
	transport.TLSClientConfig.GetClientCertificate = nil
	if certificate != nil {
		transport.TLSClientConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return certificate, nil }
	}
	b.client.Transport = transport
}

// under returns the browser as it opens another of the kiosk's hostnames,
// with the same cookies, which it sends only to the hostname that set them.
func (b *browser) under(host string) *browser {
	return &browser{client: b.client, kiosk: b.kiosk, host: host}
}

// knock makes one request to a hostname of the kiosk as a client that
// presents the certificate, or none, and returns the response, or nil when
// the kiosk gave no answer: a web server that refuses a client's certificate
// in TLS 1.3 completes the handshake first, and then answers nothing. It does
// not verify the kiosk's certificate. A session cache lets the client try to
// resume an earlier session.
func knock(kiosk, host, path string, certificate *tls.Certificate, sessions tls.ClientSessionCache) *http.Response {
	config := &tls.Config{InsecureSkipVerify: true, ServerName: host, ClientSessionCache: sessions}
	if certificate != nil {
		config.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return certificate, nil }
	}
	client := &http.Client{Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{TLSClientConfig: config, DisableKeepAlives: true,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, net.JoinHostPort(kiosk, "443"))
			}}}
	defer client.CloseIdleConnections()
	response, err := client.Get("https://" + host + path)
	if err != nil {
		return nil
	}
	response.Body.Close()
	return response
}

// clients plays client certificates and separate hostnames on a kiosk with
// the default settings and the lab's certificate, and leaves it so. Every
// certificate authority, certificate and key of the scene is made here, for
// this run, and none is written anywhere but the folder that the scene
// removes.
func clients(admin *browser, kiosk string) {
	dir, err := os.MkdirTemp("", "clients")
	must(err)
	defer os.RemoveAll(dir)
	now := time.Now()
	day := now.Add(24 * time.Hour)
	one, two, foreign := authority("Lab clients 1"), authority("Lab clients 2"), authority("Another authority")
	middle := issue(&one, &x509.Certificate{Subject: pkix.Name{CommonName: "Lab clients 1 issuing"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign})
	good := one.client("operator", x509.ExtKeyUsageClientAuth, now.Add(-time.Hour), day)
	next := two.client("operator", x509.ExtKeyUsageClientAuth, now.Add(-time.Hour), day)
	code := func(host, path string, certificate *tls.Certificate) int {
		if r := knock(kiosk, host, path, certificate, nil); r != nil {
			return r.StatusCode
		}
		return 0
	}
	named := func(a issuer) string {
		p := admin.get("/admin/web")
		for _, row := range strings.Split(p.body, "<legend>Trusted CA Certificate</legend>")[1:] {
			if strings.Contains(row, "<dd>"+a.cert.Subject.CommonName+"</dd>") {
				return find(row, `name="ca_remove" value="([0-9A-F]{64})"`, "the form's name of a trusted CA certificate")[1]
			}
		}
		fail("the Web server page lists no trusted CA certificate %s:\n%s", a.cert.Subject.CommonName, p.body)
		return ""
	}
	save := func(what string, confirmed bool, fields ...string) {
		admin.post("/admin/web", webDefaults(append([]string{"restrict", "on", "strict_sni", "on"}, fields...)...)).shows(what, http.StatusOK)
		admin.applied("/admin/web")
		if confirmed {
			admin.confirm()
		}
		body := admin.get("/admin/web").body
		want(strings.Contains(body, `<dt>Result</dt><dd><span class="pass">`), "the Web server page does not show the settings as verified after %s:\n%s", what, body)
	}
	refuse := func(what string, fields ...string) {
		admin.post("/admin/web", webDefaults(append([]string{"restrict", "on", "strict_sni", "on"}, fields...)...)).shows(what, http.StatusBadRequest)
	}

	// What is no CA certificate is not taken, and nothing is asked of
	// clients without a certificate to verify them against.
	key, err := x509.MarshalPKCS8PrivateKey(one.key)
	must(err)
	refuse("requiring client certificates without a trusted CA certificate", "names", kioskHost, "clients", "required")
	refuse("pasting a client's certificate as a CA certificate", "names", kioskHost, "ca_new", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: good.Certificate[0]})))
	refuse("pasting a private key as a CA certificate", "names", kioskHost, "ca_new", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})))
	refuse("pasting two certificates at once", "names", kioskHost, "ca_new", one.pem()+two.pem())
	refuse("pasting a certificate with text behind it", "names", kioskHost, "ca_new", one.pem()+"more")
	refuse("pasting half a certificate", "names", kioskHost, "ca_new", one.pem()[:200])
	admin.post("/admin/web", webDefaults("names", kioskHost, "clients", "optional", "ca_new", one.pem(), "ca_shared", "new")).
		shows("asking for client certificates without restricted hostnames", http.StatusBadRequest)

	// Optional: a client without a certificate is served as before, one with
	// a certificate is held to the trusted authority.
	save("making client certificates optional", true, "names", kioskHost, "clients", "optional", "ca_new", one.pem(), "ca_shared", "new")
	former := named(one)
	// A tablet enrolled now, under the one hostname, for what follows the
	// separation of the hostnames below.
	p := admin.post("/admin/kiosks", url.Values{"site": {"LAB"}, "label": {"Side door"}})
	earlier := newBrowser(kiosk, false)
	earlier.post("/enroll", url.Values{"code": {find(p.body, `<code class="big">([^<]+)</code>`, "the one-time enrollment code")[1]}}).
		returned("enrolling a tablet under the one hostname", http.StatusSeeOther)
	want(code(kioskHost, "/admin/login", nil) == http.StatusOK && code(kioskHost, "/admin/login", good) == http.StatusOK,
		"optional client certificates: a client without one, or with a trusted one, is not served")
	want(code(kioskHost, "/admin/login", foreign.client("operator", x509.ExtKeyUsageClientAuth, now.Add(-time.Hour), day)) == 0,
		"optional client certificates: a client with a certificate of another authority is served")
	refuse("pasting a CA certificate that is trusted already", "names", kioskHost, "clients", "optional", "ca_shared", former, "ca_new", one.pem())

	// Required: the browser that confirms holds a certificate, and every
	// other kind of client is refused before it can send a request.
	admin.presenting(good)
	save("requiring client certificates", true, "names", kioskHost, "clients", "required", "ca_shared", former)
	for what, certificate := range map[string]*tls.Certificate{
		"no certificate":                              nil,
		"a certificate of another authority":          foreign.client("operator", x509.ExtKeyUsageClientAuth, now.Add(-time.Hour), day),
		"a certificate for a server":                  one.client("operator", x509.ExtKeyUsageServerAuth, now.Add(-time.Hour), day),
		"an expired certificate":                      one.client("operator", x509.ExtKeyUsageClientAuth, now.Add(-48*time.Hour), now.Add(-time.Hour)),
		"a certificate that is not valid yet":         one.client("operator", x509.ExtKeyUsageClientAuth, now.Add(time.Hour), day),
		"a certificate without its issuing authority": middle.client("operator", x509.ExtKeyUsageClientAuth, now.Add(-time.Hour), day),
	} {
		want(code(kioskHost, "/healthz", certificate) == 0, "required client certificates: a client with %s is served", what)
	}
	want(code(kioskHost, "/healthz", good) == http.StatusOK && code(kioskHost, "/healthz", middle.client("operator", x509.ExtKeyUsageClientAuth, now.Add(-time.Hour), day, middle)) == http.StatusOK,
		"required client certificates: a client with a trusted certificate, or with one and its issuing authority, is not served")
	want(code(system.HealthHost, "/healthz", nil) == 0 && code(system.HealthHost, "/admin/login", good) == 0,
		"the name that the kiosk keeps for its own checks answers a client from another address")
	body := admin.get("/admin/web").body
	want(strings.Contains(body, "mode require_and_verify") && strings.Contains(body, "trust_pool inline") && !strings.Contains(body, "PRIVATE KEY"),
		"the configuration on the Web server page does not show the required client certificates, or shows a key:\n%s", body)
	refuse("removing the only trusted CA certificate while client certificates are required", "names", kioskHost, "clients", "required", "ca_remove", former)

	// Rotation: the second authority is trusted beside the first, which no
	// browser needs to confirm. Then the first is removed, with a browser
	// that holds a certificate of the second. A client that keeps what the
	// web server gave it to resume a session with is not served either: the
	// web server gives a client that presented a certificate nothing to
	// resume with, and its restart would end a session all the same.
	save("trusting a second CA certificate", false, "names", kioskHost, "clients", "required", "ca_shared", former, "ca_new", two.pem(), "ca_shared", "new")
	latter := named(two)
	sessions := tls.NewLRUClientSessionCache(4)
	returning := func(certificate *tls.Certificate) int {
		if r := knock(kiosk, kioskHost, "/healthz", certificate, sessions); r != nil {
			return r.StatusCode
		}
		return 0
	}
	once, again := returning(good), returning(good)
	want(once == http.StatusOK && again == http.StatusOK && code(kioskHost, "/healthz", next) == http.StatusOK,
		"during the rotation a certificate of either authority is not served")
	admin.presenting(next)
	save("removing the first CA certificate", true, "names", kioskHost, "clients", "required", "ca_shared", latter, "ca_remove", former)
	want(returning(good) == 0 && returning(nil) == 0 && code(kioskHost, "/healthz", good) == 0 && code(kioskHost, "/healthz", next) == http.StatusOK,
		"after its authority was removed, a returning client with a certificate of the first authority, or with none, is still served, or one of the second is not")
	say("client certificates are optional and then required with a rotation of the trusted authority: only a valid certificate of a trusted authority is served")

	// One certificate for both names, from the lab's CA, which the kiosk
	// needs before its hostnames are separate.
	ca := labAuthority()
	both := issue(&ca, &x509.Certificate{Subject: pkix.Name{CommonName: kioskHost}, DNSNames: []string{kioskHost, tabletHost},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, NotAfter: now.Add(48 * time.Hour), NotBefore: now.Add(-time.Hour)})
	der, err := x509.MarshalPKCS8PrivateKey(both.key)
	must(err)
	must(os.WriteFile(filepath.Join(dir, "both.pem"), []byte(both.pem()+ca.pem()+string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))), 0o600))
	// The lab's certificates come from OpenSSL and this one from Go, which
	// may name its authority's key where the other does not: the kiosk then
	// takes one for another authority's and waits for this browser.
	installed := func() {
		if strings.Contains(admin.get("/admin/web").body, `action="/admin/web/confirm"`) {
			admin.confirm()
		}
	}
	split := []string{"names", kioskHost + "\n" + tabletHost, "split", "on", "admin_names", kioskHost, "kiosk_names", tabletHost,
		"admin_clients", "required", "ca_shared", latter, "ca_admin", latter}
	refuse("separating the hostnames with a certificate for one of them", split...)
	admin.upload("/admin/certificate", "file", filepath.Join(dir, "both.pem")).shows("uploading a certificate for both hostnames", http.StatusOK)
	admin.applied("/admin/certificate")
	installed()
	refuse("separating the hostnames with one assigned to neither audience", "names", kioskHost+"\n"+tabletHost+"\nthird.lab.test", "split", "on", "admin_names", kioskHost, "kiosk_names", tabletHost)
	refuse("separating the hostnames with one assigned to both audiences", "names", kioskHost+"\n"+tabletHost, "split", "on", "admin_names", kioskHost+"\n"+tabletHost, "kiosk_names", tabletHost)
	refuse("separating the hostnames with this browser's assigned to the kiosk", "names", kioskHost+"\n"+tabletHost, "split", "on", "admin_names", tabletHost, "kiosk_names", kioskHost)

	// Separate: the staff pages under one name, with a certificate, and the
	// kiosk under the other, without one. Neither name serves the other's
	// paths, however the path is written or the connection was made.
	save("separating the hostnames", true, split...)
	for path, status := range map[string]int{
		"/": http.StatusOK, "/healthz": http.StatusOK, "/static/none.css": http.StatusNotFound, "/api/visits/open": http.StatusUnauthorized,
		"/admin/login": http.StatusNotFound, "/admin": http.StatusNotFound, "/Admin/login": http.StatusNotFound,
		"/api/%2e%2e/admin/login": http.StatusNotFound, "/unknown": http.StatusNotFound,
	} {
		want(code(tabletHost, path, nil) == status, "GET %s under the kiosk's hostname: status %d, want %d", path, code(tabletHost, path, nil), status)
	}
	for path, status := range map[string]int{
		"/admin/login": http.StatusOK, "/healthz": http.StatusOK, "/": http.StatusFound,
		"/enroll": http.StatusNotFound, "/enroll/key": http.StatusNotFound, "/api/visits/open": http.StatusNotFound, "/API/visits/open": http.StatusNotFound,
		"/admin/%2E%2E/enroll": http.StatusNotFound,
	} {
		want(code(kioskHost, path, next) == status, "GET %s under the staff pages' hostname: status %d, want %d", path, code(kioskHost, path, next), status)
	}
	want(code(kioskHost, "/admin/login", nil) == 0 && code(kioskHost, "/admin/login", good) == 0 && code("other.lab.test", "/healthz", next) == 0,
		"the staff pages' hostname serves a client without a trusted certificate, or the kiosk serves a name that is not listed")
	// A connection made for the kiosk's name carries no request for the
	// staff pages' name, on its first request over HTTP/1.1 or on a later one
	// over HTTP/2.
	misdirected := func(force bool) int {
		transport := &http.Transport{ForceAttemptHTTP2: force, TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: tabletHost},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, net.JoinHostPort(kiosk, "443"))
			}}
		defer transport.CloseIdleConnections()
		client := &http.Client{Timeout: 10 * time.Second, Transport: transport}
		opened, err := client.Get("https://" + tabletHost + "/healthz")
		must(err)
		opened.Body.Close()
		want(opened.StatusCode == http.StatusOK && (opened.ProtoMajor == 2) == force, "GET /healthz under the kiosk's hostname: status %d over %s", opened.StatusCode, opened.Proto)
		request, err := http.NewRequest(http.MethodGet, "https://"+tabletHost+"/admin/login", nil)
		must(err)
		request.Host = kioskHost
		response, err := client.Do(request)
		must(err)
		response.Body.Close()
		return response.StatusCode
	}
	want(misdirected(false) == http.StatusMisdirectedRequest && misdirected(true) == http.StatusMisdirectedRequest,
		"a connection made for the kiosk's hostname carried a request for the staff pages' hostname")

	// A tablet is enrolled under the kiosk's hostname, which the page names,
	// and the staff's session stays with the hostname it was made under.
	p = admin.post("/admin/kiosks", url.Values{"site": {"LAB"}, "label": {"Back door"}})
	want(strings.Contains(p.body, "https://"+tabletHost), "the Kiosks page does not name the kiosk's hostname for the enrollment:\n%s", p.body)
	tablet := newBrowser(kiosk, false).under(tabletHost)
	p = tablet.post("/enroll", url.Values{"code": {find(p.body, `<code class="big">([^<]+)</code>`, "the one-time enrollment code")[1]}})
	want(p.StatusCode == http.StatusSeeOther && p.Header.Get("Location") == "/", "enrolling a tablet under the kiosk's hostname: status %d, Location %q, want 303 to /", p.StatusCode, p.Header.Get("Location"))
	tablet.get("/api/visits/open").returned("GET /api/visits/open from the tablet enrolled under the kiosk's hostname", http.StatusOK)
	// The tablet enrolled under the one hostname keeps its cookie for that
	// name, which serves the kiosk no longer: it is enrolled again.
	earlier.under(tabletHost).get("/api/visits/open").returned("GET /api/visits/open under the kiosk's hostname from a tablet enrolled under the other", http.StatusUnauthorized)
	admin.get("/admin/visits").returned("a staff page with the session from before the hostnames were separate", http.StatusOK)
	admin.upload("/admin/certificate", "file", filepath.Join(lab, "state", "long.pem")).
		shows("uploading a certificate for one of the separate hostnames", http.StatusBadRequest)
	say("the staff pages and the kiosk answer under hostnames of their own: neither serves the other's paths, a connection for one carries no request for the other, " +
		"a tablet enrolls under the kiosk's hostname, and the staff's session stays with its own")

	// Back to the defaults and to the lab's certificate for the one name.
	admin.post("/admin/web", url.Values{"defaults": {"1"}}).shows("restoring the defaults of the Web server page", http.StatusOK)
	admin.applied("/admin/web")
	admin.presenting(nil)
	admin.upload("/admin/certificate", "file", filepath.Join(lab, "state", "long.pem")).shows("uploading the certificate for the one hostname again", http.StatusOK)
	admin.applied("/admin/certificate")
	installed()
	want(code(kioskHost, "/admin/login", nil) == http.StatusOK && code(tabletHost, "/admin/login", nil) == http.StatusOK,
		"after the defaults were restored, a hostname does not serve the staff pages without a certificate")
}

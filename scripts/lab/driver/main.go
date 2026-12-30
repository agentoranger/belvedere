// Command driver simulates everything around the kiosk in the lab's
// end-to-end run. It runs in the builder and is never part of a release.
//
//	driver idp                          the stand-in for Entra ID, until stopped
//	driver directory                    the stand-in for Active Directory, until stopped
//	driver mail                         the stand-in for an SMTP server, until stopped
//	driver repository                   the repository and the module proxies over HTTP, open to anyone, until stopped
//	driver module FROM BASE TO VERSION [NAME CONTENT]
//	                                    a module's release BASE in the proxy folder FROM, as the
//	                                    release VERSION in the proxy folder TO, with one more file
//	driver syslog                       the stand-in for a syslog collector, until stopped
//	driver play SCENE KIOSK [ARGUMENT ...]  an admin's browser and a lobby tablet
//
// KIOSK is the address of the kiosk container. The driver connects to it
// under the host name in its certificate, and trusts only the lab's CA. A
// scene that finds a problem prints it and exits with status 1.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"html"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // the builder may have no time zone database

	"github.com/agentoranger/belvedere/internal/oidctest"
	"github.com/agentoranger/belvedere/internal/syslogtest"
	"github.com/agentoranger/belvedere/internal/system"
)

// The lab's fixed names. scripts/lab/e2e-builder.sh creates the paths and
// hosts they refer to.
const (
	lab       = "/srv/e2e"
	kioskHost = "visitor.lab.test"
	idpHost   = "idp.lab.test"
	idpPort   = "8443"
	// repositoryPort serves the repository without a deploy key.
	repositoryPort = "8080"
	adServer       = "ad.lab.test"
	zone           = "America/New_York"

	guest = "Ada Lovelace"
	// A guest a Host registers in advance.
	expectedGuest = "Margaret Hamilton"
	ndaText       = "The lab's agreement: what a guest sees here stays here."
)

func main() {
	switch {
	case len(os.Args) == 2 && os.Args[1] == "idp":
		idp()
	case len(os.Args) == 2 && os.Args[1] == "repository":
		repository()
	case len(os.Args) == 2 && os.Args[1] == "directory":
		directory()
	case len(os.Args) == 2 && os.Args[1] == "mail":
		mailServer()
	case len(os.Args) == 2 && os.Args[1] == "syslog":
		collector()
	case (len(os.Args) == 6 || len(os.Args) == 8) && os.Args[1] == "module":
		module(os.Args[2], os.Args[3], os.Args[4], os.Args[5], os.Args[6:])
	case len(os.Args) >= 4 && os.Args[1] == "play":
		play(os.Args[2], os.Args[3], os.Args[4:])
	default:
		fail("usage: driver idp | driver directory | driver mail | driver repository | driver syslog | driver module FROM BASE TO VERSION [NAME CONTENT] | driver play SCENE KIOSK [ARGUMENT ...]")
	}
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "driver: "+format+"\n", args...)
	os.Exit(1)
}

func must(err error) {
	if err != nil {
		fail("%v", err)
	}
}

func want(ok bool, format string, args ...any) {
	if !ok {
		fail(format, args...)
	}
}

func say(format string, args ...any) {
	fmt.Printf("driver: "+format+"\n", args...)
}

// state reads a file that the run keeps between scenes, and keep writes
// one.
func state(name string) string {
	body, err := os.ReadFile(filepath.Join(lab, "state", name))
	must(err)
	return string(body)
}

func keep(name, body string) {
	must(os.WriteFile(filepath.Join(lab, "state", name), []byte(body), 0o600))
}

// forwarded turns on log forwarding over TLS to a collector with a private
// CA, which refuses the kiosk until its client certificate is imported, and
// checks the forwarded lines of the save and of the next action, a test
// message, and the Service Log page's search.
func forwarded(admin *browser) {
	admin.signIn()
	admin.post("/admin/auditing", url.Values{"syslog_way": {"tls"}, "syslog_host": {syslogHost}, "syslog_ca": {state("syslog-ca.pem")}}).
		shows("turning on log forwarding on the Auditing page", http.StatusOK)
	admin.post("/admin/auditing/test", nil).
		shows("a test message without the client certificate that the collector requires", http.StatusBadGateway, "the syslog server refused the TLS connection")
	admin.upload("/admin/auditing/certificate", "file", filepath.Join(lab, "pki", "sender.pem"), "file", filepath.Join(lab, "pki", "sender.key")).
		shows("importing the client certificate on the Auditing page", http.StatusOK)
	admin.post("/admin/auditing/test", nil).shows("a test message with the client certificate", http.StatusOK)
	logged(`"msg":"test message"`)
	// The line of the save itself, which waited for the certificate.
	line := logged(savedForwarding)
	want(line.Host == kioskHost && line.App == "belvedere" && line.Secure && line.Priority == 134 && strings.HasPrefix(line.Text, `{"time":"`),
		"the forwarded log line for the Auditing save is %+v, want the kiosk's host name, app belvedere, TLS, priority 134 and a text that starts with {\"time\":\"", line)
	admin.connection(`<span class="pass">Connected</span>`)
	admin.verify()
	logged("/admin/verify")

	// The page's download is the lines of its search as the kiosk wrote them.
	admin.get("/admin/log?q=syslog%3Dtls").returned("the Service Log page's search for syslog=tls", http.StatusOK)
	p := admin.get("/admin/log/download?q=syslog%3Dtls")
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, savedForwarding), "the download of the service log's lines with syslog=tls: status %d, want 200 and the line of the Auditing save:\n%s", p.StatusCode, p.body)
	say("the kiosk forwarded its log over TLS to a syslog collector that requires a client certificate, one message per log line, with the kiosk's host name")
}

// savedForwarding is in the log line of the save that turned log forwarding
// on, the first line that the collector is owed.
const savedForwarding = `"auditing":"save","syslog":"tls"`

// connection waits until the Auditing page shows log forwarding's connection
// in a state, and returns the page.
func (b *browser) connection(shown string) page {
	var p page
	eventually(time.Minute, func() bool {
		p = b.get("/admin/auditing")
		return strings.Contains(p.body, "<dt>Connection</dt><dd>"+shown)
	}, func() string {
		return "the Auditing page did not show the connection as " + shown + " within 1 minute:\n" + p.body
	})
	return p
}

// caughtUp checks, once the collector can be reached again, that it has
// every line of the log since forwarding was turned on, unchanged and in
// order, and turns forwarding off. The log is the download of the Service
// Log page with every level.
func caughtUp(admin *browser) {
	admin.signIn()
	admin.connection(`<span class="pass">Connected</span>`)
	p := admin.get("/admin/log/download?from=&to=&level=DEBUG&q=")
	want(p.StatusCode == http.StatusOK && strings.Contains(p.Header.Get("Content-Disposition"), "attachment"), "the download of the service log: status %d, want 200 and an attachment", p.StatusCode)
	keep("download.log", p.body)
	log := strings.Split(strings.TrimSuffix(p.body, "\n"), "\n")
	first := slices.IndexFunc(log, func(line string) bool { return strings.Contains(line, savedForwarding) })
	want(first >= 0, "the download of the service log does not hold the line of the save that turned forwarding on:\n%s", p.body)
	owed := log[first:]
	logged(owed[len(owed)-1])

	// A line whose connection ended soon after it is sent again, so only the
	// first of equal ones counts. The test message is not in the log.
	seen := map[string]bool{}
	var got []string
	for _, line := range recorded[syslogtest.Line](syslogSink) {
		if !seen[line.Text] && !strings.Contains(line.Text, `"msg":"test message"`) {
			got = append(got, line.Text)
		}
		seen[line.Text] = true
	}
	for i, line := range owed {
		want(i < len(got) && got[i] == line, "line %d of the %d that the collector is owed is not the one it has there: %s", i+1, len(owed), line)
	}

	admin.post("/admin/auditing", url.Values{"syslog_host": {syslogHost}}).shows("turning off log forwarding on the Auditing page", http.StatusOK)
	admin.calm("log forwarding was turned off")
	say("the collector has all %d lines that the kiosk logged since forwarding was turned on, unchanged and in order", len(owed))
}

func play(scene, kiosk string, args []string) {
	admin := newBrowser(kiosk, true)
	tablet := newBrowser(kiosk, false)
	argument := ""
	if len(args) > 0 {
		argument = args[0]
	}
	switch scene {
	case "health":
		// health KIOSK VERSION ALERTS: waits until the kiosk reports a
		// release of that tag with exactly those alerts ("none" for none).
		want(len(args) == 2, "usage: driver play health KIOSK VERSION ALERTS")
		alerts := []string{}
		if args[1] != "none" {
			alerts = strings.Split(args[1], ",")
		}
		h := admin.until(3*time.Minute, "a version of release "+argument+" with exactly these alerts: "+args[1], func(h health) bool {
			return strings.HasPrefix(h.Version, argument+"-") && slices.Equal(h.Alerts, alerts)
		})
		say("the status route reports version %s, alerts %v", h.Version, h.Alerts)
	case "setup":
		// The first sign-in after the update from the previous release: a
		// wrong password is refused.
		admin.stay().post("/admin/login", url.Values{"name": {firstAccount}, "password": {"not the password"}}).shows("sign-in as the first account with a wrong password", http.StatusUnauthorized)
		admin.signIn()
		admin.get("/admin/account").returned("the account page of the first account", http.StatusOK)
		admin.until(time.Minute, "no default_password alert", func(h health) bool { return !slices.Contains(h.Alerts, "default_password") })
	case "updates-off":
		// No scheduled run may begin during this kiosk's scenes: its story
		// starts the update runs that it needs.
		admin.signIn()
		admin.post("/admin/updates", url.Values{"hour": {"2"}, "delay": {"30"}, "day": {"mon"}}).shows("turning off automatic updates", http.StatusOK)
		say("automatic updates are turned off on this kiosk")
	case "web":
		webServer(admin, kiosk)
	case "fips":
		// fips KIOSK required|held|off: turns FIPS 140-3 mode on or off on the
		// Web Server page, or finds that it held.
		fips(admin, kiosk, argument)
	case "ipv6-only":
		ipv6Only(admin, kiosk)
	case "lapsed":
		lapsed(admin, kiosk)
	case "acme":
		// acme KIOSK TARGET: Let's Encrypt with DNS-01 through the name
		// server at that address.
		letsEncrypt(admin, kiosk, argument)
	case "acme-http":
		letsEncryptHTTP(admin)
	case "update":
		// update KIOSK VERSION: an update started from the Updates page.
		updates(admin, argument)
	case "sources":
		sources(admin, kiosk)
	case "first":
		first(admin, tablet, kiosk, argument)
	case "delivered":
		delivered(admin, kiosk)
	case "forwarded":
		forwarded(admin)
	case "cut-off":
		// The service was restarted while the collector's name leads to a port
		// that nothing listens on.
		admin.signIn()
		p := admin.connection(`<span class="fail">Not connected</span>`)
		want(strings.Contains(p.body, "Last error: the syslog server did not respond."), "the Auditing page does not say why the collector cannot be reached:\n%s", p.body)
		waiting := find(p.body, `<dt>Lines queued</dt><dd>([0-9,]+), since `, "the number of lines waiting for the collector")[1]
		say("%s lines wait in the log while the collector cannot be reached", waiting)
	case "caught-up":
		caughtUp(admin)
	case "log-days":
		// log-days KIOSK DAYS: sets the log retention period, and leaves the
		// other settings as the seed gave them.
		admin.signIn()
		admin.post("/admin/settings", url.Values{"address": {"https://" + kioskHost}, "retention": {"365"}, "log_days": {argument}}).
			shows("setting the log retention period on the Settings page", http.StatusOK)
	case "ssh":
		// The public key is on the target by now, so the first backup comes
		// within a minute. The smb scene checks the notice that visit data is
		// stored only here: the visitor log of the notifications scene, which
		// runs beside this one, also clears it.
		admin.signIn()
		form := backupForm("daily", "00:00", "ssh")
		form.Set("ssh_host", argument)
		form.Set("ssh_user", "backup")
		form.Set("ssh_folder", "backups")
		admin.post("/admin/backup", form).shows("saving a daily backup schedule with the SSH destination", http.StatusOK)
		admin.backedUp("ssh", 100*time.Second)
		keep("ssh-backup", time.Now().Format(time.RFC3339Nano))
		p := admin.get("/admin/backup")
		want(strings.Contains(p.body, "<code>"+argument+" ") && strings.Contains(p.body, " SHA256:"), "the backup page does not show the SSH host key of the backup target:\n%s", p.body)
		say("a scheduled backup was written to %s over SSH", argument)
	case "smb":
		// The visitor log and log forwarding are off again, so only the SSH
		// destination can have cleared the notice.
		admin.signIn()
		p := admin.get("/admin/backup")
		want(!standing.MatchString(p.body), "the backup page still shows the notice that visit data is stored only on this server, although a destination is set:\n%s", p.body)
		// Schedule the minute in progress in the site's zone, so the
		// scheduler starts the backup at its next cycle; or the next minute,
		// if the SSH backup ran in this one, since a daily time is due only
		// when the last backup came before it.
		site, err := time.LoadLocation(zone)
		must(err)
		before, err := time.Parse(time.RFC3339Nano, state("ssh-backup"))
		must(err)
		at := time.Now().In(site).Truncate(time.Minute)
		if !at.After(before) {
			at = at.Add(time.Minute)
		}
		form := backupForm("daily", at.Format("15:04"), "smb")
		form.Set("smb_server", argument)
		form.Set("smb_share", "kiosk")
		form.Set("smb_folder", "from-kiosk")
		form.Set("smb_user", "backup")
		form.Set("smb_password", state("smb-password"))
		p = admin.post("/admin/backup", form).shows("saving a daily backup schedule with the SMB destination", http.StatusOK)
		want(!strings.Contains(p.body, state("smb-password")), "the response to saving the backup settings contains the SMB password")
		admin.backedUp("smb", 4*time.Minute)
		h := admin.until(90*time.Second, "no alerts", func(h health) bool { return len(h.Alerts) == 0 })
		say("a backup scheduled for %s was written to %s over SMB; alerts %v", at.Format("15:04"), argument, h.Alerts)
	case "download":
		admin.signIn()
		p := admin.get("/admin/backup/download")
		want(p.StatusCode == http.StatusOK && strings.HasPrefix(p.body, "SQLite format 3\x00"),
			"backup download: status %d and %d bytes, want 200 and a body that starts with the SQLite file header", p.StatusCode, len(p.body))
		want(strings.Contains(p.Header.Get("Content-Disposition"), "attachment"), "backup download: the Content-Disposition header does not contain \"attachment\"")
		say("the backup download is a SQLite database of %d bytes", len(p.body))
	case "restore":
		restore(admin, kiosk, argument)
	case "replaced":
		// The safety copy of the reset was put in place by hand: the record
		// and the visit from before the reset are back.
		admin.until(time.Minute, "the agreement from before the reset", health.agreement)
		admin.signIn()
		p := admin.get("/admin/visits/" + state("visit"))
		want(p.StatusCode == http.StatusOK && strings.Contains(p.body, guest), "the page of the first kiosk's visit after the reset was undone by hand: want status 200 and the guest's name in the body")
		say("the safety copy of the reset, put in place with the operator's guide's commands, brought back the record and the first kiosk's visit")
	case "recovered":
		// Root has issued a setup code on a kiosk in use: until it is used
		// nothing changes, and then the earlier session ends.
		admin.signIn()
		newBrowser(kiosk, true).claim()
		p := admin.stay().get("/admin/visits")
		want(p.StatusCode == http.StatusSeeOther, "GET /admin/visits with a session from before the setup code was used: status %d, want 303 (the session has ended)", p.StatusCode)
		admin = newBrowser(kiosk, true)
		admin.signIn()
		p = admin.get("/admin/visits/" + state("visit"))
		want(p.StatusCode == http.StatusOK && strings.Contains(p.body, guest), "the page of the first kiosk's visit after the recovery of the first account: want status 200 and the guest's name in the body")
		say("a setup code on a kiosk in use signed the first account in and ended its earlier session, and the record is as it was")
	case "reset":
		admin.signIn()
		labs := state("admin-password")
		form := url.Values{"confirm": {"not-the-name"}, "new": {labs}, "again": {labs}}
		p := admin.post("/admin/backup/reset", form)
		want(p.StatusCode != http.StatusAccepted, "a reset confirmed with the wrong host name returned 202 Accepted")
		form.Set("confirm", kioskHost)
		admin.post("/admin/backup/reset", form).returned("reset confirmed with the kiosk's host name", http.StatusAccepted)
		admin.until(time.Minute, "an empty record, without an agreement", func(h health) bool { return !h.agreement() })
		admin.signIn()
		seq, _ := head(admin.verify().body)
		want(seq == 1, "after the reset the chain head is at sequence number %d, want 1 (only the reset event)", seq)
		say("after the reset the record contains one event, and the first account signed in with the password from the reset's form")
	default:
		fail("unknown scene %s", scene)
	}
}

// first plays a day at a new installation: the transport, setup, a guest
// checking in and out, and the visit's record. It chooses SSH for backups so
// that the page shows the public key to install on the target.
func first(admin, tablet *browser, kiosk, target string) {
	h := admin.until(time.Minute, "the status \"ok\"", func(h health) bool { return h.Status == "ok" })

	// The transport: HTTP/2 over TLS 1.3 only, the security headers on
	// responses that Caddy proxies, compression by Caddy, and port 80 only
	// redirects.
	p := admin.get("/")
	// The version stays 0 when the response did not come over TLS.
	var version uint16
	if p.TLS != nil {
		version = p.TLS.Version
	}
	want(p.ProtoMajor == 2 && version == tls.VersionTLS13, "GET /: protocol %s, TLS version %x (0 without TLS), want HTTP/2 over TLS 1.3 (304)", p.Proto, version)
	for _, name := range []string{"Strict-Transport-Security", "Content-Security-Policy", "X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy"} {
		want(p.Header.Get(name) != "", "the response to GET / has no %s header", name)
	}
	_, err := handshake(kiosk, kioskHost, tls.VersionTLS12)
	want(err != nil, "the kiosk completed a TLS 1.2 handshake, want a refusal (TLS 1.3 only)")
	for _, encoding := range []string{"zstd", "gzip"} {
		p = admin.get("/static/"+h.Version+"/kiosk.js", "Accept-Encoding", encoding)
		want(p.StatusCode == http.StatusOK && p.Header.Get("Content-Encoding") == encoding,
			"kiosk.js requested with Accept-Encoding %s: Content-Encoding %q, status %d, want the requested encoding and 200", encoding, p.Header.Get("Content-Encoding"), p.StatusCode)
		want(strings.Contains(p.Header.Get("Cache-Control"), "immutable"), "the Cache-Control header of kiosk.js does not contain \"immutable\"")
	}
	plain := &http.Client{
		Transport:     &http.Transport{DialContext: dialer(kiosk)},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       10 * time.Second,
	}
	resp, err := plain.Get("http://" + kioskHost + "/admin/visits?q=x")
	must(err)
	resp.Body.Close()
	want(resp.StatusCode >= 300 && resp.StatusCode < 400 && resp.Header.Get("Location") == "https://"+kioskHost+"/admin/visits?q=x",
		"HTTP request on port 80: status %d, Location %q, want a redirect to the same URL over HTTPS", resp.StatusCode, resp.Header.Get("Location"))

	// A tablet that is not enrolled gets no data and no staff page.
	p = tablet.get("/api/visits/open")
	want(p.StatusCode == http.StatusUnauthorized, "GET /api/visits/open from a tablet that is not enrolled: status %d, want 401", p.StatusCode)
	p = tablet.get("/admin/visits")
	want(p.StatusCode == http.StatusSeeOther, "GET /admin/visits without a sign-in: status %d, want 303", p.StatusCode)

	// An Administrator can also sign in through the Entra ID stand-in.
	newBrowser(kiosk, true).signInWithMicrosoft()

	// The admin signs in, publishes the agreement, and creates an
	// enrollment code for the tablet.
	admin = newBrowser(kiosk, true)
	admin.signIn()
	p = admin.get("/admin/visits")
	want(standing.MatchString(p.body), "/admin/visits on a new installation does not show the notice that visit data is stored only on this server:\n%s", p.body)
	admin.post("/admin/nda", url.Values{"text": {ndaText}}).shows("publishing the agreement", http.StatusOK)
	p = admin.post("/admin/kiosks", url.Values{"site": {"LAB"}, "label": {"Front lobby"}})
	code := find(p.body, `<code class="big">([^<]+)</code>`, "the one-time enrollment code")[1]

	// The tablet enrolls, checks a guest in, checks the guest out, reopens
	// the visit with Undo, and checks the guest out again.
	p = tablet.post("/enroll", url.Values{"code": {code}})
	want(p.StatusCode == http.StatusSeeOther && p.Header.Get("Location") == "/", "enrolling the tablet with the one-time code: status %d, Location %q, want 303 to /", p.StatusCode, p.Header.Get("Location"))
	tablet.get("/").returned("GET / from the enrolled tablet", http.StatusOK)
	h, ok := admin.ask()
	want(ok && h.agreement(), "the status route reports no published agreement: %+v", h)
	id := visitID()
	p = tablet.json(http.MethodPut, "/api/visits/"+id, map[string]any{
		"nda": h.NDA, "name": guest, "company": "Analytical Engines", "email": "ada@example.com",
		"host": "Charles Babbage", "purpose": "The lab's end-to-end run", "us_person": true,
	})
	p.returned("check-in from the tablet", http.StatusCreated)
	p = tablet.get("/api/visits/open")
	want(strings.Contains(p.body, id) && strings.Contains(p.body, `"first":"Ada"`) && !strings.Contains(p.body, "Lovelace"),
		"the tablet's list of open visits: want the visit's ID and the first name \"Ada\", and no last name: %s", p.body)
	p = tablet.do(http.MethodPost, "/api/visits/"+id+"/checkout", "", nil)
	want(p.StatusCode/100 == 2, "check-out from the tablet: status %d, want 2xx; body: %s", p.StatusCode, p.body)
	p = tablet.do(http.MethodPost, "/api/visits/"+id+"/checkout/undo", "", nil)
	want(p.StatusCode/100 == 2, "undo of the check-out from the tablet: status %d, want 2xx; body: %s", p.StatusCode, p.body)
	p = tablet.get("/api/visits/open")
	want(strings.Contains(p.body, id), "the tablet's list of open visits does not contain the visit after Undo: %s", p.body)
	p = tablet.do(http.MethodPost, "/api/visits/"+id+"/checkout", "", nil)
	want(p.StatusCode/100 == 2, "second check-out from the tablet: status %d, want 2xx; body: %s", p.StatusCode, p.body)

	// The record as the admin sees it, and its chain head.
	p = admin.get("/admin/visits?q=Lovelace")
	want(strings.Contains(p.body, guest) && strings.Contains(p.body, id), "the search for \"Lovelace\" on /admin/visits does not show the guest's name and the visit's ID:\n%s", p.body)
	p = admin.get("/admin/visits/" + id)
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, "what a guest sees here stays here"), "the visit's page: want status 200 and the text of the agreement in the body")
	p = admin.get("/admin/export.csv?q=Lovelace")
	want(strings.Contains(p.Header.Get("Content-Type"), "text/csv") && strings.Contains(p.body, guest), "the CSV export for \"Lovelace\": want the content type text/csv and the guest's name in the body: %s", p.body)
	admin.verify()
	keep("visit", id)
	cookies := tablet.client.Jar.Cookies(&url.URL{Scheme: "https", Host: kioskHost, Path: "/"})
	want(len(cookies) == 1, "the tablet has %d cookies for the kiosk, want 1", len(cookies))
	keep("tablet", cookies[0].Name+"="+cookies[0].Value)

	// A Host from the directory sees the visits of their own sites only, and
	// none of the Administrator pages.
	p = admin.get("/admin/users")
	hostUser := find(p.body, regexp.QuoteMeta(adHostIs)+`[\s\S]*?action="/admin/users/(\d+)"`, "the directory Host's entry in the list of users")[1]
	admin.post("/admin/users/"+hostUser, url.Values{"action": {"edit"}, "host": {"1"}, "site": {"ANNEX"}}).shows("assigning the site ANNEX to the Host", http.StatusOK)
	host := newBrowser(kiosk, false)
	host.post("/admin/login", url.Values{"name": {adHost}, "password": {"not the password"}}).shows("sign-in as the directory Host with a wrong password", http.StatusUnauthorized)
	host.post("/admin/login", url.Values{"name": {"nora"}, "password": {state("directory-password")}}).shows("sign-in as a directory user who is in neither sign-in group", http.StatusUnauthorized)
	host.signInAsHost()
	p = host.get("/admin/visits?q=Lovelace")
	want(p.StatusCode == http.StatusOK && !strings.Contains(p.body, guest), "search for the visit by a Host who is not assigned to its site: status %d, want 200 without the guest's name", p.StatusCode)
	p = host.get("/admin/visits/" + id)
	want(p.StatusCode == http.StatusNotFound, "GET of the visit's page by a Host who is not assigned to its site: status %d, want 404", p.StatusCode)
	p = host.get("/admin/export.csv?site=LAB")
	want(p.StatusCode == http.StatusBadRequest && !strings.Contains(p.body, guest), "CSV export of the site LAB by a Host who is not assigned to it: status %d, want 400 without the guest's name", p.StatusCode)
	for _, path := range []string{"/admin/nda", "/admin/kiosks", "/admin/verify", "/admin/backup", "/admin/users", "/admin/sources", "/admin/log"} {
		p = host.get(path)
		want(p.StatusCode == http.StatusForbidden, "a Host received status %d from the Administrator page %s, want 403", p.StatusCode, path)
	}
	admin.post("/admin/users/"+hostUser, url.Values{"action": {"edit"}, "host": {"1"}, "site": {"LAB", "ANNEX"}}).shows("assigning the sites LAB and ANNEX to the Host", http.StatusOK)
	p = host.get("/admin/visits?q=Lovelace")
	want(strings.Contains(p.body, guest), "the search by a Host who is assigned to the visit's site does not show the guest's name:\n%s", p.body)
	p = host.get("/admin/export.csv?q=Lovelace")
	want(strings.Contains(p.body, guest), "the CSV export by a Host who is assigned to the visit's site does not contain the guest's name")

	// The Host registers an expected guest for today and answers the US
	// person question for them. The guest finds their name on the tablet,
	// which does not reveal the answer. The check-in sends no answer and
	// consumes the expected-guest entry.
	day := host.today()
	p = host.post("/admin/expected", url.Values{"site": {"LAB"}, "day": {day}, "name": {expectedGuest},
		"company": {"Apollo Software"}, "host": {adHostIs}, "purpose": {"A design review"}, "us_person": {"yes"}})
	p.shows("registering an expected guest", http.StatusOK)
	p = tablet.get("/api/expected")
	entry := find(p.body, `\{"id":"([A-Z2-7]{26})","first":"Margaret","initial":"H"\}`, "the expected guest's entry in the tablet's list")[1]
	want(!strings.Contains(p.body, "Hamilton") && !strings.Contains(p.body, "Apollo"), "the tablet's list of expected guests contains the guest's last name or company, want only a first name and an initial: %s", p.body)
	p = tablet.get("/api/expected/" + entry)
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, `"name":"`+expectedGuest+`"`) && strings.Contains(p.body, `"host":"`+adHostIs+`"`) && strings.Contains(p.body, `"purpose":"A design review"`) &&
		strings.Contains(p.body, `"answered":true`) && !strings.Contains(p.body, "us_person"),
		"GET of the expected guest's details from the tablet: status %d, want 200 with the name, host, purpose and \"answered\":true, and without us_person; body: %s", p.StatusCode, p.body)
	second := visitID()
	p = tablet.json(http.MethodPut, "/api/visits/"+second, map[string]any{
		"nda": h.NDA, "name": expectedGuest, "company": "Apollo Software", "email": "",
		"host": adHostIs, "purpose": "A design review", "expected": entry,
	})
	p.returned("check-in of the expected guest from the tablet", http.StatusCreated)
	p = tablet.get("/api/expected")
	want(!strings.Contains(p.body, entry), "the tablet's list of expected guests still contains the entry of the guest who checked in: %s", p.body)
	p = host.get("/admin/expected")
	want(p.StatusCode == http.StatusOK && !strings.Contains(p.body, expectedGuest), "the Host's Expected page: want status 200 and no entry for the guest who checked in")

	// The guest leaves without checking out on the tablet, and the Host
	// closes the visit.
	host.post("/admin/visits/"+second+"/checkout", url.Values{}).shows("check-out of the visit by the Host", http.StatusOK)
	p = tablet.get("/api/visits/open")
	want(!strings.Contains(p.body, second), "the tablet's list of open visits still contains the visit that the Host closed: %s", p.body)

	// The tablet suggests the members of its site's groups in both
	// directories (including a nested group) and the site's Host, and
	// nobody else from either directory.
	p = tablet.get("/")
	for _, name := range []string{"Alan Turing", "Katherine Johnson", entraOnly, adHostIs} {
		want(strings.Contains(p.body, `<option value="`+name+`">`), "the tablet's kiosk page does not list %s among the suggested hosts", name)
	}
	want(strings.Count(p.body, `<option value="Alan Turing">`) == 1 &&
		!strings.Contains(p.body, "Ann Admin") && !strings.Contains(p.body, adGuestOf) && !strings.Contains(p.body, "Nora") && !strings.Contains(p.body, "Lab Admin"),
		"the tablet's kiosk page lists a person twice, or lists a person who is neither a member of the site's suggestion groups nor the site's Host")

	// The chain head, after everything this scene wrote.
	seq := admin.keepHead()

	// Choosing SSH with the schedule off makes the service generate its key
	// pair, and the page shows the public key to install on the target.
	form := backupForm("off", "01:00", "ssh")
	form.Set("ssh_host", target)
	form.Set("ssh_user", "backup")
	form.Set("ssh_folder", "backups")
	p = admin.post("/admin/backup", form)
	keep("backup.pub", find(p.body, `<code id="key">(ssh-ed25519 [^<]+)</code>`, "the SSH public key for backups")[1]+"\n")

	// Caddy replaces a client's X-Forwarded-For, so a new address per try
	// does not bypass the enrollment limit of five tries in ten minutes.
	// Last, because it uses up the limit.
	stranger := newBrowser(kiosk, false)
	for try := 1; try <= 6; try++ {
		p = stranger.post("/enroll", url.Values{"code": {"WRONGCODE"}}, "X-Forwarded-For", fmt.Sprintf("203.0.113.%d", try))
		where := p.Header.Get("Location")
		switch {
		case try == 1:
			want(where == "/?enroll=failed", "enrollment with a wrong code: Location %q, want /?enroll=failed", where)
		case try == 6:
			want(where == "/?enroll=wait", "sixth enrollment attempt from one address with a different X-Forwarded-For header each time: Location %q, want /?enroll=wait (rate limited)", where)
		}
	}
	say("a guest checked in and out, an expected guest checked in and was checked out by a Host, the tablet suggests the people of its site, the record verifies at event %d, and the checks of TLS, security headers, compression and the port 80 redirect passed", seq)
}

// registration configures the kiosk's app registration on the Microsoft 365
// page, as an Administrator would: the tenant in a custom cloud with the
// stand-in's three endpoints, a certificate generated on the kiosk, and its
// upload. Until the upload, the tenant rejects the kiosk's token requests.
func registration(admin *browser) {
	admin.post("/admin/m365", url.Values{
		"cloud": {"other"}, "tenant": {entraTenant}, "client": {entraClient}, "login": {entraAddress}, "graph": {entraAddress + "/graph"}, "teams": {entraAddress + "/teams"},
	}).shows("saving the app registration on the Microsoft 365 page", http.StatusOK)
	// Entra ID sign-in cannot be turned on before a certificate exists.
	admin.post("/admin/sources", url.Values{"oidc_on": {"on"}, "oidc_admins": {entraAdmins}}).
		shows("turning on Entra ID sign-in before a certificate exists", http.StatusBadRequest)

	// The connection check is the same request before and after the upload,
	// so the upload alone turns the tenant's refusal into a success.
	admin.post("/admin/m365/certificate", nil).shows("generating the certificate", http.StatusOK)
	admin.post("/admin/m365/check", nil).shows("connection check before the certificate was uploaded to the tenant", http.StatusBadGateway)

	// The upload: the page's download is the certificate without a key.
	p := admin.get("/admin/m365/certificate.cer")
	want(p.StatusCode == http.StatusOK && strings.HasPrefix(p.body, "-----BEGIN CERTIFICATE-----") && !strings.Contains(p.body, "KEY"),
		"certificate download: status %d, want 200 and a PEM certificate without a key; body: %s", p.StatusCode, p.body)
	keep(entraCertificate, p.body)
	admin.post("/admin/m365/check", nil).shows("connection check after the certificate was uploaded to the tenant", http.StatusOK)
	say("the kiosk generated its certificate, and the tenant accepted it after the upload")
}

// sourcesForm returns the Sign-in page's form with both of the lab's
// directories turned on.
func sourcesForm() url.Values {
	return url.Values{
		"oidc_on": {"on"}, "oidc_admins": {entraAdmins}, "oidc_hosts": {entraHosts}, "oidc_suggest_LAB": {entraSite},
		"ldap_on": {"on"}, "ldap_host": {adServer}, "ldap_security": {"ldaps"}, "ldap_ca": {readFile(filepath.Join(lab, "pki", "ca.pem"))},
		"ldap_bind": {adReader}, "ldap_password": {state("reader-password")}, "ldap_base": {adBase},
		"ldap_admins": {adAdmins}, "ldap_hosts": {adHosts}, "ldap_suggest_LAB": {adSite},
	}
}

// sources turns on both sign-in sources on their page, as an Administrator
// would, and signs in through each.
func sources(admin *browser, kiosk string) {
	admin.signIn()
	// A new installation has the sign-in page and no sign-in through Microsoft.
	stranger := newBrowser(kiosk, false)
	stranger.get("/admin/login").returned("the sign-in page of a new installation", http.StatusOK)
	stranger.get("/admin/login/oidc").returned("sign-in through Microsoft on a new installation", http.StatusNotFound)
	registration(admin)
	form := sourcesForm()

	// A directory that cannot be reached is still saved, the page reports
	// the error, and local sign-in keeps working.
	wrong := sourcesForm()
	wrong.Set("ldap_password", "not the reader's password")
	admin.post("/admin/sources", wrong).shows("saving the sign-in sources with a wrong password for the directory service account", http.StatusBadGateway)
	admin.until(time.Minute, "the directory_failed alert", func(h health) bool { return slices.Contains(h.Alerts, "directory_failed") })
	newBrowser(kiosk, true).signInAnew()

	// Both directories are read. The site's people are the members of its
	// two groups, and a person in both counts once.
	p := admin.post("/admin/sources", form).shows("saving the sign-in sources with both directories on", http.StatusOK,
		"2 Administrators and 1 Host from Entra ID", "2 Administrators and 2 Hosts from Active Directory", "the suggestion groups: LAB 3 members.")
	want(!strings.Contains(p.body, state("reader-password")), "the response to saving the sign-in sources contains the password of the directory service account")
	admin.until(time.Minute, "no directory_failed alert", func(h health) bool { return !slices.Contains(h.Alerts, "directory_failed") })
	admin.get("/admin/m365").returned("the Microsoft 365 page with both sign-in sources on", http.StatusOK)

	// Each directory counted the Host who is in both, so one row is one
	// account. The administrative account that is kept separately in each
	// directory has no security identifier and no user principal name in
	// common: the address of the one is the name of the other, and that links
	// the two.
	p = admin.get("/admin/users")
	for _, name := range []string{adHostIs, adApartIs} {
		want(len(userRows(p.body, name)) == 1, "the list of users does not show %s, who is in both directories, as one account:\n%s", name, p.body)
	}
	// A directory sync from the Users page reads both directories again and
	// leaves the two one account.
	p = admin.post("/admin/users", url.Values{"action": {"sync"}}).shows("a directory sync from the Users page", http.StatusOK,
		"2 Administrators and 1 Host from Entra ID", "2 Administrators and 2 Hosts from Active Directory")
	want(len(userRows(p.body, adApartIs)) == 1, "after a directory sync from the Users page, the administrative account of both directories is not one account:\n%s", p.body)

	// An Administrator from the directory, through a nested group: a Host
	// is refused the Users page.
	directoryAdmin := newBrowser(kiosk, true)
	p = directoryAdmin.post("/admin/login", url.Values{"name": {adAdmin}, "password": {state("directory-password")}})
	want(p.StatusCode == http.StatusOK && p.Request.URL.Path == "/admin/", "sign-in as the directory Administrator ended at %s with status %d, want /admin/ with 200; body: %s", p.Request.URL, p.StatusCode, p.body)
	directoryAdmin.get("/admin/users").returned("the Users page for the directory Administrator", http.StatusOK)
	say("sign-in through Entra ID and through Active Directory is turned on, an administrative account kept separately in each directory is one account, and an Administrator signed in through Active Directory over LDAPS")
}

// delivered tests who is notified of a visit by email (SMTP and Microsoft
// 365) and in Teams, and the visit's item in the SharePoint visitor log. The
// service writes items and sends alert emails in its one-minute cycle, so
// the visitor-log guest checks in before an alert is raised and out before
// it is cleared: the waits overlap. At the end it turns the visitor log,
// email and Teams off and saves the new chain head.
func delivered(admin *browser, kiosk string) {
	admin.signIn()
	sent := func(what string, form url.Values) {
		admin.post("/admin/notifications"+what, form).shows("posting the form of /admin/notifications"+what, http.StatusOK)
	}
	tablet := enrolled(kiosk)
	h, ok := admin.ask()
	want(ok && h.agreement(), "the status route reports no published agreement: %+v", h)
	arrive := func(guest, visiting, entry string) {
		form := map[string]any{"nda": h.NDA, "name": guest, "company": "Flight Research", "email": "", "host": visiting, "purpose": "A review"}
		if entry == "" {
			form["us_person"] = true
		} else {
			form["expected"] = entry
		}
		p := tablet.json(http.MethodPut, "/api/visits/"+visitID(), form)
		want(p.StatusCode == http.StatusCreated, "check-in of %s from the tablet: status %d, want 201; body: %s", guest, p.StatusCode, p.body)
	}

	// The visitor log is turned on first. A list that the site does not have
	// is refused, and the same form with the list's name is saved.
	site := "https://" + listHost + listPath
	admin.post("/admin/auditing", url.Values{"sharepoint": {"on"}, "sharepoint_site": {site}, "sharepoint_list": {"Guest Book"}}).
		shows("turning on the SharePoint visitor log with a list that does not exist", http.StatusBadRequest)
	admin.post("/admin/auditing", url.Values{"sharepoint": {"on"}, "sharepoint_site": {site}, "sharepoint_list": {listName}}).
		shows("turning on the SharePoint visitor log on the Auditing page", http.StatusOK)
	admin.get("/admin/m365").returned("the Microsoft 365 page with the visitor log on", http.StatusOK)

	// Through the SMTP server, with its CA certificate entered on the page.
	sent("", url.Values{"way": {"smtp"}, "from": {mailFrom}, "smtp_host": {mailHost}, "smtp_security": {"starttls"},
		"smtp_ca": {state("mail-ca.pem")}, "alerts": {mailAlerts}})
	sent("/test", url.Values{"to": {entraAdmin}})
	m := told(smtpSink, entraAdmin, "Test email from")
	want(strings.Contains(m.Text, "Email delivery is working"), "the test email received over SMTP does not contain \"Email delivery is working\":\n%s", m.Text)
	admin.post("/admin/sites", url.Values{"code": {"LAB"}, "name": {"The Lab"}, "zone": {zone}, "desk": {mailDesk}}).shows("saving the site LAB with a front desk address", http.StatusOK)

	// The Host registers an expected guest for one of the site's people, who
	// is notified at once and again when the guest checks in.
	host := newBrowser(kiosk, false)
	host.signInAsHost()
	day := host.today()
	host.post("/admin/expected", url.Values{"site": {"LAB"}, "day": {day}, "name": {"Annie Easley"},
		"company": {"Flight Research"}, "host": {entraOnly}, "purpose": {"A review"}, "us_person": {"yes"}}).
		shows("registering an expected guest for a person in the site's suggestion groups", http.StatusOK)
	m = told(smtpSink, "dorothy@lab.test", "Annie Easley is scheduled to visit you")
	want(strings.Contains(m.Text, "Registered by: "+adHostIs) && strings.Contains(m.Text, "Site: The Lab"), "the email about a scheduled guest does not contain the expected \"Registered by\" and \"Site\" lines:\n%s", m.Text)
	p := tablet.get("/api/expected")
	entry := find(p.body, `\{"id":"([A-Z2-7]{26})","first":"Annie","initial":"E"\}`, "the expected guest's entry in the tablet's list")[1]
	arrive("Annie Easley", entraOnly, entry)
	m = told(smtpSink, "dorothy@lab.test", "Annie Easley has arrived")
	want(strings.Contains(m.Text, "Registered by: "+adHostIs) && strings.Contains(m.Text, "Company: Flight Research"), "the email about the arrival of the expected guest does not contain the expected \"Registered by\" and \"Company\" lines:\n%s", m.Text)

	// The arrival of a guest who names nobody the site knows goes to the
	// site's front desk.
	arrive("Mary Jackson", "Charles Babbage", "")
	m = told(smtpSink, mailDesk, "Mary Jackson has arrived for Charles Babbage")
	want(strings.Contains(m.Text, "Host: Charles Babbage"), "the arrival email to the front desk does not contain \"Host: Charles Babbage\":\n%s", m.Text)

	// Through Microsoft 365, as the one mailbox Exchange Online allows the
	// registration to send as. A walk-in names one of the site's people, who
	// is in both directories as one person.
	sent("", url.Values{"way": {"graph"}, "from": {mailFrom}, "alerts": {mailAlerts}})
	sent("/test", url.Values{"to": {entraAdmin}})
	told(graphSink, entraAdmin, "Test email from")
	arrive("Christine Darden", "Alan Turing", "")
	m = told(graphSink, "alan@lab.test", "Christine Darden has arrived")
	want(strings.Contains(m.Text, "You received this notification because the guest entered your name"), "the arrival email to the person named by a walk-in guest does not contain \"You received this notification because the guest entered your name\":\n%s", m.Text)

	// An alert's raising and clearing are emailed to the alerts address
	// within a minute. The visitor-log guest checks in first, so the item is
	// written in the cycle that sends the email.
	id := visitID()
	p = tablet.json(http.MethodPut, "/api/visits/"+id, map[string]any{
		"nda": h.NDA, "name": "Mae Jemison", "company": "Flight Research", "email": "mae@example.com",
		"host": "Alan Turing", "purpose": "A review", "us_person": true,
	})
	p.returned("check-in of Mae Jemison from the tablet", http.StatusCreated)
	wrong := sourcesForm()
	wrong.Set("ldap_password", "not the reader's password")
	admin.post("/admin/sources", wrong).shows("saving the sign-in sources with a wrong password for the directory service account", http.StatusBadGateway)
	admin.until(time.Minute, "the directory_failed alert", func(h health) bool { return slices.Contains(h.Alerts, "directory_failed") })
	m = told(graphSink, mailAlerts, "alert raised")
	want(strings.Contains(m.Text, "Raised: The last synchronization of"), "the email about a raised alert does not contain \"Raised: The last synchronization of\":\n%s", m.Text)
	made := written("the new item for the visit", func(w oidctest.Written) bool { return w.Made && w.Fields["Title"] == id })
	version, err := strconv.ParseFloat(find(admin.get("/admin/visits/"+id).body, `Agreement Version (\d+)`, "the agreement's version on the visit's page")[1], 64)
	must(err)
	for column, value := range map[string]any{
		"VisitSite": "LAB", "VisitorName": "Mae Jemison", "VisitorCompany": "Flight Research", "VisitorEmail": "mae@example.com", "VisitHost": "Alan Turing",
		"VisitPurpose": "A review", "USPerson": true, "NDAVersion": version, "VisitState": "On site", "DetailsPurged": false,
	} {
		want(made.Fields[column] == value, "the new SharePoint list item: column %s is %v, which is not the expected value; the write: %+v", column, made.Fields[column], made)
	}
	_, ended := made.Fields["VisitEnded"]
	want(made.List == listName && !ended && made.Fields["CheckedIn"] != nil && made.Fields["KioskID"] != nil, "the write that created the SharePoint list item is %+v, want the list \"Visitor Log\", CheckedIn and KioskID set, and no VisitEnded", made)

	// The guest checks out before the alert is cleared, and the item is
	// updated in the cycle that sends that email.
	p = tablet.do(http.MethodPost, "/api/visits/"+id+"/checkout", "", nil)
	want(p.StatusCode/100 == 2, "check-out from the tablet: status %d, want 2xx; body: %s", p.StatusCode, p.body)
	admin.post("/admin/sources", sourcesForm()).shows("saving the sign-in sources with the correct password again", http.StatusOK)
	admin.until(time.Minute, "no directory_failed alert", func(h health) bool { return !slices.Contains(h.Alerts, "directory_failed") })
	m = told(graphSink, mailAlerts, "alert cleared")
	want(strings.Contains(m.Text, "Cleared: The last synchronization of"), "the email about a cleared alert does not contain \"Cleared: The last synchronization of\":\n%s", m.Text)
	closed := written("the update of the visit's item at check-out", func(w oidctest.Written) bool {
		return !w.Made && w.Item == made.Item && w.Fields["VisitState"] == "Checked out"
	})
	want(len(closed.Fields) == 3 && closed.Fields["VisitEnded"] != nil && closed.Fields["DetailsPurged"] == false, "the update of the SharePoint list item at check-out is %+v, want exactly 3 fields: VisitState, VisitEnded set and DetailsPurged false", closed)
	// A write that failed would have raised sharepoint_failed.
	admin.calm("the visit was written to SharePoint")
	admin.post("/admin/auditing/list", nil).shows("verifying the SharePoint list from the Auditing page", http.StatusOK)
	admin.post("/admin/auditing", url.Values{"sharepoint_site": {site}, "sharepoint_list": {listName}}).
		shows("turning off the SharePoint visitor log on the Auditing page", http.StatusOK)
	admin.calm("the SharePoint visitor log was turned off")

	// In Teams, in addition to email. The kiosk provides the Teams app
	// package for its registration. The test notification goes to the user
	// who requests it: here, an Administrator signed in through Microsoft.
	p = admin.get("/admin/m365/teams.zip")
	want(p.StatusCode == http.StatusOK && strings.HasPrefix(p.body, "PK"), "download of the Teams app package: status %d, want 200 and a ZIP file", p.StatusCode)
	sent("", url.Values{"way": {"graph"}, "from": {mailFrom}, "alerts": {mailAlerts}, "teams": {"on"}})
	admin.post("/admin/notifications/teams", url.Values{}).shows("Teams test notification requested by a local account", http.StatusBadRequest)
	entra := newBrowser(kiosk, true)
	entra.signInWithMicrosoft()
	entra.post("/admin/notifications/teams", url.Values{}).shows("Teams test notification requested by an Administrator signed in through Microsoft", http.StatusOK)
	noted(entraAdmin, "testNotification", "")

	// A walk-in names one of the site's people, who is notified both ways.
	// The app is not installed for the next person named: the email reaches
	// her, Teams rejects her, and the rejection is counted without raising
	// an alert.
	arrive("Katherine Johnson", "Alan Turing", "")
	a := noted("alan@lab.test", "guestArrived", "Katherine Johnson")
	want(a.Topic == "The Lab" && strings.Contains(a.Preview, "Katherine Johnson from Flight Research checked in at The Lab"), "the Teams notification of an arrival is %+v, want the topic \"The Lab\" and a preview that names the guest, the company and the site", a)
	told(graphSink, "alan@lab.test", "Katherine Johnson has arrived")
	arrive("Gladys West", entraOnly, "")
	told(graphSink, "dorothy@lab.test", "Gladys West has arrived")
	eventually(time.Minute, func() bool {
		p = admin.get("/admin/notifications")
		return strings.Contains(p.body, "Rejected by Teams in the last seven days: 1 user.")
	}, func() string {
		return "the Notifications page did not show \"Rejected by Teams in the last seven days: 1 user.\" within 1 minute:\n" + p.body
	})
	admin.calm("Teams rejected a user")

	// Turn email and Teams off again for the scenes that follow, and check
	// that no alert is active.
	sent("", url.Values{"alerts": {mailAlerts}})
	admin.until(time.Minute, "no alerts", func(h health) bool { return len(h.Alerts) == 0 })
	admin.keepHead()
	say("email notifications were delivered over SMTP and through Microsoft 365: a person was notified of a scheduled guest and of the arrival, the front desk was notified of a guest whose host the site does not know, and the alerts address was notified of a raised and a cleared alert; a person was also notified in Teams; a check-in created an item in the SharePoint list, and the check-out updated that item")
}

// restore uploads the snapshot from the backup target to a newly built
// kiosk, and checks that the first kiosk's record is in it.
func restore(admin *browser, kiosk, file string) {
	// A kiosk that nobody has signed in to yet answers, and reports that its
	// first account has no password of its own, so its status is "degraded".
	h := admin.until(time.Minute, "the status of a new installation (\"degraded\", with the alert default_password)", func(h health) bool {
		return h.Status == "degraded" && slices.Contains(h.Alerts, "default_password")
	})
	want(!h.agreement(), "the new kiosk has a published agreement before the restore: %+v", h)
	admin.signIn()

	upload := func(confirm string) page {
		return admin.upload("/admin/backup/restore", "confirm", confirm, "file", file)
	}
	p := upload("not-the-name")
	want(p.StatusCode != http.StatusAccepted, "a restore confirmed with the wrong host name returned 202 Accepted")
	upload(kioskHost).returned("restore confirmed with the kiosk's host name", http.StatusAccepted)

	// The service exits, the supervisor restarts it, and on that start the
	// service moves the uploaded database into place.
	admin.until(time.Minute, "the restored agreement", health.agreement)
	p = admin.stay().get("/admin/visits")
	want(p.StatusCode == http.StatusSeeOther, "GET /admin/visits with the session from before the restore: status %d, want 303 (the session is no longer valid)", p.StatusCode)
	admin = newBrowser(kiosk, true)
	admin.signIn()

	var seq int64
	var hash string
	_, err := fmt.Sscanf(state("head"), "%d %s", &seq, &hash)
	must(err)
	p = admin.post("/admin/verify", url.Values{"seq": {strconv.FormatInt(seq, 10)}, "hash": {hash}}).
		verified("verifying the restored record against the chain head saved from the first kiosk")
	now, _ := head(p.body)
	want(now == seq+1, "the restored chain ends at event %d, want %d (the saved chain head plus the restore event)", now, seq+1)
	p = admin.get("/admin/visits/" + state("visit"))
	want(p.StatusCode == http.StatusOK && strings.Contains(p.body, guest), "the page of the first kiosk's visit at the rebuilt kiosk: want status 200 and the guest's name in the body")

	// The first kiosk's tablet is enrolled here too: its enrollment is in
	// the record, and the tablet stores nothing but the cookie.
	tablet := enrolled(kiosk)
	p = tablet.get("/api/visits/open")
	want(p.StatusCode == http.StatusOK, "GET /api/visits/open at the rebuilt kiosk with the cookie of the first kiosk's tablet: status %d, want 200", p.StatusCode)
	say("the rebuilt kiosk serves the first kiosk's record, the record verifies against the saved chain head, and the restore is event %d", now)
}

// webServer plays an Administrator on the Web server and TLS Certificate
// pages, and a client that checks how the web server then behaves.
func webServer(admin *browser, kiosk string) {
	admin.signIn()

	// As provisioned: TLS 1.3 only, the post-quantum hybrid key exchange,
	// and any host name accepted.
	_, err := handshake(kiosk, kioskHost, tls.VersionTLS12)
	want(err != nil, "a new installation completed a TLS 1.2 handshake, want a refusal (TLS 1.3 only)")
	agreed, err := handshake(kiosk, kioskHost, 0)
	must(err)
	want(agreed.Version == tls.VersionTLS13 && agreed.CurveID == tls.X25519MLKEM768,
		"handshake with a new installation: TLS version %x, key exchange group %v, want TLS 1.3 (304) with X25519MLKEM768", agreed.Version, agreed.CurveID)
	want(answers(kiosk, kiosk), "a new installation does not respond to a request that uses its address as the host name")
	want(!overHTTP3(kiosk, chaCha20), "a new installation responds over HTTP/3, want it off by default")
	httpPolicy(admin, kiosk)
	httpVersions(admin, kiosk)
	networks(admin, kiosk)
	clients(admin, kiosk)

	// The web server built here has a validated cryptographic module, whose
	// certificate the page names, so FIPS mode is offered, but not with a
	// group that it does not allow. As long as Caddy does not know the P-256
	// and P-384 hybrids, the page does not offer them, and a form that asks
	// for one is refused before anything is saved.
	p := admin.get("/admin/web")
	want(strings.Contains(p.body, `rel="noreferrer">CMVP #`), "the Web server page does not name the certificate of Caddy's cryptographic module:\n%s", p.body)
	unknown := strings.Contains(p.body, `value="secp256r1mlkem768" disabled`)
	forged := url.Values{"tls": {"1.3"}, "group": {"x25519mlkem768", "x25519"}, "compress": {"zstd"}}
	refused := func(what, field, value string) {
		form := url.Values{}
		maps.Copy(form, forged)
		form.Set(field, value)
		admin.post("/admin/web", form).shows(what, http.StatusBadRequest)
	}
	refused("saving FIPS mode with X25519", "fips", "required")
	if unknown {
		refused("saving the P-256 hybrid group", "group", "secp256r1mlkem768")
	}
	refused("saving post-quantum key exchange off with a hybrid group", "pqc", "off")

	// The page rejects a name list that would lock out the current browser.
	// Then TLS 1.2 and HTTP/3 are turned on, HTTP/1.1 and port 80 off, and the
	// names are restricted to this one. A group is taken away, so the change
	// waits for this browser to confirm it over a connection to the new
	// settings. They stay for the scenes and the update run after this one,
	// whose own checks of the web server then pass without HTTP/1.1.
	form := url.Values{"tls": {"1.2"}, "group": {"x25519mlkem768", "x25519", "secp256r1"}, "compress": {"zstd", "gzip"},
		"suite": {"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"},
		"names": {"elsewhere.lab.test"}, "restrict": {"on"}, "versions": {"1"}, "http2": {"on"}, "http3": {"on"}, "http": {"off"}, "header_timeout": {"10"}}
	admin.post("/admin/web", form).shows("saving a list of host names that excludes the name this browser uses", http.StatusBadRequest)
	form.Set("names", kioskHost)
	admin.post("/admin/web", form).shows("saving the Web server page with TLS 1.2 on and the host names restricted", http.StatusOK)
	admin.applied("/admin/web")
	admin.confirm()
	agreed, err = handshake(kiosk, kioskHost, tls.VersionTLS12)
	want(err == nil && agreed.Version == tls.VersionTLS12, "TLS 1.2 handshake after TLS 1.2 was turned on: error %v, TLS version %x, want no error and TLS 1.2 (303)", err, agreed.Version)
	agreed, err = handshake(kiosk, kioskHost, 0, tls.X25519)
	want(err == nil && agreed.CurveID == tls.X25519, "a client with only X25519 under Prefer post-quantum: error %v, group %v, want X25519", err, agreed.CurveID)
	_, err = handshake(kiosk, kioskHost, 0, tls.CurveP384)
	want(err != nil, "a client with only P-384 completed a handshake after P-384 was taken away")
	want(answers(kiosk, kioskHost), "the kiosk no longer responds to a request for its host name after the host names were restricted")
	want(!answers(kiosk, kiosk), "the kiosk still responds to a request that uses its address as the host name, although the host names are restricted")
	want(strings.Contains(altSvc(kiosk), "h3="), "the kiosk does not advertise HTTP/3 after it was turned on: Alt-Svc %q", altSvc(kiosk))
	want(overHTTP3(kiosk, chaCha20), "the kiosk does not respond over HTTP/3 after it was turned on")
	want(spoken(kiosk, false) == "" && spoken(kiosk, true) == "HTTP/2.0", "after HTTP/1.1 was turned off, a client of HTTP/1.1 alone was answered over %q and one of HTTP/2 alone over %q",
		spoken(kiosk, false), spoken(kiosk, true))
	if conn, err := net.DialTimeout("tcp", net.JoinHostPort(kiosk, "80"), 5*time.Second); err == nil {
		conn.Close()
		fail("port 80 accepts connections after the listener on port 80 was turned off")
	}
	p = admin.get("/admin/web")
	want(strings.Contains(p.body, `<dt>Result</dt><dd><span class="pass">`) && strings.Contains(p.body, `<dt>Negotiated</dt><dd class="lines"><code>TLS 1.3</code><code>X25519MLKEM768</code>`),
		"the Web server page does not show the settings in force as verified, with the hybrid group negotiated:\n%s", p.body)
	// The root job's own connection over QUIC, on the kiosk, beside the one
	// that this client made from outside it.
	want(strings.Contains(p.body, `<dt>HTTP/3</dt><dd>Advertised &middot; QUIC verified locally</dd>`),
		"the Web server page does not show that the root job connected over QUIC:\n%s", p.body)
	say("the web server applied TLS 1.2, HTTP/3, HTTP/1.1 and port 80 off and the single host name once this browser confirmed them, " +
		"serves a classical client under Prefer post-quantum, and does not serve a request for any other name")

	// A certificate as a password-protected PFX file, as OpenSSL writes it.
	upload := func(file, password string) page {
		return admin.upload("/admin/certificate", "file", file, "password", password)
	}
	served := func() *x509.Certificate {
		agreed, err := handshake(kiosk, kioskHost, 0)
		must(err)
		return agreed.PeerCertificates[0]
	}
	long := served()
	upload(filepath.Join(lab, "state", "short.pfx"), "").shows("uploading a password-protected PFX file without its password", http.StatusUnprocessableEntity)
	p = upload(filepath.Join(lab, "state", "short.pfx"), state("pfx-password")).shows("uploading the PFX file with its password", http.StatusOK)
	want(!strings.Contains(p.body, "PRIVATE KEY"), "the response to uploading the PFX file with its password contains a private key")
	admin.applied("/admin/certificate")
	short := served()
	want(!short.Equal(long) && time.Until(short.NotAfter) < 11*24*time.Hour, "the web server does not serve the certificate from the uploaded PFX file: the served certificate expires %s, want a different certificate that expires in less than 11 days", short.NotAfter)

	// And one as PEM with the bag attributes OpenSSL writes before each part.
	upload(filepath.Join(lab, "state", "long.pem"), "").shows("uploading the PEM file", http.StatusOK)
	admin.applied("/admin/certificate")
	want(served().Equal(long), "the web server does not serve the certificate from the uploaded PEM file")
	say("the web server serves a certificate uploaded as a password-protected PFX file, and then one uploaded as PEM with bag attributes")

	// Require post-quantum and FIPS mode, which nobody confirms. Both are in
	// force at once: a classical client is refused and a hybrid one served.
	// The scene "lapsed" finds the settings before it restored.
	form = url.Values{"tls": {"1.3"}, "pqc": {"require"}, "group": {"x25519mlkem768"}, "compress": {"zstd", "gzip"}, "fips": {"required"},
		"names": {kioskHost}, "restrict": {"on"}, "http3": {"on"}, "http": {"off"}, "header_timeout": {"10"}}
	admin.post("/admin/web", form).shows("saving Require post-quantum in FIPS mode", http.StatusOK)
	admin.applied("/admin/web")
	want(strings.Contains(admin.get("/admin/web").body, `action="/admin/web/confirm"`), "the Web server page does not ask to confirm Require post-quantum in FIPS mode")
	_, err = handshake(kiosk, kioskHost, 0, tls.X25519, tls.CurveP256)
	want(err != nil, "a classical client completed a handshake under Require post-quantum")
	agreed, err = handshake(kiosk, kioskHost, 0)
	want(err == nil && agreed.CurveID == tls.X25519MLKEM768, "a hybrid client under Require post-quantum: error %v, group %v, want X25519MLKEM768", err, agreed.CurveID)
	_, err = handshake(kiosk, kioskHost, tls.VersionTLS12)
	want(err != nil, "a TLS 1.2 handshake succeeded under Require post-quantum")
	taken, said := offer(kiosk, chaCha20)
	want(!taken && strings.Contains(said, "alert number 40"), "a client with only ChaCha20-Poly1305 under Require post-quantum in FIPS mode: served %t:\n%s", taken, said)
	say("Require post-quantum and FIPS mode are in force unconfirmed: a classical client, TLS 1.2 and ChaCha20-Poly1305 are refused, a hybrid client is served")
}

// httpPolicy plays the settings of port 80, of the Strict-Transport-Security
// header and of the TLS server name on a kiosk with the default settings,
// with a client that looks at what the web server then answers, and leaves
// the kiosk with the defaults.
func httpPolicy(admin *browser, kiosk string) {
	const stranger, challenge, health = "elsewhere.lab.test", "/.well-known/acme-challenge/lab", "/healthz?from=lab"
	// What a client sends under the name of the web server's own hand-over
	// never reaches the service.
	header := func() string {
		r := asked(kiosk, kioskHost, kioskHost, "/healthz", "X-Visitor-HSTS", "max-age=1")
		want(r != nil && r.StatusCode == http.StatusOK, "the health route does not answer a request for the kiosk's host name")
		return strings.Join(r.Header.Values("Strict-Transport-Security"), " | ")
	}
	status := func(r *http.Response) int {
		if r == nil {
			return 0
		}
		return r.StatusCode
	}
	redirects := func(when string) {
		r := asked(kiosk, "", kioskHost, health)
		want(r != nil && (r.StatusCode == http.StatusMovedPermanently || r.StatusCode == http.StatusPermanentRedirect) &&
			r.Header.Get("Location") == "https://"+kioskHost+health, "port 80 %s: status %d, want a permanent redirect to HTTPS with the path and the query", when, status(r))
	}
	shows := func(when string, texts ...string) {
		p := admin.get("/admin/web")
		for _, text := range texts {
			want(strings.Contains(p.body, text), "the Web server page, %s, lacks %q:\n%s", when, text, p.body)
		}
	}

	// As provisioned: one year, a redirect, and any Host header answered.
	want(header() == "max-age=31536000", "a new installation sends the Strict-Transport-Security header %q, want max-age=31536000 once", header())
	redirects("on a new installation")
	want(status(asked(kiosk, kioskHost, stranger, "/healthz")) == http.StatusOK, "a new installation does not answer a request whose Host header is not its TLS server name")

	// One day with subdomains, the listed host name alone, and a server name
	// that must match: the last two may shut a browser out, so this one
	// confirms them.
	form := url.Values{"tls": {"1.3"}, "group": {"x25519mlkem768", "x25519", "secp256r1", "secp384r1"}, "compress": {"zstd", "gzip"},
		"names": {kioskHost}, "restrict": {"on"}, "strict_sni": {"on"}, "http": {""}, "hsts": {"on"}, "hsts_age": {"86400"}, "hsts_subdomains": {"on"}}
	admin.post("/admin/web", form).shows("saving a header of one day, the host name alone and a matching server name", http.StatusOK)
	admin.applied("/admin/web")
	admin.confirm()
	want(header() == "max-age=86400; includeSubDomains", "the header after one day with subdomains was saved is %q", header())
	want(status(asked(kiosk, kioskHost, stranger, "/healthz")) == http.StatusMisdirectedRequest,
		"a request whose Host header is not its TLS server name is not refused with 421 while a matching server name is required")
	want(status(asked(kiosk, kiosk, kioskHost, "/healthz")) == http.StatusMisdirectedRequest,
		"a request without a TLS server name is not refused with 421 while a matching server name is required")
	redirects("with the host names restricted")
	want(asked(kiosk, "", stranger, health) == nil, "port 80 answers a request for a host name that is not listed")
	want(status(asked(kiosk, "", stranger, challenge)) == http.StatusBadGateway && status(asked(kiosk, "", kioskHost, challenge)) == http.StatusBadGateway,
		"port 80 does not pass the path of HTTP-01 validation on while no ACME client listens")
	shows("with a matching server name required", `<dt>Result</dt><dd><span class="pass">`, " HTTP requests</dd>", "<dt>TLS server name</dt><dd>Must match the Host header</dd>",
		"<dt>HSTS header</dt><dd><code>max-age=86400; includeSubDomains</code></dd>", `id="configuration">`, "strict_sni_host on", "@listed host "+kioskHost)

	// Challenges only: nothing that a browser on port 443 loses, so nobody
	// confirms it.
	form.Set("http", "acme")
	admin.post("/admin/web", form).shows("saving port 80 for ACME challenges only", http.StatusOK)
	admin.applied("/admin/web")
	want(!strings.Contains(admin.get("/admin/web").body, `action="/admin/web/confirm"`), "the Web server page asks to confirm that port 80 answers challenges only")
	r := asked(kiosk, "", kioskHost, health)
	want(status(r) == http.StatusNotFound && r.Header.Get("Location") == "", "port 80 answers another request with %d while it answers challenges only, want 404 and no address", status(r))
	want(status(asked(kiosk, "", kioskHost, challenge)) == http.StatusBadGateway, "port 80 does not pass the path of HTTP-01 validation on while it answers challenges only")
	shows("with challenges only", "<dt>Port 80</dt><dd>ACME challenges only</dd>", `<dt>Result</dt><dd><span class="pass">`)

	// The two requests of the Verification card.
	verified := func() string {
		return find(admin.get("/admin/web").body, `<dt>Last verified</dt><dd>([^<]*)</dd>`, "the time of the last verification")[1]
	}
	before := verified()
	time.Sleep(time.Second)
	admin.post("/admin/web/check", url.Values{"do": {"verify"}}).shows("asking for a verification", http.StatusOK)
	admin.applied("/admin/web")
	want(verified() != before, "the Web server page shows the verification of %s after another was asked for", before)
	admin.post("/admin/web/check", url.Values{"do": {"refresh"}}).shows("asking for the web server's capabilities", http.StatusOK)
	admin.applied("/admin/web")
	shows("after the capabilities were asked for", "<dt>Capabilities</dt><dd>Confirmed &middot; ", `<dt>Result</dt><dd><span class="pass">`)

	// Disabled is max-age=0, and Restore defaults is the header, the port and
	// the names of a new installation again.
	form.Del("hsts")
	admin.post("/admin/web", form).shows("disabling HSTS", http.StatusOK)
	admin.applied("/admin/web")
	want(header() == "max-age=0", "the header after HSTS was disabled is %q, want max-age=0", header())
	admin.post("/admin/web", url.Values{"defaults": {"1"}}).shows("restoring the defaults of the Web server page", http.StatusOK)
	admin.applied("/admin/web")
	want(header() == "max-age=31536000", "the header after the defaults were restored is %q", header())
	redirects("after the defaults were restored")
	want(status(asked(kiosk, kiosk, kiosk, "/healthz")) == http.StatusOK, "the kiosk does not answer at its address after the defaults were restored")
	say("port 80 redirects listed names only, or answers challenges alone; the header is the one chosen, max-age=0 when disabled; " +
		"a server name that does not match is refused with 421; and a verification and the capabilities are made again when asked for")
}

// httpVersions plays the choice of HTTP versions on a kiosk with the default
// settings, with two clients that each offer one version alone, and leaves
// the kiosk with the defaults.
func httpVersions(admin *browser, kiosk string) {
	answered := func(when, first, second string) {
		one, two := spoken(kiosk, false), spoken(kiosk, true)
		want(one == first && two == second, "%s, a client of HTTP/1.1 alone was answered over %q and one of HTTP/2 alone over %q; want %q and %q", when, one, two, first, second)
	}
	shows := func(when string, texts ...string) {
		p := admin.get("/admin/web")
		for _, text := range texts {
			want(strings.Contains(p.body, text), "the Web server page, %s, lacks %q:\n%s", when, text, p.body)
		}
	}
	answered("on a new installation", "HTTP/1.1", "HTTP/2.0")
	// A browser reaches HTTP/3 only after one of the other two.
	admin.post("/admin/web", webDefaults("versions", "1", "http3", "on")).shows("saving HTTP/3 alone", http.StatusBadRequest)

	// Without HTTP/1.1 a client that lacks HTTP/2 is shut out, so this browser
	// confirms the change. Port 80 still answers, over HTTP/1.1.
	admin.post("/admin/web", webDefaults("versions", "1", "http2", "on", "http3", "on")).shows("saving HTTP/2 and HTTP/3 without HTTP/1.1", http.StatusOK)
	admin.applied("/admin/web")
	admin.confirm()
	answered("without HTTP/1.1", "", "HTTP/2.0")
	r := asked(kiosk, "", kioskHost, "/healthz")
	want(r != nil && r.Proto == "HTTP/1.1" && (r.StatusCode == http.StatusMovedPermanently || r.StatusCode == http.StatusPermanentRedirect),
		"port 80 does not redirect over HTTP/1.1 while port 443 is without it")
	want(overHTTP3(kiosk, chaCha20), "the kiosk does not respond over HTTP/3 while it is without HTTP/1.1")
	shows("without HTTP/1.1", "<dt>HTTP versions</dt><dd>HTTP/2, HTTP/3</dd>", `<dt>Result</dt><dd><span class="pass">`, "servers :80 {", "protocols h2 h3")

	// Without HTTP/2 a client that offers it alone is shut out.
	admin.post("/admin/web", webDefaults("versions", "1", "http1", "on")).shows("saving HTTP/1.1 without HTTP/2", http.StatusOK)
	admin.applied("/admin/web")
	admin.confirm()
	answered("without HTTP/2", "HTTP/1.1", "")
	shows("without HTTP/2", "<dt>HTTP versions</dt><dd>HTTP/1.1</dd>", `<dt>Result</dt><dd><span class="pass">`)

	admin.post("/admin/web", url.Values{"defaults": {"1"}}).shows("restoring the defaults of the Web server page", http.StatusOK)
	admin.applied("/admin/web")
	answered("after the defaults were restored", "HTTP/1.1", "HTTP/2.0")
	say("without HTTP/1.1 or without HTTP/2, a client that offers that version alone gets no answer, the other one is served, and port 80 still redirects")
}

// webDefaults returns the form of the Web Server page with its defaults and
// the given fields, named and valued in turn. Only the ticks of the client CA
// certificates come several to a name.
func webDefaults(fields ...string) url.Values {
	form := url.Values{"tls": {"1.3"}, "group": {"x25519mlkem768", "x25519", "secp256r1", "secp384r1"}, "compress": {"zstd", "gzip"},
		"hsts": {"on"}, "hsts_age": {"31536000"}, "admin_networks": {""}, "clients": {""}}
	for i := 0; i+1 < len(fields); i += 2 {
		if strings.HasPrefix(fields[i], "ca_") {
			form.Add(fields[i], fields[i+1])
		} else {
			form.Set(fields[i], fields[i+1])
		}
	}
	return form
}

// listens reports whether an address accepts a connection on a TCP port.
func listens(address, port string) bool {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(address, port), 5*time.Second)
	if err == nil {
		conn.Close()
	}
	return err == nil
}

// networks plays the networks of the two audiences, the trusted proxies and
// the listening addresses on a kiosk with the default settings, as a client
// whose address the Web Server page names, and leaves the kiosk with the
// defaults. The documentation ranges stand for other networks: no request
// comes from them, so they arrive only as what a trusted proxy would write.
// No address of the lab is printed.
func networks(admin *browser, kiosk string) {
	const elsewhere, guest, other, denial = "203.0.113.0/24", "203.0.113.7", "198.51.100.9", "Access from this network is not allowed."
	p := admin.get("/admin/web")
	me := find(p.body, `<dt>This browser</dt><dd><code>([^<]+)</code></dd>`, "the address at which the kiosk sees this browser")[1]
	own := find(p.body, `<dt>This server</dt><dd class="lines">((?:<code>[^<]+</code>)+)</dd>`, "the kiosk's own addresses")[1]
	want(strings.Contains(own, "<code>"+kiosk+"</code>"), "the Web server page does not list the address of the kiosk among the server's own")
	status := func(path string, header ...string) int {
		r := asked(kiosk, kioskHost, kioskHost, path, header...)
		if r == nil {
			return 0
		}
		return r.StatusCode
	}
	save := func(what string, fields ...string) {
		admin.post("/admin/web", webDefaults(fields...)).shows(what, http.StatusOK)
		admin.applied("/admin/web")
		admin.confirm()
	}
	passed := func(when string, texts ...string) {
		body := admin.get("/admin/web").body
		for _, text := range append(texts, `<dt>Result</dt><dd><span class="pass">`) {
			want(strings.Contains(body, text), "the Web server page, %s, lacks %q", when, text)
		}
	}
	// The kiosk's IPv6 address, if it has one that this client reaches.
	six := ""
	if m := regexp.MustCompile(`<code>([0-9a-f:]*:[0-9a-f:]*)</code>`).FindStringSubmatch(own); m != nil && listens(m[1], "443") {
		six = m[1]
	}

	// A list without this browser's address is not saved. With the staff
	// pages restricted to this client and the kiosk to another network, the
	// one answers it and the other does not, however the path is written,
	// and what both audiences need stays open.
	admin.post("/admin/web", webDefaults("admin_access", "restrict", "admin_networks", elsewhere)).
		shows("saving Admin networks without this browser's address", http.StatusBadRequest)
	restricted := []string{"admin_access", "restrict", "admin_networks", me, "kiosk_access", "restrict", "kiosk_networks", elsewhere}
	save("restricting the staff pages to this client and the kiosk to another network", restricted...)
	refused := newBrowser(kiosk, false).get("/")
	want(refused.StatusCode == http.StatusForbidden && refused.body == denial,
		"the kiosk's page from a network that is not listed: status %d, want 403 and the one sentence of the refusal", refused.StatusCode)
	for path, forbidden := range map[string]bool{
		"/": true, "/api/visits/open": true, "/enroll": true, "/enroll/key": true, "/API/visits/open": true, "//api/visits/open": true,
		"/admin/%2E%2E/enroll": true, "/static/../api/visits/open": true,
		"/healthz": false, "/static/none.css": false, "/look/none/kiosk.css": false, "/media/none": false,
		"/admin/login": false, "/admin": false, "/Admin/login": false, "/api/%2e%2e/admin/login": false, "/unknown": false,
	} {
		code := status(path)
		want(code != 0 && (code == http.StatusForbidden) == forbidden,
			"GET %s from the staff network alone: status %d, want 403 only for a path of the kiosk", path, code)
	}
	want(status("/", "X-Forwarded-For", guest, "X-Visitor-Client", guest) == http.StatusForbidden &&
		status("/admin/login", "X-Forwarded-For", other, "X-Visitor-Client", other) == http.StatusOK,
		"a client that no list trusts as a proxy changed its address with a header")
	passed("with both audiences restricted", "<dt>Admin networks</dt>", "@staff_elsewhere", "@kiosk_elsewhere")

	// The same lists with this client trusted as a proxy: the address is the
	// first from the right that is no trusted proxy's, whatever stands left
	// of it and however many lines the header has, and this client's own
	// without the header.
	save("trusting this client as a proxy", append(restricted, "trust_proxies", "on", "proxies", me)...)
	for _, c := range []struct {
		what         string
		header       []string
		kiosk, staff int
	}{
		{"no header", nil, http.StatusForbidden, http.StatusOK},
		{"a listed guest network", []string{"X-Forwarded-For", guest}, http.StatusOK, http.StatusForbidden},
		{"an address written before the client's", []string{"X-Forwarded-For", other + ", " + guest}, http.StatusOK, http.StatusForbidden},
		{"an address that no list holds", []string{"X-Forwarded-For", guest + ", " + other}, http.StatusForbidden, http.StatusForbidden},
		{"two trusted hops", []string{"X-Forwarded-For", guest + ", " + me}, http.StatusOK, http.StatusForbidden},
		{"two lines, the client's last", []string{"X-Forwarded-For", other, "X-Forwarded-For", guest}, http.StatusOK, http.StatusForbidden},
		{"two lines, the client's first", []string{"X-Forwarded-For", guest, "X-Forwarded-For", other}, http.StatusForbidden, http.StatusForbidden},
		{"the hand-over header of the web server", []string{"X-Visitor-Client", guest}, http.StatusForbidden, http.StatusOK},
		{"no address at all", []string{"X-Forwarded-For", "guests.example.com"}, http.StatusForbidden, http.StatusOK},
	} {
		got, staff := status("/", c.header...), status("/admin/login", c.header...)
		want(got == c.kiosk && staff == c.staff, "through a trusted proxy with %s: the kiosk's page answers %d and the sign-in page %d, want %d and %d",
			c.what, got, staff, c.kiosk, c.staff)
	}
	// Each client of the proxy has its own limit of enrollment attempts.
	stranger := newBrowser(kiosk, false)
	for try := 1; try <= 6; try++ {
		where := stranger.post("/enroll", url.Values{"code": {"WRONGCODE"}}, "X-Forwarded-For", "203.0.113.21").Header.Get("Location")
		want(where == "/?enroll=failed" || try == 6 && where == "/?enroll=wait", "enrollment attempt %d of one client of the proxy: Location %q", try, where)
	}
	where := stranger.post("/enroll", url.Values{"code": {"WRONGCODE"}}, "X-Forwarded-For", "203.0.113.22").Header.Get("Location")
	want(where == "/?enroll=failed", "an enrollment attempt of another client of the same proxy: Location %q, want /?enroll=failed", where)
	passed("with a trusted proxy", "trusted_proxies_strict")

	// IPv4 only, then the kiosk's one address: the root job proves on the
	// kiosk which of its addresses accept a connection, and this client
	// finds the same from outside. An address that is not the kiosk's is
	// not saved.
	save("listening on IPv4 only", "listen", "ipv4")
	want(six == "" || !listens(six, "443"), "the kiosk accepts a connection at its IPv6 address while it listens on IPv4 only")
	passed("listening on IPv4 only", `<dt>Listening addresses</dt><dd class="lines">IPv4 only</dd>`, "default_bind tcp4/0.0.0.0")
	admin.post("/admin/web", webDefaults("listen", "selected", "addresses", "192.0.2.99")).
		shows("selecting an address that the kiosk does not have", http.StatusBadRequest)
	save("listening on the kiosk's IPv4 address alone", "listen", "selected", "addresses", kiosk)
	want(listens(kiosk, "443") && listens(kiosk, "80"), "the kiosk does not accept a connection at its selected address")
	want(six == "" || !listens(six, "443"), "the kiosk accepts a connection at its IPv6 address, which is not selected")
	passed("listening on a selected address", "default_bind tcp4/127.0.0.1 tcp4/")

	admin.post("/admin/web", url.Values{"defaults": {"1"}}).shows("restoring the defaults of the Web server page", http.StatusOK)
	admin.applied("/admin/web")
	want(status("/") == http.StatusOK && status("/admin/login", "X-Forwarded-For", guest) == http.StatusOK, "the defaults do not answer both audiences from every network")
	want(six == "" || listens(six, "443"), "the kiosk does not accept a connection at its IPv6 address after the defaults were restored")
	reached := "over IPv4 and IPv6"
	if six == "" {
		reached = "over IPv4 alone, because this client reaches no IPv6 address of the kiosk: the listening addresses were not tried over IPv6 from outside"
	}
	say("each audience answers its listed networks alone, by the address that only a trusted proxy can name, and the kiosk listens on the chosen addresses; tried " + reached)
}

// ipv6Only saves IPv6 only on a kiosk restricted to its hostname. This client
// reaches the kiosk over IPv4, so it cannot confirm the change, and waits
// until the kiosk refuses it there: the run goes on inside the kiosk.
func ipv6Only(admin *browser, kiosk string) {
	admin.signIn()
	admin.post("/admin/web", webDefaults("names", kioskHost, "restrict", "on", "http3", "on", "listen", "ipv6")).shows("saving IPv6 only", http.StatusOK)
	eventually(90*time.Second, func() bool { return !listens(kiosk, "443") && !listens(kiosk, "80") }, func() string {
		return "the kiosk still accepts connections at its IPv4 address 90 seconds after IPv6 only was saved"
	})
	say("the kiosk refuses connections at its IPv4 address once it listens on IPv6 only")
}

// Two cipher suites of TLS 1.3: one that FIPS mode does not allow, and one
// that it does.
const (
	chaCha20 = "TLS_CHACHA20_POLY1305_SHA256"
	aes256   = "TLS_AES_256_GCM_SHA384"
)

// fips turns FIPS 140-3 mode on or off on the Web Server page of a kiosk with
// the default settings, or finds that it held. Two clients that the mode does
// not allow, with nothing but X25519 or ChaCha20-Poly1305, are served without
// the mode and refused with it, in both cases beside one that it allows.
// TLS 1.2 and HTTP/3 are on with the mode, and HTTP/3 serves and refuses the
// same clients.
func fips(admin *browser, kiosk, mode string) {
	admin.signIn()
	enforced := func(on bool) {
		_, err := handshake(kiosk, kioskHost, 0, tls.X25519)
		want((err != nil) == on && (!on || strings.Contains(err.Error(), "handshake failure")), "a client with only X25519, FIPS mode %t: %v", on, err)
		served, said := offer(kiosk, chaCha20)
		want(served != on && (!on || strings.Contains(said, "alert number 40")), "a client with only ChaCha20-Poly1305, FIPS mode %t: served %t:\n%s", on, served, said)
		served, said = offer(kiosk, aes256)
		want(served, "a client with only AES-256-GCM, FIPS mode %t, is refused:\n%s", on, said)
		want(!on || overHTTP3(kiosk, aes256), "a client of HTTP/3 with only AES-256-GCM is refused in FIPS mode")
		want(!on || !overHTTP3(kiosk, chaCha20), "a client of HTTP/3 with only ChaCha20-Poly1305 is served in FIPS mode")
		_, err = handshake(kiosk, kioskHost, tls.VersionTLS12)
		want((err == nil) == on, "a client of TLS 1.2, FIPS mode %t: %v", on, err)
		p := admin.get("/admin/web")
		want(strings.Contains(p.body, "<dt>Approved mode</dt><dd>Verified</dd>") == on, "the Web Server page does not show whether FIPS mode, %t, is in force:\n%s", on, p.body)
	}
	form := url.Values{"tls": {"1.3"}, "group": {"x25519mlkem768", "secp256r1", "secp384r1"}, "compress": {"zstd", "gzip"}}
	switch mode {
	case "required":
		enforced(false)
		form.Set("tls", "1.2")
		form["suite"] = []string{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"}
		form.Set("http3", "on")
		form.Set("fips", "required")
		admin.post("/admin/web", form).shows("requiring FIPS mode", http.StatusOK)
		admin.applied("/admin/web")
		admin.confirm()
	case "off":
		enforced(true)
		// TLS 1.2 ends with the mode, which may shut a browser out.
		form.Add("group", "x25519")
		admin.post("/admin/web", form).shows("turning FIPS mode off", http.StatusOK)
		admin.applied("/admin/web")
		admin.confirm()
	}
	enforced(mode != "off")
	say("FIPS mode, %s: clients with only X25519 or ChaCha20-Poly1305 are refused exactly while it is in force", mode)
}

// lapsed finds that the root job restored the settings before an
// unconfirmed change, once the time to confirm it had passed, and that the
// Web server page says so.
func lapsed(admin *browser, kiosk string) {
	admin.signIn()
	limit := system.ConfirmWithin + 2*time.Minute
	// The web server restarts while the root job restores the settings, so
	// a request may meet a closed port.
	eventually(limit, func() bool {
		p, err := admin.try(http.MethodGet, "/admin/web", "", nil)
		return err == nil && strings.Contains(p.body, "Failed to keep the web server change: no browser confirmed it")
	}, func() string {
		return "the Web server page does not report the unconfirmed change as undone within " + limit.String()
	})
	agreed, err := handshake(kiosk, kioskHost, 0, tls.X25519)
	want(err == nil && agreed.CurveID == tls.X25519, "a classical client after the unconfirmed change was undone: error %v, group %v, want X25519", err, agreed.CurveID)
	agreed, err = handshake(kiosk, kioskHost, tls.VersionTLS12)
	want(err == nil && agreed.Version == tls.VersionTLS12, "TLS 1.2 after the unconfirmed change was undone: error %v, version %x", err, agreed.Version)
	served, said := offer(kiosk, chaCha20)
	want(served, "a client with only ChaCha20-Poly1305 is refused after unconfirmed FIPS mode was undone:\n%s", said)
	p := admin.get("/admin/web")
	want(!strings.Contains(p.body, `action="/admin/web/confirm"`), "the Web server page still asks to confirm a change that was undone")
	say("the root job restored the confirmed settings after nobody confirmed Require post-quantum and FIPS mode, and the page says so")
}

// updates runs an update check and then a manual update to the named release
// from the Updates page of a kiosk whose schedule is off.
func updates(admin *browser, version string) {
	admin.signIn()
	// An update check names the available release and builds nothing.
	p := admin.post("/admin/updates/check", url.Values{}).shows("starting an update check", http.StatusOK)
	// busy reports whether the page marks a run or a check as in progress.
	busy := func() bool { return strings.Contains(p.body, `class="running"`) }
	want(busy(), "the Updates page does not show the update check in progress after it was started:\n%s", p.body)
	// appears polls the page until wanted returns true.
	appears := func(patience time.Duration, failure string, wanted func() bool) {
		eventually(patience, func() bool { p = admin.get("/admin/updates"); return wanted() },
			func() string { return failure + ":\n" + p.body })
	}
	appears(20*time.Second, "the update check did not start within 20 seconds: the Updates page does not show \"Checking for package upgrades\"", func() bool {
		return strings.Contains(p.body, "Checking for package upgrades")
	})
	appears(2*time.Minute, "the Updates page did not show the available release as the result of the update check within 2 minutes", func() bool {
		return strings.Contains(p.body, "Update available: Belvedere "+version+".") && !busy()
	})
	// The list of components marks what the check found, and then what the
	// run brought.
	release := strings.TrimPrefix(version, "v")
	want(strings.Contains(p.body, ">"+release+" available</small>"), "the components on the Updates page do not name the release %s that the update check found:\n%s", version, p.body)
	p = admin.post("/admin/updates/run", url.Values{}).shows("starting an update run", http.StatusOK)
	want(busy(), "the Updates page does not show the update run in progress after it was started:\n%s", p.body)
	// The root job starts the update within seconds, not at the next minute,
	// and the page shows the run's output while it works.
	appears(20*time.Second, "the update run did not start within 20 seconds: the Updates page does not show \"Upgrading system packages\"", func() bool {
		return strings.Contains(p.body, "Upgrading system packages")
	})
	h := admin.until(10*time.Minute, "a version of release "+version, func(h health) bool { return strings.HasPrefix(h.Version, version+"-") })
	// The run writes its notes after the new release responds.
	appears(2*time.Minute, "the Updates page did not show within 2 minutes that the new version is running", func() bool {
		return strings.Contains(p.body, "<code>"+h.Version+"</code>") && strings.Contains(p.body, "<li>Belvedere "+version+" is running.</li>")
	})
	// The console shows only one run: the output of the earlier update
	// check is gone.
	want(!strings.Contains(p.body, "Update available: "), "the console on the Updates page still shows the output of the earlier update check (\"Update available: \"):\n%s", p.body)
	want(strings.Contains(p.body, "<td>"+release+`<small class="pass">updated from `), "the components on the Updates page do not name the release before %s:\n%s", version, p.body)
	say("an update run started from the Updates page installed version %s", h.Version)
}

// acmeName is the hostname of the lab's certificate from its ACME CA, in the
// zone that the target's BIND serves.
const acmeName = "kiosk.example.net"

// letsEncrypt sets up Let's Encrypt on the TLS Certificate page against the
// lab's Pebble and BIND; the CA demands root's external account binding. The
// root job installed the client with the kiosk and listed its DNS providers,
// so the page offers every provider before anything is saved, and the fields
// of a chosen one without saving. One form then takes the hostname and the
// provider's credentials: the name server and the TSIG key that the run
// keeps from the target. No page shows the key again. The form's test stops
// at the unaccepted agreement. Turning on with the agreement accepted does
// the rest: a test that orders and installs nothing, and after it the order
// of a certificate chained to the CA's root, which the root job installs.
func letsEncrypt(admin *browser, kiosk, target string) {
	want(target != "", "usage: driver play acme KIOSK TARGET")
	// The key as tsig-keygen writes it: key "NAME" { algorithm A; secret "S"; };
	key := state("tsig.key")
	keyName, algorithm, secret := between(key, `key "`, `"`), between(key, "algorithm ", ";"), between(key, `secret "`, `"`)
	want(keyName != "" && algorithm != "" && len(secret) >= 20, "the TSIG key that the run keeps names no key, no algorithm or no secret")
	admin.signIn()
	var p page
	hidden := func(what string, shown page) page {
		want(!strings.Contains(shown.body, secret) && !strings.Contains(shown.body, html.EscapeString(secret)), "%s contains the secret of the TSIG key", what)
		return shown
	}
	// The web server reloads when a certificate is installed, so a request
	// may meet a closed port; p keeps the last page that arrived.
	card := func(patience time.Duration, failure string, wanted func() bool) {
		eventually(patience, func() bool {
			next, err := admin.try(http.MethodGet, "/admin/certificate", "", nil)
			if err != nil {
				return false
			}
			p = hidden("the TLS Certificate page", next)
			return wanted()
		},
			func() string { return failure + ":\n" + p.body })
	}
	// Nothing is saved yet: the page lists the client's providers, which the
	// root job wrote in the minute after it installed the client.
	const unsaved, chosen = `name="name" value=""`, `<option value="dnsupdate" selected>`
	card(3*time.Minute, "the card did not list the ACME client's DNS providers within 3 minutes", func() bool {
		return p.StatusCode == http.StatusOK && strings.Contains(p.body, `<option value="cloudflare">`)
	})
	want(strings.Contains(p.body, unsaved) && strings.Contains(p.body, chosen) && strings.Contains(p.body, "<dt>Method</dt><dd>Manual</dd>"),
		"the card of a kiosk without Let's Encrypt has a saved hostname, or does not open on the default DNS provider:\n%s", p.body)
	// A variable that names a file is not offered: the key is entered as
	// its name, algorithm and secret.
	for _, variable := range []string{"DNSUPDATE_NAMESERVER", "DNSUPDATE_TSIG_KEY", "DNSUPDATE_TSIG_ALGORITHM", "DNSUPDATE_TSIG_SECRET"} {
		want(strings.Contains(p.body, `type="password" name="var.`+variable+`"`), "the card has no password field for the variable %s:\n%s", variable, p.body)
	}
	want(!strings.Contains(p.body, "DNSUPDATE_TSIG_FILE") && !strings.Contains(p.body, "A value is saved"),
		"the card offers a variable that names a file, or marks a value as saved before one is entered:\n%s", p.body)
	want(!strings.Contains(p.body, `name="terms"`), "the card offers an agreement before a test asked the CA for its own:\n%s", p.body)

	// Choosing another provider shows its fields and saves nothing, the
	// hostname sent with it included.
	shown := hidden("the answer to a chosen DNS provider", admin.post("/admin/certificate/acme", url.Values{"preview": {"provider"}, "name": {acmeName},
		"method": {""}, "provider": {"cloudflare"}, "var.DNSUPDATE_TSIG_SECRET": {secret}})).shows("choosing another DNS provider", http.StatusOK)
	want(strings.Contains(shown.body, `type="password" name="var.CF_DNS_API_TOKEN"`) && strings.Contains(shown.body, `<option value="cloudflare" selected>`) &&
		strings.Contains(shown.body, `name="name" value="`+acmeName+`"`) && !strings.Contains(shown.body, `name="var.DNSUPDATE_`),
		"the answer to a chosen DNS provider does not show its fields alone, beside the hostname as it was sent:\n%s", shown.body)
	card(30*time.Second, "the TLS Certificate page did not open within 30 seconds", func() bool { return p.StatusCode == http.StatusOK })
	want(strings.Contains(p.body, unsaved) && strings.Contains(p.body, chosen) && strings.Contains(p.body, "<dt>Method</dt><dd>Manual</dd>"),
		"choosing a DNS provider saved the hostname or the provider:\n%s", p.body)

	// Get certificate, pressed before the CA has named its agreement, brings
	// the agreement: nothing is turned on that nobody accepted.
	form := url.Values{"do": {"on"}, "name": {acmeName}, "contact": {"it@example.com"}, "method": {""}, "provider": {"dnsupdate"},
		"var.DNSUPDATE_NAMESERVER": {net.JoinHostPort(target, "53")}, "var.DNSUPDATE_TSIG_KEY": {keyName},
		"var.DNSUPDATE_TSIG_ALGORITHM": {algorithm}, "var.DNSUPDATE_TSIG_SECRET": {secret}}
	hidden("the answer to the saved form", admin.post("/admin/certificate/acme", form)).shows("asking for a certificate from Let's Encrypt with the credentials of the DNS provider, before its agreement is known", http.StatusOK)
	// The values are sent once: every later form leaves the fields blank,
	// which keeps them.
	for name := range form {
		if strings.HasPrefix(name, "var.") {
			form.Del(name)
		}
	}
	card(3*time.Minute, "the first test did not report the CA's subscriber agreement within 3 minutes", func() bool {
		return strings.Contains(p.body, `name="terms" value="`)
	})
	want(strings.Count(p.body, "A value is saved. Leave blank to keep it.") == 4, "the card does not mark exactly the 4 entered values as saved:\n%s", p.body)
	for _, step := range []string{"Hostname", "Credentials", "Challenge name"} {
		want(strings.Contains(p.body, "<span>"+step+": passed</span>"), "the first test does not report the step %s as passed:\n%s", step, p.body)
	}
	// The saved provider stays the chosen one, and root's binding is noted.
	want(strings.Contains(p.body, chosen) && strings.Contains(p.body, `<option value="cloudflare">`) &&
		strings.Contains(p.body, "<dt>Account binding</dt><dd>Configured</dd>"), "the card does not list lego's providers and the binding:\n%s", p.body)
	want(strings.Contains(p.body, "<span>Subscriber agreement: ") && !strings.Contains(p.body, "<span>Certificate authority: passed</span>") &&
		!strings.Contains(p.body, "<dt>Status</dt><dd>Enabled</dd>"), "the first test does not stop at the CA's agreement, or certificates are on before it is accepted:\n%s", p.body)
	want(strings.Contains(p.body, `<button class="primary" name="do" value="on">`), "the card does not offer a certificate once the CA named its agreement:\n%s", p.body)
	// With the agreement accepted, the same button asks for the test that
	// has not passed, and the order follows it without another step.
	terms := html.UnescapeString(between(p.body, `name="terms" value="`, `"`))
	form.Set("terms", terms)
	form.Set("do", "on")
	admin.acceptAlso([]byte(state("pebble-root.pem")), acmeName)
	admin.post("/admin/certificate/acme", form).shows("turning on certificates from Let's Encrypt with the subscriber agreement accepted", http.StatusOK)
	card(3*time.Minute, "the test that turning on asked for did not pass within 3 minutes", func() bool {
		return strings.Contains(p.body, "<span>Test: passed, ")
	})
	want(!strings.Contains(p.body, "<dt>Installed</dt>"),
		"a test installed its certificate:\n%s", p.body)
	card(4*time.Minute, "the ordered certificate was not installed within 4 minutes of the test", func() bool {
		return strings.Contains(p.body, "<dt>Installed</dt>")
	})
	want(strings.Contains(p.body, "<dt>Next attempt</dt>") && strings.Contains(p.body, "<dd>lego 5."), "the card does not show the next attempt and the client:\n%s", p.body)
	want(strings.Contains(p.body, "<span>Order: passed, ") && strings.Contains(p.body, "<span>Install: active since "),
		"the progress does not end with the order that passed and the certificate in force:\n%s", p.body)

	// A client that trusts only the CA's root reaches the kiosk under the
	// hostname.
	roots := x509.NewCertPool()
	want(roots.AppendCertsFromPEM([]byte(state("pebble-root.pem"))), "the CA's root certificate cannot be read")
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 10 * time.Second}, "tcp", net.JoinHostPort(kiosk, "443"),
		&tls.Config{ServerName: acmeName, RootCAs: roots, MinVersion: tls.VersionTLS13})
	want(err == nil, "a client that trusts only the CA's root could not connect as %s: %v", acmeName, err)
	leaf := conn.ConnectionState().PeerCertificates[0]
	conn.Close()
	want(slices.Equal(leaf.DNSNames, []string{acmeName}), "the served certificate names %v, want only %s", leaf.DNSNames, acmeName)
	say("the TLS Certificate page listed the ACME client's DNS providers before anything was saved and showed another one's fields without saving; the credentials of the DNS provider were entered with the hostname, and no page showed one of them again; a DNS-01 test against the lab's ACME CA, which demands an account binding, stopped at its agreement; turned on with the agreement accepted, a test passed and installed nothing, and the root job ordered, checked and installed %s, served under that name and chained to the CA's root", acmeName)
}

// letsEncryptHTTP tests HTTP-01 on a kiosk that letsEncrypt set up: the CA
// asks at port 80, and Caddy passes that on to the client. It is a scene of
// its own because the root job removes the DNS provider's credential file
// once another method is saved, and the run inspects that file between the
// two.
func letsEncryptHTTP(admin *browser) {
	// The kiosk serves the certificate that letsEncrypt had installed.
	admin.acceptAlso([]byte(state("pebble-root.pem")), acmeName)
	admin.signIn()
	p := admin.get("/admin/certificate").returned("the TLS Certificate page", http.StatusOK)
	terms := html.UnescapeString(between(p.body, `name="terms" value="`, `"`))
	want(terms != "", "the card of a kiosk with Let's Encrypt turned on does not name the subscriber agreement:\n%s", p.body)
	form := url.Values{"do": {"test"}, "name": {acmeName}, "contact": {"it@example.com"}, "method": {"http"}, "provider": {"dnsupdate"}, "terms": {terms}}
	admin.post("/admin/certificate/acme", form).shows("testing HTTP-01 validation", http.StatusOK)
	// The page shows the DNS-01 test until this one has ended, and only that
	// one has the step of the challenge name.
	eventually(3*time.Minute, func() bool {
		next, err := admin.try(http.MethodGet, "/admin/certificate", "", nil)
		if err != nil {
			return false
		}
		p = next
		return !strings.Contains(p.body, "<span>Challenge name: ") && (strings.Contains(p.body, "<span>Test: passed, ") || strings.Contains(p.body, "<span>Test order: "))
	},
		func() string { return "the HTTP-01 test did not finish within 3 minutes:\n" + p.body })
	want(strings.Contains(p.body, "<span>Test: passed, "), "the HTTP-01 test did not pass:\n%s", p.body)
	// The fields of the DNS provider stay in the page, which a browser
	// hides under HTTP-01, with the saved values for the way back.
	want(strings.Count(p.body, "A value is saved. Leave blank to keep it.") == 4, "the card with HTTP-01 chosen does not mark the 4 saved values of the DNS provider:\n%s", p.body)

	admin.post("/admin/certificate/acme", url.Values{"do": {"renew"}}).shows("asking for a renewal when due", http.StatusOK)
	admin.post("/admin/certificate/acme", url.Values{"do": {"pause"}}).shows("pausing automatic renewal", http.StatusOK)
	say("an HTTP-01 test of %s passed through Caddy at port 80", acmeName)
}

// between returns the text of body between the first start and the end
// after it.
func between(body, start, end string) string {
	_, rest, _ := strings.Cut(body, start)
	text, _, _ := strings.Cut(rest, end)
	return text
}

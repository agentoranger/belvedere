package admin

import (
	"html"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/system"
	"github.com/agentoranger/belvedere/internal/web"
)

// webForm is the Web Server page's form with the defaults selected, as a
// browser sends it.
func webForm(changes url.Values) url.Values {
	form := url.Values{"tls": {"1.3"}, "group": {"x25519mlkem768", "x25519", "secp256r1", "secp384r1"}, "pqc": {"prefer"},
		"compress": {"zstd", "gzip"}, "http": {""}, "hsts": {"on"}, "hsts_age": {"31536000"}}
	for name, values := range changes {
		if form.Del(name); values != nil {
			form[name] = values
		}
	}
	return form
}

// The header's three choices are saved as they are selected. A new
// installation shows one year; one whose root job reports choices without a
// header shows the header that its release sent, and keeps it when a page of
// that release, which has none of the fields, is saved.
func TestWebServerPageSavesTheHSTSChoices(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	body := f.request("GET", "/admin/web", session, nil).Body.String()
	for _, want := range []string{
		`<input type="checkbox" name="hsts" checked> Enable HSTS`, `<option value="31536000" selected>1 year</option>`,
		`<input type="checkbox" name="hsts_subdomains"> Include subdomains`, `<option value="3600">1 hour</option><option value="86400">1 day</option><option value="604800">7 days</option>`,
		`<option value="2592000">30 days</option><option value="15552000">6 months</option>`, `<option value="63072000">2 years</option>`,
		"Disabling HSTS sends <code>max-age=0</code>, which clears the policy.", "Restoring settings does not clear an HSTS policy in a browser.",
		"A parent domain's HSTS policy for subdomains still applies.", "Browsers ignore the HSTS header after a certificate warning.",
		`<fieldset class="switched">` + "\n      <legend>HTTP Strict Transport Security</legend>",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page of a new installation lacks %q", want)
		}
	}
	if strings.Contains(body, "preload") {
		t.Error("the page offers preloading")
	}
	for _, c := range []struct {
		what   string
		form   url.Values
		header string
	}{
		{"one day with subdomains", webForm(url.Values{"hsts_age": {"86400"}, "hsts_subdomains": {"on"}}), "max-age=86400; includeSubDomains"},
		{"disabled", webForm(url.Values{"hsts": nil}), "max-age=0"},
		{"two years with subdomains", webForm(url.Values{"hsts_age": {"63072000"}, "hsts_subdomains": {"on"}}), web.EarlierHSTS},
		{"the defaults restored", url.Values{"defaults": {"1"}}, "max-age=31536000"},
	} {
		if w := f.request("POST", "/admin/web", session, c.form); w.Code != http.StatusOK || f.system.Request().Web.StrictTransport() != c.header {
			t.Errorf("%s: status %d and the header %q saved, want 200 and %q", c.what, w.Code, f.system.Request().Web.StrictTransport(), c.header)
		}
	}
	serial := f.system.Request().Serial
	for what, form := range map[string]url.Values{
		"a duration that is not listed": webForm(url.Values{"hsts_age": {"31536001"}}),
		"a duration that is no number":  webForm(url.Values{"hsts_age": {"1y"}}),
		"no duration":                   webForm(url.Values{"hsts_age": {""}}),
	} {
		w := f.request("POST", "/admin/web", session, form)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "Maximum age must be one of the listed durations.") || f.system.Request().Serial != serial {
			t.Errorf("%s: status %d, want 400, the reason and nothing saved", what, w.Code)
		}
	}
	// A preview shows the header, and saves nothing.
	w := f.request("POST", "/admin/web", session, webForm(url.Values{"hsts_age": {"3600"}, "preview": {"1"}}))
	if !strings.Contains(w.Body.String(), "<dt>HSTS header</dt><dd><code>max-age=3600</code></dd>") || f.system.Request().Serial != serial {
		t.Errorf("a preview of one hour lacks the header, or saved it")
	}

	// An installation that an earlier release set up.
	upgraded := setup(t)
	session = upgraded.signIn()
	earlier := system.Defaults().Web.Earlier()
	upgraded.rootStatus(system.Status{Caddy: "v2.11.9", Web: system.WebState{Active: &earlier}})
	body = upgraded.request("GET", "/admin/web", session, nil).Body.String()
	for _, want := range []string{
		`<input type="checkbox" name="hsts" checked> Enable HSTS`, `<option value="63072000" selected>2 years</option>`,
		`<input type="checkbox" name="hsts_subdomains" checked> Include subdomains`,
		"<dt>HSTS header</dt><dd><code>max-age=63072000; includeSubDomains</code></dd>",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page of an upgraded installation lacks %q", want)
		}
	}
	old := webForm(url.Values{"hsts": nil, "hsts_age": nil, "http3": {"on"}})
	if w := upgraded.request("POST", "/admin/web", session, old); w.Code != http.StatusOK || !upgraded.system.Request().Web.HTTP3 ||
		upgraded.system.Request().Web.StrictTransport() != web.EarlierHSTS || upgraded.system.Request().Web.HSTS != "" {
		t.Errorf("a form without the header's fields: status %d and %+v saved, want the setting saved and the header kept", w.Code, upgraded.system.Request().Web)
	}
	// The page as it is shown, saved unchanged, keeps the header too.
	shown := webForm(url.Values{"hsts_age": {"63072000"}, "hsts_subdomains": {"on"}, "http3": {"on"}})
	if w := upgraded.request("POST", "/admin/web", session, shown); w.Code != http.StatusOK || upgraded.system.Request().Web.HSTS != "" {
		t.Errorf("the upgraded installation's page saved unchanged: status %d and %+v saved, want the header as it was", w.Code, upgraded.system.Request().Web)
	}
}

// Port 80 has three settings. It cannot be disabled while Let's Encrypt
// validates over it, nor that validation chosen while it is disabled: each
// page refuses with what to change on the other.
func TestWebServerPageSavesThePort80Setting(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	body := f.request("GET", "/admin/web", session, nil).Body.String()
	for _, want := range []string{
		`<input type="radio" name="http" value="" checked> Redirect to HTTPS (default)`,
		`<input type="radio" name="http" value="acme"> ACME challenges only <small>Every other request receives 404.</small>`,
		`<input type="radio" name="http" value="off"> Disabled <small>HTTP-01 validation requires port 80.</small>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	w := f.request("POST", "/admin/web", session, webForm(url.Values{"http": {"acme"}}))
	if w.Code != http.StatusOK || f.system.Request().Web.HTTP != system.HTTPChallenges || !strings.Contains(w.Body.String(), `name="http" value="acme" checked`) {
		t.Errorf("challenges only: status %d and %q saved", w.Code, f.system.Request().Web.HTTP)
	}
	if w := f.request("POST", "/admin/web", session, webForm(url.Values{"http": {"redirect"}})); w.Code != http.StatusBadRequest {
		t.Errorf("a setting that does not exist: status %d, want 400", w.Code)
	}
	w = f.request("POST", "/admin/web", session, webForm(url.Values{"http": {"off"}, "preview": {"1"}}))
	if !strings.Contains(w.Body.String(), "<dt>Port 80</dt><dd>Disabled</dd>") || !strings.Contains(w.Body.String(), "<dt>Listening ports</dt><dd>443/tcp</dd>") {
		t.Error("a preview of port 80 disabled does not show it")
	}

	if err := f.system.SaveACME(system.ACME{Name: "kiosk.example.com", Method: system.MethodHTTP}); err != nil {
		t.Fatal(err)
	}
	serial := f.system.Request().Serial
	w = f.request("POST", "/admin/web", session, webForm(url.Values{"http": {"off"}}))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `role="alert">`+html.EscapeString(string(system.PortClosed))) || f.system.Request().Serial != serial {
		t.Errorf("port 80 disabled beside HTTP-01: status %d, want 400, the reason and nothing saved", w.Code)
	}
	if w := f.request("POST", "/admin/web", session, webForm(url.Values{"http": {"acme"}})); w.Code != http.StatusOK {
		t.Errorf("challenges only beside HTTP-01: status %d, want 200", w.Code)
	}
	// The other direction, on the TLS Certificate page.
	if err := f.system.SaveACME(system.ACME{Name: "kiosk.example.com", Method: system.MethodPersist}); err != nil {
		t.Fatal(err)
	}
	if w := f.request("POST", "/admin/web", session, webForm(url.Values{"http": {"off"}})); w.Code != http.StatusOK {
		t.Fatalf("port 80 disabled beside another method: status %d", w.Code)
	}
	serial = f.system.Request().Serial
	w = f.request("POST", "/admin/certificate/acme", session, url.Values{"do": {"test"}, "name": {"kiosk.example.com"}, "method": {system.MethodHTTP}})
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), html.EscapeString(string(system.PortClosed))) || f.system.Request().ACME.Method != system.MethodPersist ||
		f.system.Request().Serial != serial {
		t.Errorf("HTTP-01 chosen beside a disabled port: status %d and the method %q saved, want 400, the reason and nothing saved", w.Code, f.system.Request().ACME.Method)
	}
}

// A matching server name is a choice of the Hostnames card. It is refused
// from a page opened by IP address, for which a browser names no server, and
// saving it says that the change must be confirmed, and why.
func TestWebServerPageSavesTheServerNameChoice(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	defaults := system.Defaults().Web
	f.rootStatus(system.Status{Caddy: "v2.11.9", Web: system.WebState{Active: &defaults}})
	body := f.request("GET", "/admin/web", session, nil).Body.String()
	for _, want := range []string{
		`<input type="checkbox" name="strict_sni"> Require matching TLS server name (SNI)`,
		"A required TLS server name is recommended when every listed hostname is a DNS name.", "It refuses clients that connect by IP address.",
		"<dt>TLS server name</dt><dd>Not required</dd>", "<dt>Hostnames</dt><dd class=\"lines\">Any</dd>",
		"Every setting of this page returns to its default.", "Any hostname is answered, from any network.", "No client certificate is asked for.",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	strict := webForm(url.Values{"strict_sni": {"on"}})
	byAddress := func(r *http.Request) { r.Host = "192.0.2.5" }
	w := f.request("POST", "/admin/web", session, strict, byAddress, func(r *http.Request) { r.Header.Set("Origin", "https://192.0.2.5") })
	if w.Code != http.StatusBadRequest || f.system.Request().Web.StrictSNI ||
		!strings.Contains(w.Body.String(), "Failed to save the settings: this page was opened by the IP address 192.0.2.5, and a browser sends no TLS server name for an address.") {
		t.Errorf("a server name required from a page opened by address: status %d, want 400 and nothing saved", w.Code)
	}
	listed := webForm(url.Values{"strict_sni": {"on"}, "restrict": {"on"}, "names": {"visitor.example.com 192.0.2.5"}})
	if w := f.request("POST", "/admin/web", session, listed); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "server name") {
		t.Errorf("a server name required beside a listed address: status %d, want 400", w.Code)
	}
	// A preview says what the settings refuse, and that they need a confirmation.
	preview := webForm(url.Values{"strict_sni": {"on"}, "restrict": {"on"}, "names": {"visitor.example.com"}, "preview": {"1"}})
	w = f.request("POST", "/admin/web", session, preview)
	for _, want := range []string{
		"<dt>TLS server name</dt><dd>Must match the Host header</dd>", `<dt>Hostnames</dt><dd class="lines"><code>visitor.example.com</code></dd>`,
		`<dt>Refuses</dt><dd class="lines"><span>requests for a hostname or address that is not listed</span>` +
			`<span>requests whose Host header is not the TLS server name, and clients that connect by IP address</span></dd>`,
		"Saving these settings requires confirmation within 3 minutes.",
	} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("the preview lacks %q", want)
		}
	}
	if w := f.request("POST", "/admin/web", session, webForm(url.Values{"http3": {"on"}, "preview": {"1"}})); strings.Contains(w.Body.String(), "<dt>Refuses</dt>") ||
		strings.Contains(w.Body.String(), "requires confirmation") {
		t.Error("a preview of a change that refuses nothing says that it does")
	}
	w = f.request("POST", "/admin/web", session, strict)
	if w.Code != http.StatusOK || !f.system.Request().Web.StrictSNI || !strings.Contains(w.Body.String(), `name="strict_sni" checked`) ||
		!strings.Contains(w.Body.String(), "These settings refuse requests whose Host header is not the TLS server name, and clients that connect by IP address, "+
			"which the current settings accept. After the restart, select Confirm on this page within 3 minutes, or the previous settings are restored.") {
		t.Errorf("a server name required: status %d and %+v saved, want it saved with the notice of the confirmation", w.Code, f.system.Request().Web)
	}
}

// The Verification card asks the root job for a proof or for another look
// at the web server's program, shows what is known of the program and when,
// the configuration in force, and what the proof made. A choice about which
// the program gave no answer cannot be selected, and says what to do.
func TestWebServerPageVerificationCard(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	body := f.request("GET", "/admin/web", session, nil).Body.String()
	for _, want := range []string{
		`<button name="do" value="verify">`, "<span>Verify now</span>", `<button name="do" value="refresh">`, "<span>Refresh capabilities</span>",
		`<form method="post" action="/admin/web/check" class="actions">`, `id="settings" data-guard="/admin/web/">`, `<section class="card verified" id="verified">`,
		`<button form="settings" class="primary">`, `<button form="settings" name="preview" value="1">`, `<button form="settings" name="defaults" value="1">`,
		"<dt>Capabilities</dt><dd>Unknown &middot; Caddy 2.11 assumed</dd>", "<summary>View configuration</summary>", "<dt>Last verified</dt><dd>Never</dd>",
		"<summary>Active configuration</summary>", "The settings in force are reported within one minute.", "<summary>Recovery instructions</summary>",
		// The sections' buttons say nothing yet, and the first is selected.
		`<fieldset class="sections" id="sections">`, `<label><input type="radio" name="view" value="hosts" checked> <span>Hostnames</span></label>`,
		`<label><input type="radio" name="view" value="tls"> <span>TLS</span></label>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page before the root job's first answer lacks %q", want)
		}
	}
	// Inside the settings' form, a selected section would be unsaved input.
	if before, _, _ := strings.Cut(body, `<fieldset class="sections"`); strings.Count(before, "<form") != strings.Count(before, "</form>") {
		t.Error("the sections' buttons are inside a form")
	}
	if strings.Contains(body, `id="configuration"`) {
		t.Error("the page shows a configuration before the root job copied one")
	}

	for do, c := range map[string]struct {
		said, logged string
		serial       func(system.Request) int64
	}{
		"verify":  {"Successfully requested a verification.", `"changed":"web server verification"`, func(r system.Request) int64 { return r.VerifyNow }},
		"refresh": {"Successfully requested the web server&#39;s capabilities.", `"changed":"web server capabilities"`, func(r system.Request) int64 { return r.RefreshNow }},
	} {
		before := f.system.Request()
		w := f.request("POST", "/admin/web/check", session, url.Values{"do": {do}})
		after := f.system.Request()
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), c.said+" The result appears under Verification within one minute, or after a running update.") ||
			after.Serial != before.Serial+1 || c.serial(after) != after.Serial || !strings.Contains(f.logs.String(), c.logged) ||
			!strings.Contains(w.Body.String(), `id="answer" data-live="2">`) || !strings.Contains(w.Body.String(), `id="verified" data-live="2"`) ||
			!strings.Contains(w.Body.String(), `id="sections" data-live="2"`) {
			t.Errorf("%s: status %d, request %+v, want 200, the notice, the request at the next serial, and the card and the sections' buttons following it", do, w.Code, after)
		}
		// Asked again before the answer, it is the same request.
		if w := f.request("POST", "/admin/web/check", session, url.Values{"do": {do}}); w.Code != http.StatusOK || f.system.Request().Serial != after.Serial {
			t.Errorf("%s asked twice: status %d and serial %d, want 200 and one request", do, w.Code, f.system.Request().Serial)
		}
		if after.Web.StrictTransport() != before.Web.StrictTransport() || len(after.Web.Groups) != len(before.Web.Groups) {
			t.Errorf("%s changed the settings", do)
		}
	}
	serial := f.system.Request().Serial
	for what, form := range map[string]url.Values{"no action": {}, "an unknown action": {"do": {"restart"}}} {
		if w := f.request("POST", "/admin/web/check", session, form); w.Code != http.StatusBadRequest || f.system.Request().Serial != serial ||
			!strings.Contains(w.Body.String(), "Failed to start the check: select Verify now or Refresh capabilities.") {
			t.Errorf("%s: status %d, want 400 and no request", what, w.Code)
		}
	}

	// What the root job reports.
	asked := f.now.Add(-2 * time.Hour)
	caps := system.Capabilities{Caddy: "v2.11.9", Go: "go1.27.4", At: asked,
		Groups: []string{"x25519mlkem768", "x25519", "secp256r1", "secp384r1", "secp521r1"}, Suites: system.Values(system.Suites)}
	choices := system.Defaults().Web
	choices.HTTP3 = true
	proof := &system.Verification{At: f.now, Version: "TLS 1.3", Group: "x25519mlkem768", Fingerprint: strings.Repeat("ab", 32), Checks: 14, Requests: 5, QUIC: system.QUICPassed}
	f.rootStatus(system.Status{Caddy: "v2.11.9", Web: system.WebState{Capabilities: caps, Active: &choices, Verified: proof}})
	if err := os.WriteFile(filepath.Join(f.answers, system.ConfigFile), []byte("https:// {\n\t# <the site>\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	body = f.request("GET", "/admin/web", session, nil).Body.String()
	for _, want := range []string{
		"<dt>Capabilities</dt><dd>Confirmed &middot; ", "Passed</span> &middot; 14 handshakes &middot; 5 HTTP requests</dd>",
		"<dt>HTTP/3</dt><dd>Advertised &middot; QUIC verified locally</dd>",
		`<div class="output file"><pre id="configuration">https:// {` + "\n\t# &lt;the site&gt;\n}\n</pre></div>", `data-copy="configuration"`,
		"<span>Hostnames</span><small>Any hostname</small></label>", "<span>Client Certificates</span><small>Disabled</small></label>",
		"<span>Networks</span><small>All networks</small></label>", "<span>HTTP</span><small>Port 80: Redirect</small></label>", "<span>TLS</span><small>TLS 1.3</small></label>",
		`name="group" value="secp256r1mlkem768" disabled> NIST P-256 &#43; ML-KEM-768 <small>Unsupported by the installed web server.</small>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page with every answer lacks %q", want)
		}
	}
	proof.QUIC = system.QUICUntested
	caps.Unsure, caps.Problem = []string{"secp256r1mlkem768"}, "The web server gave no definite answer about secp256r1mlkem768. It is asked again within one minute."
	f.rootStatus(system.Status{Caddy: "v2.11.9", Web: system.WebState{Capabilities: caps, Active: &choices, Verified: proof}})
	body = f.request("GET", "/admin/web", session, nil).Body.String()
	for _, want := range []string{
		`<dt>Capabilities</dt><dd><span class="due">Stale</span> &middot; `, "<dt>HTTP/3</dt><dd>Advertised &middot; Connectivity not tested</dd>",
		`<p class="notice">The web server gave no definite answer about secp256r1mlkem768. It is asked again within one minute.</p>`,
		`name="group" value="secp256r1mlkem768" disabled> NIST P-256 &#43; ML-KEM-768 <small>Not determined yet. Select Refresh capabilities.</small>`,
		`name="group" value="secp384r1mlkem1024" disabled> NIST P-384 &#43; ML-KEM-1024 <small>Unsupported by the installed web server.</small>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page with an open answer lacks %q", want)
		}
	}
	w := f.request("POST", "/admin/web", session, webForm(url.Values{"group": {"x25519mlkem768", "secp256r1mlkem768", "x25519"}}))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "is not determined yet. Select Refresh capabilities, then save again.") {
		t.Errorf("a group without a definite answer saved: status %d, want 400 and what to do", w.Code)
	}
	caps.At = time.Time{}
	f.rootStatus(system.Status{Caddy: "v2.11.9", Web: system.WebState{Capabilities: caps, Active: &choices}})
	if body := f.request("GET", "/admin/web", session, nil).Body.String(); !strings.Contains(body, `<span class="due">Stale</span> &middot; never confirmed</dd>`) ||
		strings.Contains(body, "<dt>HTTP/3</dt>") {
		t.Error("the page of a program that never answered everything lacks \"never confirmed\", or shows a QUIC result without a proof")
	}
}

// A section's button says what is in force there in one line, or in a line
// for each audience where the two differ, and nothing before the root job
// has reported it.
func TestWebServerSectionsSayWhatIsInForce(t *testing.T) {
	t.Parallel()
	names, networks := []string{"visitor.example.com", "kiosk.example.com", "tablet.example.com"}, []string{"192.0.2.0/24"}
	for want, in := range map[string]*system.Effective{
		"Hostnames: | Client Certificates: | Networks: | HTTP: | TLS:":                                                              nil,
		"Hostnames: Any hostname | Client Certificates: Disabled | Networks: All networks | HTTP: Port 80: Redirect | TLS: TLS 1.3": {Names: names[:1]},
		"Hostnames: 1 hostname | Client Certificates: Required | Networks: Listed networks | HTTP: Port 80: ACME only | TLS: TLS 1.3, TLS 1.2": {
			Restrict: true, Names: names[:1], StaffClients: system.ClientsRequired, KioskClients: system.ClientsRequired, Staff: networks, Guests: networks,
			HTTP: system.HTTPChallenges, TLS12: true},
		"Hostnames: 3 separate hostnames | Client Certificates: Administration: Required; Guest kiosk: Optional | " +
			"Networks: Administration: Listed; Guest kiosk: All | HTTP: Port 80: Disabled | TLS: TLS 1.3, FIPS": {
			Restrict: true, Names: names, Split: true, StaffNames: names[:1], KioskNames: names[1:], StaffClients: system.ClientsRequired,
			KioskClients: system.ClientsOptional, Staff: networks, HTTP: system.HTTPOff, FIPS: true},
		"Hostnames: 2 hostnames | Client Certificates: Administration: Disabled; Guest kiosk: Required | " +
			"Networks: Administration: All; Guest kiosk: Listed | HTTP: Port 80: Redirect | TLS: TLS 1.3, TLS 1.2, FIPS": {
			Restrict: true, Names: names[:2], KioskClients: system.ClientsRequired, Guests: networks, TLS12: true, FIPS: true},
	} {
		var said []string
		for _, section := range sections(in) {
			said = append(said, strings.TrimSpace(section.Name+": "+strings.Join(section.Now, "; ")))
		}
		if got := strings.Join(said, " | "); got != want {
			t.Errorf("the sections of %+v say %q, want %q", in, got, want)
		}
	}
}

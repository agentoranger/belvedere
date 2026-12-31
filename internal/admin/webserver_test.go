package admin

import (
	"html"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/certs"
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
		"<legend>HTTP Strict Transport Security</legend>\n    <div class=\"stack switched\">",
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
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "Max age must be one of the listed durations.") || f.system.Request().Serial != serial {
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
	upgraded.rootStatus(system.Status{Web: system.WebState{Active: &earlier}})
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
	f.rootStatus(system.Status{Web: system.WebState{Active: &defaults}})
	body := f.request("GET", "/admin/web", session, nil).Body.String()
	for _, want := range []string{
		`<input type="checkbox" name="strict_sni"> Require matching TLS server name (SNI)`,
		"Require the server name when every hostname is a DNS name.", "It refuses clients that connect by IP address.",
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
		"Saving these settings requires confirmation within " + counted(int(system.ConfirmWithin/time.Minute), "minute") + ".",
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
		!strings.Contains(w.Body.String(), "No longer accepted: requests whose Host header is not the TLS server name, and clients that connect by IP address.") ||
		!strings.Contains(w.Body.String(), "After the restart, select Confirm on this page within 3 minutes, or the previous settings are restored.") {
		t.Errorf("a server name required: status %d and %+v saved, want it saved with the notice of the confirmation", w.Code, f.system.Request().Web)
	}
}

// HTTP/1.1, HTTP/2 and HTTP/3 are three boxes, and one of the first two stays
// ticked. Taking one of the two away waits for the browser's confirmation. A
// form of an earlier release's page, which lists neither, keeps what is saved.
func TestWebServerPageSavesTheHTTPVersions(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	defaults := system.Defaults().Web
	f.rootStatus(system.Status{Web: system.WebState{Active: &defaults}})
	body := f.request("GET", "/admin/web", session, nil).Body.String()
	for _, want := range []string{
		"<legend>HTTP Versions</legend>",
		`<input type="checkbox" name="http1" checked> HTTP/1.1 <small>For clients and proxies without HTTP/2.</small>`,
		`<input type="checkbox" name="http2" checked> HTTP/2</label>`,
		`<input type="checkbox" name="http3"> HTTP/3 <small>Listens on UDP port 443.</small>`,
		`<input type="hidden" name="versions" value="1">`,
		"<dt>HTTP versions</dt><dd>HTTP/1.1, HTTP/2</dd>",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	versions := func(ticked ...string) url.Values {
		form := webForm(url.Values{"versions": {"1"}})
		for _, name := range ticked {
			form.Set(name, "on")
		}
		return form
	}
	saved := func() [3]bool {
		w := f.system.Request().Web
		return [3]bool{!w.NoHTTP1, !w.NoHTTP2, w.HTTP3}
	}

	// A preview says which clients the settings refuse, and saves nothing.
	preview := versions("http2", "http3")
	preview.Set("preview", "1")
	w := f.request("POST", "/admin/web", session, preview)
	for _, want := range []string{
		"<dt>HTTP versions</dt><dd>HTTP/2, HTTP/3</dd>", `<dt>Refuses</dt><dd class="lines"><span>clients without HTTP/2</span></dd>`,
		`name="http1"> HTTP/1.1`, `name="http2" checked> HTTP/2`, `name="http3" checked> HTTP/3`,
	} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("the preview without HTTP/1.1 lacks %q", want)
		}
	}
	if saved() != [3]bool{true, true, false} {
		t.Errorf("the preview saved HTTP/1.1, HTTP/2 and HTTP/3 as %v", saved())
	}
	// HTTP/3 is reached only after one of the other two.
	serial := f.system.Request().Serial
	w = f.request("POST", "/admin/web", session, versions("http3"))
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "HTTP/1.1 or HTTP/2 must be enabled.") || f.system.Request().Serial != serial ||
		!strings.Contains(w.Body.String(), `name="http1"> HTTP/1.1`) || !strings.Contains(w.Body.String(), `name="http3" checked> HTTP/3`) {
		t.Errorf("HTTP/3 alone: status %d, want 400, the reason, the form as it was sent and nothing saved", w.Code)
	}
	for _, c := range []struct {
		what string
		form url.Values
		want [3]bool
		lost string
	}{
		{"HTTP/2 and HTTP/3", versions("http2", "http3"), [3]bool{false, true, true}, "No longer accepted: clients without HTTP/2."},
		// The page of an earlier release has the box of HTTP/3 alone.
		{"a form that lists neither version", webForm(nil), [3]bool{false, true, false}, "No longer accepted: clients without HTTP/2."},
		{"a form that lists neither, with HTTP/3", webForm(url.Values{"http3": {"on"}}), [3]bool{false, true, true}, "No longer accepted: clients without HTTP/2."},
		{"HTTP/1.1 alone", versions("http1"), [3]bool{true, false, false}, "No longer accepted: clients without HTTP/1.1."},
		{"all three", versions("http1", "http2", "http3"), [3]bool{true, true, true}, ""},
		{"HTTP/2 alone", versions("http2"), [3]bool{false, true, false}, "No longer accepted: clients without HTTP/2."},
		{"the defaults restored", url.Values{"defaults": {"1"}}, [3]bool{true, true, false}, ""},
	} {
		w := f.request("POST", "/admin/web", session, c.form)
		if w.Code != http.StatusOK || saved() != c.want {
			t.Errorf("%s: status %d, and HTTP/1.1, HTTP/2 and HTTP/3 saved as %v; want 200 and %v", c.what, w.Code, saved(), c.want)
		}
		if c.lost != "" && !strings.Contains(w.Body.String(), c.lost) || c.lost == "" && strings.Contains(w.Body.String(), "No longer accepted") {
			t.Errorf("%s: the notice about what is no longer accepted is not %q", c.what, c.lost)
		}
	}
}

// The Verification card asks the root job for a proof or for another look
// at the web server's program, and shows what is known of the program and
// when, and what the proof made. The Overview, the first of the tabs, lists
// the configuration in force. A choice about which the program gave no
// answer cannot be selected, and says what to do.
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
		`<section class="card panel overview" id="active">`, "<h2>Active Configuration</h2>", "The active settings are reported within one minute.",
		"<summary>Recovery instructions</summary>",
		// The Overview is the selected tab.
		`<fieldset class="tabs" data-tabs>`, `<label><input type="radio" name="view" value="overview" checked> Overview</label>`,
		`<label><input type="radio" name="view" value="hosts"> Hostnames</label>`, `<label><input type="radio" name="view" value="tls"> TLS</label>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page before the root job's first answer lacks %q", want)
		}
	}
	// Inside the settings' form, a selected tab would be unsaved input.
	if before, _, _ := strings.Cut(body, `<fieldset class="tabs"`); strings.Count(before, "<form") != strings.Count(before, "</form>") {
		t.Error("the tabs are inside a form")
	}
	// The Overview lists no settings before the root job reported them.
	if strings.Contains(body, "<h3>Hostnames</h3>") || !strings.Contains(body, "<h3>Web Server</h3>") {
		t.Error("before the root job's first answer, the Overview lists settings in force, or lacks the group of the web server")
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
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), c.said+" The result is displayed under Verification within one minute, or after a running update.") ||
			after.Serial != before.Serial+1 || c.serial(after) != after.Serial || !strings.Contains(f.logs.String(), c.logged) ||
			!strings.Contains(w.Body.String(), `id="answer" data-live="2">`) || !strings.Contains(w.Body.String(), `id="verified" data-live="2"`) ||
			!strings.Contains(w.Body.String(), `id="active" data-live="2"`) {
			t.Errorf("%s: status %d, request %+v, want 200, the notice, the request at the next serial, and the card and the Overview following it", do, w.Code, after)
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
	f.rootStatus(system.Status{Web: system.WebState{Capabilities: caps, Active: &choices, Verified: proof}})
	if err := os.WriteFile(filepath.Join(f.answers, system.ConfigFile), []byte("https:// {\n\t# <the site>\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	body = f.request("GET", "/admin/web", session, nil).Body.String()
	for _, want := range []string{
		"<dt>Capabilities</dt><dd>Confirmed &middot; ", "Passed</span> &middot; 14 handshakes &middot; 5 HTTP requests</dd>",
		"<dt>HTTP/3</dt><dd>Advertised &middot; QUIC verified locally</dd>",
		`<div class="output file"><pre id="configuration">https:// {` + "\n\t# &lt;the site&gt;\n}\n</pre></div>", `data-copy="configuration"`,
		// The Overview has a group for the web server and one for each tab of the settings.
		"<h3>Web Server</h3>", "<h3>Hostnames</h3>", "<h3>Client Certificates</h3>", "<h3>Networks</h3>", "<h3>HTTP</h3>", "<h3>TLS</h3>",
		`<dt>Hostnames</dt><dd class="lines">Any</dd>`, "<dt>Port 80</dt><dd>Redirect to HTTPS</dd>", `<dt>TLS cipher suites</dt><dd class="lines"><code>`,
		`name="group" value="secp256r1mlkem768" disabled> NIST P-256 &#43; ML-KEM-768 <small>Unsupported by the installed web server.</small>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page with every answer lacks %q", want)
		}
	}
	proof.QUIC = system.QUICUntested
	caps.Unsure, caps.Problem = []string{"secp256r1mlkem768"}, "The web server gave no definite answer about secp256r1mlkem768. It is asked again within two minutes."
	f.rootStatus(system.Status{Web: system.WebState{Capabilities: caps, Active: &choices, Verified: proof}})
	body = f.request("GET", "/admin/web", session, nil).Body.String()
	for _, want := range []string{
		`<dt>Capabilities</dt><dd><span class="due">Stale</span> &middot; `, "<dt>HTTP/3</dt><dd>Advertised &middot; Connectivity not tested</dd>",
		`<p class="notice">The web server gave no definite answer about secp256r1mlkem768. It is asked again within two minutes.</p>`,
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
	f.rootStatus(system.Status{Web: system.WebState{Capabilities: caps, Active: &choices}})
	if body := f.request("GET", "/admin/web", session, nil).Body.String(); !strings.Contains(body, `<span class="due">Stale</span> &middot; never confirmed</dd>`) ||
		strings.Contains(body, "<dt>HTTP/3</dt>") {
		t.Error("the page of a program that never answered everything lacks \"never confirmed\", or shows a QUIC result without a proof")
	}
}

// A section of the settings is a card of groups in columns: a group's name,
// its fields in one box, and what to know about the group after them, which
// nothing folds away.
func TestWebServerPageListsSettingsInGroups(t *testing.T) {
	t.Parallel()
	f := setup(t)
	body := f.request("GET", "/admin/web", f.signIn(), nil).Body.String()
	for _, want := range []string{
		`<section class="card panel hosts" data-part>`, `<section class="card panel clients" data-part>`, `<section class="card panel networks" data-part>`,
		`<section class="card panel http" data-part>`, `<section class="card panel tls" data-part>`,
		"<h2>Hostnames</h2>\n  <div class=\"columns\">\n  <fieldset>", "<legend>Separate Hostnames</legend>\n    <div class=\"stack\">",
		"</div>\n    <p class=\"note\">Requires one certificate that covers every hostname.</p>",
		"A hostname has one policy, whatever the path.", "Up to 8 CA certificates. Trust two during a rotation.",
		"A request from another network receives 403.", "ACME validation on port 80 is not restricted.",
		"No network is trusted unless it is listed, private ones included.", "127.0.0.1 always listens, for this server's own checks.",
		"UDP port 443 is not verified from the network.", "A redirect keeps the host, the path, and the query.",
		"With restricted hostnames, only a listed hostname is redirected.", "TLS 1.2 is for clients that cannot use TLS 1.3.",
		"Client certificates require TLS 1.3 only.", "The mode covers the web server alone.",
		"Required refuses older browsers, which offer no hybrid group.", "A hybrid group combines a classical curve with ML-KEM.",
		"A classical group serves clients that offer no hybrid group.",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	// A group's fields are in one box, which keeps them no wider than suits
	// what they hold in a column that is. A list of terms stands before the
	// box, at the column's width, where a long value stays on one line.
	boxed := regexp.MustCompile("</legend>\n(?:    <dl>\n(?s:.*?)\n    </dl>\n)?    <div class=\"stack")
	if groups, boxes := strings.Count(body, "<legend>")-1, len(boxed.FindAllString(body, -1)); groups != boxes || boxes == 0 {
		t.Errorf("the page has %d groups of settings and %d with their fields in a box, want one box in each", groups, boxes)
	}
}

// A preview and the notice of the saved settings say the same of the same
// choices, in the same order: what the policy in force accepts and they
// refuse, and what else follows from them. Each asks for the confirmation
// exactly where something is refused.
func TestWebServerPreviewAndSaveAgree(t *testing.T) {
	t.Parallel()
	card := regexp.MustCompile(`(?s)<section class="card" id="preview">.*?</section>`)
	refused := regexp.MustCompile(`<dt>Refuses</dt><dd class="lines">(.*?)</dd>`)
	span := regexp.MustCompile(`<span>(.*?)</span>`)
	note := regexp.MustCompile(`<p class="notice">(.*?)</p>`)
	done := regexp.MustCompile(`(?s)<p class="ok" role="status">(.*?)</p>`)
	const asks, confirm = "Saving these settings requires confirmation within 3 minutes.",
		"After the restart, select Confirm on this page within 3 minutes, or the previous settings are restored."
	texts := func(found [][]string) []string {
		var list []string
		for _, match := range found {
			list = append(list, html.UnescapeString(match[1]))
		}
		return list
	}
	separate := url.Values{"tls": {"1.3"}, "group": system.Defaults().Web.Groups, "pqc": {"prefer"}, "hsts": {"on"}, "hsts_age": {"31536000"},
		"admin_networks": {""}, "restrict": {"on"}, "strict_sni": {"on"}, "names": {"visitor.example.com\nkiosk.example.com"},
		"split": {"on"}, "admin_names": {"visitor.example.com"}, "kiosk_names": {"kiosk.example.com"},
		"clients": {""}, "admin_clients": {"optional"}, "kiosk_clients": {"required"}, "ca_admin": {"new"}, "ca_kiosk": {"new"}}
	for _, c := range []struct {
		what        string
		form        url.Values
		lost, notes []string
	}{
		{"nothing changed", webForm(nil), nil, nil},
		{"networks that hold every address, and other listening addresses",
			webForm(url.Values{"admin_access": {"restrict"}, "admin_networks": {"0.0.0.0/0"}, "kiosk_access": {"restrict"},
				"kiosk_networks": {"198.51.100.0/24\n::/0"}, "listen": {"ipv4"}}),
			[]string{"requests to the staff pages from networks that are not listed", "requests to the kiosk from networks that are not listed",
				"connections to addresses of this server that are not selected"},
			[]string{"Admin networks include 0.0.0.0/0, which is every IPv4 address.", "Kiosk networks include ::/0, which is every IPv6 address."}},
		{"separate hostnames that ask for client certificates", separate,
			[]string{"requests for a hostname or address that is not listed",
				"requests whose Host header is not the TLS server name, and clients that connect by IP address",
				"requests to the staff pages under a Kiosk hostname, and to the kiosk under an Admin hostname",
				"connections to the staff pages that present a certificate from no trusted CA",
				"connections to the kiosk without a certificate from a trusted CA"},
			[]string{"Staff sign in again under an Admin hostname: a browser keeps a session for the hostname it signed in under.",
				"A tablet that was enrolled under another hostname than a Kiosk hostname must be enrolled again.",
				"The redirect URI registered with Microsoft Entra ID must be the public address under Settings, which is an Admin hostname.",
				"Client certificates add to sign-in and enrollment and replace neither. No revocation list is checked: remove a CA certificate to end its trust.",
				"A tablet without an installed client certificate cannot open the kiosk."}},
	} {
		t.Run(c.what, func(t *testing.T) {
			t.Parallel()
			f := setup(t)
			session := f.signIn()
			defaults := system.Defaults().Web
			f.rootStatus(system.Status{Web: system.WebState{Active: &defaults}})
			both, err := certs.SelfSigned([]string{"visitor.example.com", "kiosk.example.com"}, "", f.now)
			if err != nil {
				t.Fatal(err)
			}
			f.rootServes(both)
			form := url.Values{}
			for name, values := range c.form {
				form[name] = values
			}
			if form.Has("ca_admin") {
				pasted, _ := clientCA(t, f)
				form.Set("ca_new", pasted)
			}

			form.Set("preview", "1")
			w := f.request("POST", "/admin/web", session, form)
			preview := card.FindString(w.Body.String())
			if w.Code != http.StatusOK || preview == "" || f.system.Request().Serial != 0 {
				t.Fatalf("the preview: status %d and serial %d, want 200, the preview and nothing saved", w.Code, f.system.Request().Serial)
			}
			var lost []string
			if list := refused.FindStringSubmatch(preview); list != nil {
				lost = texts(span.FindAllStringSubmatch(list[1], -1))
			}
			notes := texts(note.FindAllStringSubmatch(preview, -1))
			if at := slices.Index(notes, asks); (at >= 0) != (len(c.lost) > 0) || at >= 0 && at != len(notes)-1 {
				t.Errorf("the preview asks for the confirmation at %d of %d notes, want it last and only with something refused", at, len(notes))
			} else if at >= 0 {
				notes = notes[:at]
			}
			if !slices.Equal(lost, c.lost) || !slices.Equal(notes, c.notes) {
				t.Errorf("the preview refuses %q and notes %q, want %q and %q", lost, notes, c.lost, c.notes)
			}

			form.Del("preview")
			w = f.request("POST", "/admin/web", session, form)
			said := done.FindStringSubmatch(w.Body.String())
			if w.Code != http.StatusOK || said == nil || f.system.Request().Serial != 1 {
				t.Fatalf("the save: status %d and serial %d, want 200, its notice and the choices saved: %s", w.Code, f.system.Request().Serial, w.Body)
			}
			lines := strings.Split(html.UnescapeString(said[1]), "\n")
			if !strings.HasPrefix(lines[0], "Successfully saved the settings. ") {
				t.Errorf("the notice begins %q", lines[0])
			}
			lost, notes = nil, nil
			asked := -1
			for at, line := range lines[1:] {
				if rest, ok := strings.CutPrefix(line, "No longer accepted: "); ok {
					lost = append(lost, strings.TrimSuffix(rest, "."))
				} else if line == confirm {
					asked = at
				} else {
					notes = append(notes, line)
				}
			}
			// The confirmation is asked for after what is refused and before
			// the rest.
			if (asked >= 0) != (len(c.lost) > 0) || asked >= 0 && asked != len(c.lost) {
				t.Errorf("the notice asks for the confirmation at line %d, want it after the %d things refused, and only with them", asked, len(c.lost))
			}
			if !slices.Equal(lost, c.lost) || !slices.Equal(notes, c.notes) {
				t.Errorf("the notice refuses %q and notes %q, want %q and %q", lost, notes, c.lost, c.notes)
			}
		})
	}
}

package admin

import (
	"cmp"
	"errors"
	"html"
	"io/fs"
	"maps"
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
)

// The Let's Encrypt card shows the root job's report; the agreement is
// accepted only as the page showed it.
func TestLetsEncryptCard(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	page := func() string { return f.request("GET", "/admin/certificate", session, nil).Body.String() }
	f.rootStatus(system.Status{ACME: system.ACMEState{Ready: "Not configured. Enter the credentials of the DNS provider dnsupdate on the TLS Certificate page."}})
	if body := page(); !strings.Contains(body, "Not configured. Enter the credentials of the DNS provider dnsupdate") || !strings.Contains(body, "<dt>Method</dt><dd>Manual</dd>") ||
		strings.Contains(body, `value="renew"`) || strings.Count(body, `class="problem"`) != 1 ||
		!strings.Contains(body, `<option value="dnsupdate" selected>dnsupdate</option>`) {
		// The one problem is the layout's empty notice: an unused feature
		// is no problem.
		t.Error("an unconfigured kiosk's card")
	}
	// The main button asks for a certificate until certificates are turned
	// on with the agreement that the CA names, and a test alone is beside
	// it until they are on. Enter in a field asks for a test: the form's
	// first button.
	const first, only, on, second = `<button name="do" value="test" hidden></button>`, `<button class="primary" name="do" value="test">`,
		`<button class="primary" name="do" value="on">`, `<button name="do" value="test"><svg`
	buttons := func(what, body string, primary string, beside bool) {
		t.Helper()
		form := body[strings.Index(body, `action="/admin/certificate/acme" class="columns"`):]
		if !strings.Contains(form[:strings.Index(form, `<fieldset>`)], first) {
			t.Errorf("%s: the form does not begin with the hidden button that makes Enter save and test", what)
		}
		if strings.Contains(form, only) != (primary == only) || strings.Contains(form, on) != (primary == on) || strings.Contains(form, second) != beside {
			t.Errorf("%s: want the primary button %s, and Test only beside it: %t: %s", what, primary, beside, form)
		}
	}
	const unnamed = "Displayed within seconds of Get certificate or Test only."
	if body := page(); !strings.Contains(body, unnamed) || strings.Contains(body, `name="terms"`) || strings.Contains(body, `<ol class="steps">`) {
		t.Error("before the CA named its agreement, the card does not say which buttons bring it, has a box for it, or shows a progress of nothing")
	} else {
		buttons("before the CA named its agreement", body, on, true)
	}
	for value, want := range map[[2]string]string{{"smtp", ""}: "Unknown validation method.", {"", "Not A Code"}: "Unknown DNS provider."} {
		form := url.Values{"do": {"test"}, "name": {"kiosk.example.com"}, "method": {value[0]}, "provider": {value[1]}}
		if w := f.request("POST", "/admin/certificate/acme", session, form); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), want) {
			t.Errorf("the method %q and provider %q: %d, want 400 with %q", value[0], value[1], w.Code, want)
		}
	}
	// A rejected form comes back as it was sent, and the page does not show
	// its hostname as one in use.
	w := f.request("POST", "/admin/certificate/acme", session, url.Values{"do": {"test"}, "name": {"kiosk.local"}, "contact": {"it@example.com"}, "key": {"rsa3072"}, "method": {"http"}, "provider": {"route53"}})
	for _, want := range []string{`name="name" value="kiosk.local"`, `name="contact" value="it@example.com"`, `name="key" value="rsa3072" checked`, `name="method" value="http" checked`, `<option value="route53" selected>route53</option>`, "<dt>Method</dt><dd>Manual</dd>"} {
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), want) {
			t.Errorf("a rejected form: status %d, want 400 and %s", w.Code, want)
		}
	}
	// Before the CA has named its agreement, Get certificate asks for the
	// test that brings it and turns nothing on. The report that the root job
	// made before the request is not held against the test.
	const starting, blocked = "<span>Test: starting</span></li>", "<span>Test: Not configured. Enter the credentials of the DNS provider dnsupdate on the TLS Certificate page.</span></li>"
	get := url.Values{"do": {"on"}, "name": {"kiosk.example.com"}}
	w = f.request("POST", "/admin/certificate/acme", session, get)
	asked := f.system.Request()
	if a := asked.ACME; w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "The subscriber agreement is requested from the certificate authority and displayed within seconds") ||
		a.On || a.Test != asked.Serial || !strings.Contains(w.Body.String(), starting) || !strings.Contains(w.Body.String(), `<div class="slot" id="progress" data-live="2">`) {
		t.Errorf("Get certificate before the CA named its agreement: status %d and the request %+v; want 200, the notice that the agreement comes, a test asked for, nothing turned on and the test shown as starting: %s", w.Code, a, w.Body)
	}
	// Pressed again while that test has not reported, the button asks for no
	// second one, which would run for minutes ahead of the order.
	for _, do := range []string{"on", "test"} {
		get.Set("do", do)
		w = f.request("POST", "/admin/certificate/acme", session, get)
		if a := f.system.Request().ACME; w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "A test of these settings is in progress. Its progress is displayed below.") || a.Test != asked.Serial {
			t.Errorf("the button %q pressed again before the test reported: status %d and the test %d; want 200, the notice that the test has not ended and the test %d as before: %s", do, w.Code, a.Test, asked.Serial, w.Body)
		}
	}
	// Other choices are another test, also while the first has not reported.
	get.Set("contact", "it@example.com")
	if f.request("POST", "/admin/certificate/acme", session, get); f.system.Request().ACME.Test != f.system.Request().Serial {
		t.Error("the button pressed again with another contact address asked for no test of the new choices")
	}
	// Once the root job has answered, what keeps the client from running is
	// the test's result, and nothing more comes by itself.
	f.rootStatus(system.Status{ACME: system.ACMEState{Ready: "Not configured. Enter the credentials of the DNS provider dnsupdate on the TLS Certificate page."}})
	if body := page(); !strings.Contains(body, blocked) || strings.Contains(body, starting) || !strings.Contains(body, `<div class="slot" id="progress">`) {
		t.Errorf("the card when the client cannot run the test that was asked for: want the reason as the test's line, no start and no refresh: %s", body)
	}
	if w := f.request("POST", "/admin/certificate/acme", session, url.Values{"do": {"off"}}); w.Code != http.StatusOK {
		t.Fatalf("turning off: %d", w.Code)
	}
	terms := "https://ca.example.net/terms.pdf"
	form := url.Values{"do": {"test"}, "name": {"Kiosk.Example.com"}, "contact": {"it@example.com"}, "key": {"rsa3072"},
		"method": {system.MethodPersist}, "provider": {"cloudflare"}}
	w = f.request("POST", "/admin/certificate/acme", session, form)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Successfully saved the settings. A test order is placed") {
		t.Fatalf("save and test: %d %s", w.Code, w.Body)
	}
	// The agreement and the progress of the test follow the test beside a
	// form that is being filled in.
	for _, want := range []string{`<fieldset id="agreement" data-live="2">`, `<div class="slot" id="progress" data-live="2">`, starting,
		"A run takes from seconds to a few minutes."} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("the answer to save and test lacks %s", want)
		}
	}
	a := f.system.Request().ACME
	if a.Name != "kiosk.example.com" || a.Contact != "it@example.com" || a.Key != certs.KeyRSA || a.Test != f.system.Request().Serial || a.On || a.Terms != "" ||
		a.Method != system.MethodPersist || a.Provider != "" {
		t.Errorf("saved %+v", a)
	}
	if body := page(); !strings.Contains(body, `value="persist" checked> Persistent DNS record (DNS-PERSIST-01) <small>A draft standard that`) ||
		!strings.Contains(body, `name="source" value="acme" checked`) {
		t.Error("the page does not open on Let's Encrypt with DNS-PERSIST-01 chosen, as a draft")
	}
	if !strings.Contains(f.logs.String(), `"changed":"lets encrypt test"`) || strings.Contains(f.logs.String(), "it@example.com") {
		t.Error("the log does not record the test, or names the contact")
	}

	// The test reached the CA, which named its agreement. Until Let's
	// Encrypt is turned on, the card gives the date to renew by by hand.
	served, err := certs.SelfSigned([]string{"kiosk.example.com"}, "", f.now)
	if err != nil {
		t.Fatal(err)
	}
	f.rootAnswers("", served)
	f.rootLists(cloudflareLists, updateLists, bareLists)
	at := f.now.Add(-time.Hour)
	f.rootStatus(system.Status{ACME: system.ACMEState{Client: "lego 5.5.2", Terms: terms,
		Binding: true, Tested: &system.ACMERun{At: at, Serial: f.system.Request().Serial, Name: a.Name, Key: a.Key, Method: a.Method,
			Record:  `_validation-persist.kiosk.example.com TXT "letsencrypt.org; accounturi=https://ca.example.net/acct/1"`,
			Steps:   []system.Step{{Name: "Hostname"}, {Name: "Certificate authority", Problem: system.Unaccepted(terms)}},
			Problem: system.Unaccepted(terms)}}})
	body := page()
	for _, want := range []string{`<code id="record">_validation-persist.kiosk.example.com TXT &#34;letsencrypt.org; accounturi=`,
		`name="terms" value="` + terms + `" >`, "<span>Hostname: passed</span></li>", "<span>Subscriber agreement: accept it and select Get certificate.</span></li>", `<li class="wait">`,
		"<dd>lego 5.5.2</dd>", `value="rsa3072" checked`,
		`<option value="cloudflare">Cloudflare (cloudflare)</option><option value="dnsupdate" selected>DNS Update (RFC2136) (dnsupdate)</option><option value="bare">bare</option>`,
		"<dt>Account binding</dt><dd>Configured</dd>", "<dt>Renew by</dt>", `<fieldset id="agreement">`, `<div class="slot" id="progress">`} {
		if !strings.Contains(body, want) {
			t.Errorf("the card lacks %q", want)
		}
	}
	if strings.Contains(body, "listed here once the ACME client is installed") || strings.Contains(body, unnamed) {
		t.Error("the card says the providers or the agreement are not known yet")
	}
	// Every first test stops at the agreement, which is no failure, and
	// nothing more comes until it is accepted.
	if strings.Contains(body, `<li class="fail">`) || strings.Contains(body, "A run takes from seconds") || strings.Contains(body, "<span>Order: ") {
		t.Errorf("the card of a test that stopped at the agreement shows a failure, a run to wait for, or an order before certificates are turned on: %s", body)
	}
	// The agreement is known: a certificate is the next thing to ask for.
	buttons("once the CA named its agreement", body, on, true)
	// A test that has reported is run again when the same form asks for it.
	if f.request("POST", "/admin/certificate/acme", session, form); f.system.Request().ACME.Test != f.system.Request().Serial {
		t.Error("the form sent again after its test reported asked for no test")
	}
	// The served certificate is the self-signed one: Let's Encrypt installed
	// none, and the card must not claim it.
	if strings.Contains(body, "<dt>Installed</dt>") {
		t.Errorf("the card after a test, while a self-signed certificate is served, says when Let's Encrypt installed the certificate: %s", body)
	}
	for terms, want := range map[string]string{"https://ca.example.net/old.pdf": "the subscriber agreement changed", "": "The subscriber agreement must be accepted."} {
		form := url.Values{"do": {"on"}, "name": {"kiosk.example.com"}, "terms": {terms}}
		if w := f.request("POST", "/admin/certificate/acme", session, form); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), want) || f.system.Request().ACME.On {
			t.Errorf("turning on with the agreement %q: %d, want 400 with %q", terms, w.Code, want)
		}
	}
	form = url.Values{"do": {"on"}, "name": {"kiosk.example.com"}, "terms": {terms}, "key": {"rsa3072"}}
	if w := f.request("POST", "/admin/certificate/acme", session, form); w.Code != http.StatusOK || !f.system.Request().ACME.On || f.system.Request().ACME.Terms != terms {
		t.Errorf("turning on: %d %+v", w.Code, f.system.Request().ACME)
	} else {
		buttons("once certificates are turned on", w.Body.String(), only, false)
	}
	if body := page(); !strings.Contains(body, `data-confirm="Disable Let's Encrypt? Its settings and the saved DNS provider credentials are deleted. The active certificate remains until it expires or is replaced."`) ||
		strings.Contains(body, "is removed") {
		t.Errorf("the question before turning off does not say what stays, or says that the ACME client is removed: %s", body)
	}

	// Installed and served: the card says where the active certificate is from.
	f.rootAnswers("", served)
	request := f.system.Request()
	passed := request.ACME.For(at, request.Serial)
	passed.Steps = []system.Step{{Name: "Hostname"}, {Name: "Test order"}}
	installed := system.ACMEState{Terms: terms, Installed: at, Succeeded: at, Next: f.now.Add(23 * time.Hour), Tested: &passed, Ordered: &passed,
		Certificate: certs.Describe(served.Leaf, nil).Fingerprint, Uninstalled: "The issued certificate is not for kiosk.example.com alone."}
	f.rootStatus(system.Status{ACME: installed})
	body = page()
	for _, want := range []string{"<dt>Installed</dt>", "<dt>Next attempt</dt>", `<li class="pass">`, "<span>Hostname: passed</span>", "<span>Test: passed, ", "<span>Order: passed, ", "<span>Install: active since ",
		"is not for kiosk.example.com alone", `value="renew"`, `name="terms" value="` + terms + `" checked>`} {
		if !strings.Contains(body, want) {
			t.Errorf("the card of an installed certificate lacks %q", want)
		}
	}
	// A certificate that could not be installed is the install's line, and
	// an order that failed the order's.
	installed.Certificate, installed.Ordered = "", &system.ACMERun{At: at, Name: passed.Name, Key: passed.Key, Problem: "The ACME client failed: rate limited."}
	f.rootStatus(system.Status{ACME: installed})
	for _, want := range []string{"<span>Order: The ACME client failed: rate limited.</span>", "<span>Install: The issued certificate is not for kiosk.example.com alone.</span>"} {
		if body := page(); !strings.Contains(body, want) || strings.Count(body, `<li class="fail">`) != 2 {
			t.Errorf("the card of an order and an install that failed lacks %q as one of two failed lines: %s", want, body)
		}
	}
	installed.Certificate, installed.Ordered = certs.Describe(served.Leaf, nil).Fingerprint, &passed
	f.rootStatus(system.Status{ACME: installed})
	body = page()
	if strings.Contains(body, "<dt>Renew by</dt>") {
		t.Error("the card of a certificate that Let's Encrypt renews gives a date to renew it by hand")
	}
	// The page follows a run to its result, also after the root job answered
	// the request that started it.
	const follows = `id="renewal" data-live="2">`
	if strings.Contains(body, follows) {
		t.Error("the page is refreshed although the ACME client does not run")
	}
	began := f.now.Add(-83 * time.Second)
	f.rootStatus(system.Status{ACME: system.ACMEState{Terms: terms, Running: true, Started: began, Tested: &passed}})
	if body := page(); !strings.Contains(body, follows) || !strings.Contains(body, "<dt>Status</dt><dd>In progress</dd>") {
		t.Errorf("while the ACME client runs, the page is not refreshed, or does not say so: %s", body)
	} else if !strings.Contains(body, `id="progress" data-live="2">`) || !strings.Contains(body, "<span>Test: passed, ") || !strings.Contains(body, "<span>Order: running for 1:23</span>") ||
		strings.Contains(body, "<span>Test: running") || strings.Contains(body, `id="agreement" data-live`) {
		// An order follows the test that passed, whose steps stay. The
		// agreement that is shown stays too: a tick on it would otherwise
		// accept another one.
		t.Errorf("while an order runs, the progress is not followed, lacks the test that the order follows or the order's time, or the agreement shown is followed: %s", body)
	}
	// The certificate will not cover the name this page is open at, which the
	// card says before the web server restarts with it.
	const elsewhere = "After installation, open this page at <code>kiosk.example.com</code>. The certificate does not cover <code>visitor.example.com</code>."
	if !strings.Contains(page(), elsewhere) || strings.Contains(body, elsewhere) {
		t.Error("the card says where to open the page after the install while nothing runs, or does not say so while an order runs")
	}
	// A test that passed is followed by its order without another request,
	// so the page follows until the order has started.
	f.rootStatus(system.Status{ACME: system.ACMEState{Terms: terms, Tested: &passed}})
	if body := page(); !strings.Contains(body, "<span>Order: starting</span>") || !strings.Contains(body, `id="progress" data-live="2">`) {
		t.Errorf("after a test that passed and before its order, the card does not show the order as starting, or is not followed: %s", body)
	}
	// A test that was asked for has not reported: the steps of the test
	// before it are not shown as its own, running or not yet started.
	earlier := passed
	earlier.Serial = request.ACME.Test - 1
	for running, want := range map[bool]string{true: "<span>Test: running for 1:23</span>", false: starting} {
		f.rootStatus(system.Status{ACME: system.ACMEState{Terms: terms, Running: running, Started: began, Tested: &earlier}})
		if body := page(); !strings.Contains(body, want) || strings.Contains(body, "<span>Test: passed") || !strings.Contains(body, `id="progress" data-live="2">`) ||
			!strings.Contains(body, "<span>Order: pending a passed test</span>") || !strings.Contains(body, "<span>Install: pending an issued certificate</span>") {
			t.Errorf("while the test that was asked for has not reported (running: %t), the progress lacks %s or the order that waits for it, shows the test before it, or is not followed: %s", running, want, body)
		}
	}
	// The order matters: resume ends the pause before it, and the cards below
	// are those of a renewal that is not paused.
	for _, button := range []struct {
		do    string
		check func(system.ACME) bool
	}{
		{"renew", func(a system.ACME) bool { return a.Renew == f.system.Request().Serial && a.On }},
		{"pause", func(a system.ACME) bool { return a.Paused && a.On }},
		{"resume", func(a system.ACME) bool { return !a.Paused && a.On }},
	} {
		if w := f.request("POST", "/admin/certificate/acme", session, url.Values{"do": {button.do}}); w.Code != http.StatusOK || !button.check(f.system.Request().ACME) {
			t.Errorf("%s: %d %+v", button.do, w.Code, f.system.Request().ACME)
		}
	}
	if f.system.Request().Serial <= request.Serial {
		t.Error("the buttons saved nothing")
	}
	// A paused renewal orders nothing, which the progress says in place of
	// an order about to start.
	f.request("POST", "/admin/certificate/acme", session, url.Values{"do": {"pause"}})
	f.rootStatus(system.Status{ACME: system.ACMEState{Terms: terms, Tested: &passed}})
	if body := page(); !strings.Contains(body, "<span>Order: renewal is paused</span>") || strings.Contains(body, `id="progress" data-live`) {
		t.Errorf("the card of a paused renewal whose test passed does not say that the order is paused, or is followed: %s", body)
	}
	f.request("POST", "/admin/certificate/acme", session, url.Values{"do": {"resume"}})
	// The root job orders nothing until a test of the choices has passed, or
	// while something it needs is missing, so the card neither names a next
	// attempt nor takes a request for one.
	const untested = "no test of these settings has passed. Select Save and test."
	failed, other := passed, passed
	failed.Problem, other.Name = "The name server refused the update.", "other.example.com"
	failed.Steps = []system.Step{{Name: "Hostname"}, {Name: "Test order", Problem: failed.Problem}}
	// A test that was asked for, and that the root job answered without ever
	// starting a run, came with a request copied from another server: none
	// starts, and the card follows none.
	for name, tt := range map[string]struct {
		tested                    *system.ACMERun
		ready, want, status, line string
	}{
		"the last test failed":                  {&failed, "", untested, "Enabled", `<li class="fail">` + "\x00<span>Test order: The name server refused the update.</span>"},
		"the last test was of another hostname": {&other, "", untested, "Enabled", "<span>Order: pending a passed test</span>"},
		"there was no test":                     {nil, "", untested, "Enabled", "<span>Order: pending a passed test</span>"},
		"port 80 is closed since the last test": {&passed, "Port 80 is closed.", "the ACME client is not ready. Port 80 is closed.", "Enabled", "<span>Order: pending the ACME client</span>"},
	} {
		serial := f.system.Request().Serial
		f.rootStatus(system.Status{ACME: system.ACMEState{Terms: terms, Next: f.now.Add(23 * time.Hour), Tested: tt.tested, Ready: tt.ready}})
		body := page()
		if strings.Contains(body, "<dt>Next attempt</dt>") || !strings.Contains(body, "<dt>Status</dt><dd>"+tt.status+"</dd>") {
			t.Errorf("the card when %s: want the status %s and no next attempt: %s", name, tt.status, body)
		}
		for part := range strings.SplitSeq(tt.line, "\x00") {
			if !strings.Contains(body, part) {
				t.Errorf("the card when %s lacks %s in its progress: %s", name, part, body)
			}
		}
		w := f.request("POST", "/admin/certificate/acme", session, url.Values{"do": {"renew"}})
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "Failed to check the renewal: "+tt.want) || f.system.Request().Serial != serial {
			t.Errorf("renewing when %s: %d, want 400, the reason %q and nothing requested: %s", name, w.Code, tt.want, w.Body)
		}
	}
	// The CA names a newer agreement than the accepted one: the box is not
	// ticked, or saving the card would accept a text nobody read.
	newer := "https://ca.example.net/terms-2.pdf"
	f.rootStatus(system.Status{ACME: system.ACMEState{Terms: newer}})
	if body := page(); !strings.Contains(body, `name="terms" value="`+newer+`" >`) {
		t.Errorf("the card after the CA named the agreement %s, while %s is the accepted one, lacks the agreement's box without a tick: %s", newer, terms, body)
	} else {
		// Accepting it is what the main button is for again.
		buttons("once the CA named a newer agreement", body, on, false)
	}
	if w := f.request("POST", "/admin/certificate/acme", session, url.Values{"do": {"order"}}); w.Code != http.StatusBadRequest {
		t.Errorf("an unknown action: %d", w.Code)
	}
	if w := f.request("POST", "/admin/certificate/acme", session, url.Values{"do": {"off"}}); w.Code != http.StatusOK || f.system.Request().ACME != (system.ACME{}) {
		t.Errorf("turning off: %d %+v", w.Code, f.system.Request().ACME)
	}
	if w := f.request("POST", "/admin/certificate/acme", session, url.Values{"do": {"renew"}}); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "Let&#39;s Encrypt is disabled.") {
		t.Errorf("renewing while off: %d, want 400 and that reason: %s", w.Code, w.Body)
	}
}

// An Administrator enters the DNS provider's credentials on the card, in the
// fields that the ACME client lists for the provider that the list shows as
// chosen. Every provider is there to choose from once the client is
// installed, before anything is saved, and choosing one shows its fields
// without saving. A value goes to the service's own file and nowhere else: no
// page, log line or request to the root job holds one.
func TestLetsEncryptCardTakesTheCredentialsOfTheDNSProvider(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	const post, server, secret, other = "/admin/certificate/acme", "ns.example.net:5353", "c2VjcmV0LXZhbHVlLW9mLXRoZS1rZXk=", "198.51.100.7:53"
	// Every answer and every page is searched for the values, so no step of
	// the story can show one.
	shown := func(what, body string) string {
		t.Helper()
		for _, value := range []string{server, secret, other, "token-of-the-other-provider", "/etc/shadow"} {
			if strings.Contains(body, value) || strings.Contains(body, html.EscapeString(value)) {
				t.Errorf("%s contains the value %q of a variable", what, value)
			}
		}
		if strings.Contains(body, `name="var.`) && !strings.Contains(body, `type="password" name="var.`) {
			t.Errorf("%s has a field of a variable that is not a password field", what)
		}
		if found := regexp.MustCompile(`name="var\.[^>]*value=`).FindString(body); found != "" {
			t.Errorf("%s has a field of a variable with a value: %s", what, found)
		}
		return body
	}
	page := func() string {
		t.Helper()
		return shown("the page", f.request("GET", "/admin/certificate", session, nil).Body.String())
	}
	send := func(what string, status int, want string, form url.Values) string {
		t.Helper()
		form.Set("name", cmp.Or(form.Get("name"), "kiosk.example.com"))
		form.Set("do", cmp.Or(form.Get("do"), "test"))
		before := f.system.Request().Serial
		w := f.request("POST", post, session, form)
		if w.Code != status || !strings.Contains(w.Body.String(), want) {
			t.Errorf("%s: status %d, want %d and %q: %s", what, w.Code, status, want, w.Body)
		}
		if saved := f.system.Request().Serial != before; saved != (status == http.StatusOK) {
			t.Errorf("%s: the choices were saved: %t, want that only for an accepted form", what, saved)
		}
		return shown("the answer when "+what, w.Body.String())
	}
	stored := func(what, provider string, values map[string]string) {
		t.Helper()
		got := f.system.Credentials()
		if len(values) == 0 {
			provider = ""
		}
		if got.Provider != provider || !maps.Equal(got.Values, values) {
			t.Errorf("after %s the stored credentials are those of %q with the variables %v, want %q with %v", what, got.Provider, slices.Sorted(maps.Keys(got.Values)),
				provider, slices.Sorted(maps.Keys(values)))
		}
	}
	// A preview answers with the form as it was sent and the fields of its
	// provider. It saves nothing, asks the root job for nothing, and is no
	// change for the log.
	preview := func(what string, status int, want string, form url.Values) string {
		t.Helper()
		form.Set("preview", "provider")
		request, kept, logged := f.system.Request(), f.system.Credentials(), strings.Count(f.logs.String(), `"changed"`)
		w := f.request("POST", post, session, form)
		if w.Code != status || !strings.Contains(w.Body.String(), want) {
			t.Errorf("%s: status %d, want %d and %q: %s", what, w.Code, status, want, w.Body)
		}
		if after, has := f.system.Request(), f.system.Credentials(); after.Serial != request.Serial || after.ACME != request.ACME ||
			has.Provider != kept.Provider || !maps.Equal(has.Values, kept.Values) || strings.Count(f.logs.String(), `"changed"`) != logged {
			t.Errorf("%s: the preview changed the request to the root job (%+v), the stored credentials (of %q) or the log; want nothing saved", what, after.ACME, has.Provider)
		}
		if !strings.Contains(w.Body.String(), `name="source" value="acme" checked`) {
			t.Errorf("%s: the answer does not open on the form it answers", what)
		}
		return shown("the answer when "+what, w.Body.String())
	}
	const part, live, soon = `<fieldset class="provider" id="provider">`, `<fieldset class="provider" id="provider" data-live="2">`,
		"Listed once the ACME client is installed, within one minute."
	const options = `<option value="cloudflare">Cloudflare (cloudflare)</option><option value="dnsupdate" selected>DNS Update (RFC2136) (dnsupdate)</option><option value="bare">bare</option>`
	const unlisted, fields = "Provider must be one of the listed DNS providers.", "Successfully listed the fields of "

	// A kiosk before the root job's first minute: the client lists nothing
	// yet. The part says so and is followed until it does.
	if body := page(); !strings.Contains(body, live) || !strings.Contains(body, soon) || strings.Contains(body, `name="var.`) ||
		strings.Contains(body, `name="preview"`) || strings.Contains(body, "data-now") ||
		!strings.Contains(body, `<select name="provider" aria-describedby="provider-hint"><option value="dnsupdate" selected>dnsupdate</option></select>`) {
		t.Errorf("the card before the client is installed: want the part followed, with the note %q, the default provider alone and no field or preview: %s", soon, body)
	}
	send("values are sent before the providers are listed", http.StatusBadRequest, "The DNS providers are not listed yet. Enter the credentials after they are listed.",
		url.Values{"var.DNSUPDATE_NAMESERVER": {server}})
	stored("a refused form", "", nil)
	preview("a provider is chosen before the providers are listed", http.StatusBadRequest, unlisted, url.Values{"provider": {"cloudflare"}})

	// A new installation a minute later: every provider is there to choose
	// from, with the fields of the default one, and nothing was saved for it.
	f.rootLists(cloudflareLists, updateLists, bareLists)
	body := page()
	for _, want := range []string{part, `<select name="provider" data-now>` + options + `</select>`,
		`<button name="preview" value="provider" formnovalidate>`, "<span>Show fields</span></button>",
		`<label>DNSUPDATE_NAMESERVER <input type="password" name="var.DNSUPDATE_NAMESERVER" maxlength="4096" autocomplete="new-password" aria-describedby="var-DNSUPDATE_NAMESERVER-hint"></label>`,
		`<p class="note" id="var-DNSUPDATE_NAMESERVER-hint">Network address in the form &#34;host&#34; or &#34;host:port&#34;</p>`,
		"<summary>Additional configuration</summary>", `<p class="note" id="var-DNSUPDATE_TSIG_SECRET-hint">Secret key payload.</p>`,
		`<label>DNSUPDATE_TTL <input type="password" name="var.DNSUPDATE_TTL" maxlength="4096" autocomplete="new-password"></label>`,
		`name="source" value="import" checked`} {
		if !strings.Contains(body, want) {
			t.Errorf("the card of a new installation lacks %s", want)
		}
	}
	if strings.Contains(body, "A value is saved") || strings.Contains(body, `name="replace"`) || strings.Contains(body, "DNSUPDATE_TTL-hint") ||
		strings.Contains(body, soon) || strings.Contains(body, "CLOUDFLARE_") || f.system.Request().Serial != 0 {
		t.Errorf("the card of a new installation marks a value as saved, offers to replace them, has a hint for a variable without a description, "+
			"still waits for the list, shows another provider's fields, or something was saved for it: %s", body)
	}
	// The client's two groups: what it calls additional follows the summary.
	// For RFC 2136 that is the key, without which nothing can be entered, so
	// a provider with fewer than two credentials shows them all.
	if at := strings.Index(body, "<summary>Additional"); strings.Index(body, `name="var.DNSUPDATE_NAMESERVER"`) > at || strings.Index(body, `name="var.DNSUPDATE_TSIG_SECRET"`) < at ||
		!strings.Contains(body, "<details open>") {
		t.Error("the credentials are not above the additional configuration, an optional variable is not in it, or it is folded for a provider with one credential")
	}

	// Choosing another provider shows its fields. The rest of the form
	// comes back as it was typed, without what was typed for the provider
	// shown before; a provider with two credentials folds the rest.
	body = preview("another provider is chosen", http.StatusOK, fields+"Cloudflare without saving the settings.",
		url.Values{"provider": {"cloudflare"}, "name": {"typed.example.com"}, "contact": {"it@example.com"}, "key": {"rsa3072"}, "method": {""}, "do": {"on"},
			"var.DNSUPDATE_NAMESERVER": {other}, "var.CLOUDFLARE_DNS_API_TOKEN": {"token-of-the-other-provider"}, "replace": {"on"}})
	for _, want := range []string{part, `name="name" value="typed.example.com"`, `name="contact" value="it@example.com"`, `name="key" value="rsa3072" checked`, `name="method" value="" checked`,
		`<option value="cloudflare" selected>Cloudflare (cloudflare)</option><option value="dnsupdate">DNS Update (RFC2136) (dnsupdate)</option>`,
		`name="var.CLOUDFLARE_EMAIL"`, `name="var.CLOUDFLARE_DNS_API_TOKEN"`, "<details>", `name="var.CLOUDFLARE_TTL"`, "<dt>Method</dt><dd>Manual</dd>"} {
		if !strings.Contains(body, want) {
			t.Errorf("the answer to a chosen provider lacks %s", want)
		}
	}
	if strings.Contains(body, "DNSUPDATE_") || strings.Contains(body, "A value is saved") || strings.Contains(body, `name="replace"`) || strings.Contains(body, "<details open>") {
		t.Errorf("the answer to a chosen provider has a field of the provider shown before, marks a value as saved, or unfolds the additional configuration: %s", body)
	}
	if body := preview("a provider without variables is chosen", http.StatusOK, fields+"bare without saving the settings.", url.Values{"provider": {"bare"}, "method": {system.MethodHTTP}}); strings.Contains(body, `name="var.`) ||
		!strings.Contains(body, "No variable of this provider can be entered here.") || !strings.Contains(body, `<option value="bare" selected>bare</option>`) ||
		!strings.Contains(body, `name="method" value="http" checked`) || strings.Contains(body, "<details") {
		t.Errorf("the answer to a chosen provider without variables: want it chosen, with a note and no field: %s", body)
	}
	for what, code := range map[string]string{"a provider that the client does not list": "zonomi", "something that is no code": "Not A Code", "the provider that runs a program": "exec"} {
		if body := preview(what+" is chosen", http.StatusBadRequest, unlisted, url.Values{"provider": {code}}); strings.Contains(body, `name="var.`) ||
			!strings.Contains(body, `<option value="`+code+`" selected>`+code+`</option><option value="cloudflare">`) || !strings.Contains(body, "The ACME client does not list this provider.") {
			t.Errorf("the answer when %s is chosen: want it shown as chosen, before the listed ones, with a note and no field: %s", what, body)
		}
	}

	send("values are sent", http.StatusOK, "Successfully saved the settings.", url.Values{"var.DNSUPDATE_NAMESERVER": {server}, "var.DNSUPDATE_TSIG_SECRET": {secret}, "var.DNSUPDATE_TTL": {""}})
	stored("the first values", "dnsupdate", map[string]string{"DNSUPDATE_NAMESERVER": server, "DNSUPDATE_TSIG_SECRET": secret})
	body = page()
	for _, want := range []string{`autocomplete="new-password" placeholder="************" aria-describedby="var-DNSUPDATE_NAMESERVER-hint">`,
		`<p class="note" id="var-DNSUPDATE_NAMESERVER-hint">A value is saved. Leave blank to keep it. Network address`,
		`<p class="note" id="var-DNSUPDATE_TSIG_SECRET-hint">A value is saved. Leave blank to keep it. Secret key payload.</p>`, `<input type="checkbox" name="replace">`,
		"<details open>", `name="source" value="acme" checked`} {
		if !strings.Contains(body, want) {
			t.Errorf("the card with two saved values lacks %s", want)
		}
	}
	if strings.Count(body, "A value is saved") != 2 {
		t.Errorf("the card marks %d variables as saved, want the 2 that have a value", strings.Count(body, "A value is saved"))
	}
	// The values are those of the saved provider: another one's fields show
	// none as saved.
	if body := preview("another provider is chosen beside saved values", http.StatusOK, fields+"Cloudflare", url.Values{"provider": {"cloudflare"}, "name": {"kiosk.example.com"}}); strings.Contains(body, "A value is saved") ||
		strings.Contains(body, `name="replace"`) {
		t.Errorf("the answer to another chosen provider marks a value as saved or offers to replace the saved ones: %s", body)
	}

	// A blank field keeps its value, and a variable alone is added to them.
	send("one more value is sent", http.StatusOK, "Successfully saved", url.Values{"var.DNSUPDATE_TTL": {"300"}, "var.DNSUPDATE_NAMESERVER": {""}})
	both := map[string]string{"DNSUPDATE_NAMESERVER": server, "DNSUPDATE_TSIG_SECRET": secret, "DNSUPDATE_TTL": "300"}
	stored("a value for a third variable", "dnsupdate", both)

	// A refused form stores nothing and comes back without its values. The CA
	// has named its agreement: until then, a form that accepts none only
	// asks for the test that brings it.
	f.rootStatus(system.Status{ACME: system.ACMEState{Terms: "https://ca.example.net/terms.pdf"}})
	for what, tt := range map[string]struct {
		form url.Values
		want string
	}{
		"a value has a tab":                                     {url.Values{"var.DNSUPDATE_TSIG_SECRET": {"/etc/shadow\t"}}, "DNSUPDATE_TSIG_SECRET must be a single line without tabs or other control characters."},
		"a variable names a file":                               {url.Values{"var.DNSUPDATE_TSIG_FILE": {"/etc/shadow"}}, "Unknown variable of the DNS provider dnsupdate."},
		"a variable is another provider's":                      {url.Values{"var.CLOUDFLARE_DNS_API_TOKEN": {"token-of-the-other-provider"}}, "CLOUDFLARE_DNS_API_TOKEN is not a variable of the DNS provider dnsupdate."},
		"a variable is the program's own":                       {url.Values{"var.LEGO_PATH": {"/etc/shadow"}}, "Unknown variable of the DNS provider dnsupdate."},
		"the hostname is refused":                               {url.Values{"name": {"kiosk.local"}, "var.DNSUPDATE_NAMESERVER": {other}, "replace": {"on"}}, "The hostname ends in .local"},
		"the agreement is not accepted":                         {url.Values{"do": {"on"}, "var.DNSUPDATE_NAMESERVER": {other}, "replace": {"on"}}, "The subscriber agreement must be accepted."},
		"the agreement is another one":                          {url.Values{"do": {"on"}, "terms": {"https://ca.example.net/old.pdf"}, "var.DNSUPDATE_NAMESERVER": {other}, "replace": {"on"}}, "the subscriber agreement changed"},
		"another provider is chosen with the first one's value": {url.Values{"provider": {"cloudflare"}, "var.DNSUPDATE_NAMESERVER": {other}}, "DNSUPDATE_NAMESERVER is not a variable of the DNS provider cloudflare."},
		"an unlisted provider is chosen with a value":           {url.Values{"provider": {"zonomi"}, "var.DNSUPDATE_NAMESERVER": {other}}, "The ACME client lists no DNS provider zonomi."},
		"an unknown provider is chosen":                         {url.Values{"provider": {"exec"}, "var.DNSUPDATE_NAMESERVER": {other}}, "Unknown DNS provider."},
	} {
		tt.form.Set("contact", "it@example.com")
		if body := send(what, http.StatusBadRequest, tt.want, tt.form); !strings.Contains(body, `name="source" value="acme" checked`) {
			t.Errorf("the answer when %s does not open on the form it answers", what)
		}
		stored("the refused form in which "+what, "dnsupdate", both)
	}
	if f.system.Request().ACME.Contact != "" {
		t.Error("a refused form saved its contact address")
	}

	// Another method does not use the fields, which a browser hides: what
	// they hold is not stored, and the saved values stay for the way back.
	// The fields stay in the page, where a change back to DNS-01 shows them
	// without a request.
	if body := send("the method is HTTP-01", http.StatusOK, "Successfully saved", url.Values{"method": {system.MethodHTTP}, "var.DNSUPDATE_NAMESERVER": {other}, "replace": {"on"}}); !strings.Contains(body, `name="var.DNSUPDATE_NAMESERVER"`) ||
		strings.Count(body, "A value is saved") != 3 {
		t.Errorf("the card with HTTP-01 chosen lacks the fields of the DNS provider, or does not mark its 3 saved values: %s", body)
	}
	stored("a form with HTTP-01", "dnsupdate", both)

	send("the saved values are replaced", http.StatusOK, "Successfully saved", url.Values{"var.DNSUPDATE_NAMESERVER": {other}, "replace": {"on"}})
	stored("a replacement", "dnsupdate", map[string]string{"DNSUPDATE_NAMESERVER": other})
	send("the saved values are replaced by none", http.StatusOK, "Successfully saved", url.Values{"replace": {"on"}})
	stored("a replacement by nothing", "", nil)
	send("a value is sent again", http.StatusOK, "Successfully saved", url.Values{"var.DNSUPDATE_NAMESERVER": {server}})

	// Another provider is saved without a value: the first one's stay, and
	// no page marks them as saved for the second.
	if body := send("another provider is saved", http.StatusOK, "Successfully saved", url.Values{"provider": {"cloudflare"}}); !strings.Contains(body, `name="var.CLOUDFLARE_DNS_API_TOKEN"`) ||
		strings.Contains(body, "A value is saved") || strings.Contains(body, `name="replace"`) || strings.Contains(body, "DNSUPDATE") ||
		!strings.Contains(body, `<option value="cloudflare" selected>Cloudflare (cloudflare)</option>`) {
		t.Errorf("the card of the second provider: want its fields alone and no value marked as saved: %s", body)
	}
	stored("another provider was saved", "dnsupdate", map[string]string{"DNSUPDATE_NAMESERVER": server})
	// Its values take the place of the first provider's. A saved credential
	// leaves the additional configuration folded, and a saved value in it
	// unfolds it.
	if body := send("the second provider's value is sent", http.StatusOK, "Successfully saved", url.Values{"provider": {"cloudflare"}, "var.CLOUDFLARE_DNS_API_TOKEN": {"token-of-the-other-provider"}}); !strings.Contains(body, "<details>") || strings.Count(body, "A value is saved") != 1 || !strings.Contains(body, `name="replace"`) {
		t.Errorf("the card with one saved credential of the second provider: want it marked, the offer to replace it, and the additional configuration folded: %s", body)
	}
	stored("the second provider's value", "cloudflare", map[string]string{"CLOUDFLARE_DNS_API_TOKEN": "token-of-the-other-provider"})
	if body := send("an additional value is sent", http.StatusOK, "Successfully saved", url.Values{"provider": {"cloudflare"}, "var.CLOUDFLARE_TTL": {"120"}}); !strings.Contains(body, "<details open>") || strings.Count(body, "A value is saved") != 2 {
		t.Errorf("the card with a saved additional value: want the additional configuration unfolded and 2 values marked: %s", body)
	}

	// A provider that was saved and that the client lists no longer, as
	// after an upgrade of the client: it shows as the chosen one, without
	// fields.
	if body := send("a provider that the client does not list is saved", http.StatusOK, "Successfully saved", url.Values{"provider": {"zonomi"}}); strings.Contains(body, `name="var.`) ||
		!strings.Contains(body, `<option value="zonomi" selected>zonomi</option><option value="cloudflare">`) || !strings.Contains(body, "The ACME client does not list this provider.") ||
		!strings.Contains(body, `<select name="provider" data-now aria-describedby="provider-hint">`) {
		t.Errorf("the card of a saved provider that the client does not list: want it chosen, with a note and no field: %s", body)
	}

	// Neither the request to the root job nor the log holds a value, and a
	// refusal names the variable only.
	request, err := os.ReadFile(filepath.Join(f.dir, system.Folder, system.RequestFile))
	if err != nil {
		t.Fatal(err)
	}
	shown("the request to the root job", string(request))
	if logged := shown("the log", f.logs.String()); !strings.Contains(logged, "DNSUPDATE_TSIG_SECRET must be a single line") {
		t.Errorf("the log does not record the refused value's variable: %s", logged)
	}

	send("the settings of Let's Encrypt are deleted", http.StatusOK, "Successfully deleted the Let", url.Values{"do": {"off"}})
	stored("turning off", "", nil)
	if _, err := os.Lstat(filepath.Join(f.dir, system.Folder, system.CredentialsFile)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("after turning off, the file of the credentials: %v, want that it does not exist", err)
	}
}

// Turning on does everything that remains. It saves the form with its
// credentials, and asks for a test unless one has passed with exactly these
// choices and nothing was entered since: the root job orders once that test
// has passed, so no second step is needed. The notice says which it is.
func TestLetsEncryptTurnOnTestsWhatIsUntested(t *testing.T) {
	t.Parallel()
	const terms = "https://ca.example.net/terms.pdf"
	const tests, orders = "A test starts now. A certificate is ordered and installed after the test passes.",
		"A certificate is ordered, and installed after it passes its checks."
	passed := system.ACME{Name: "kiosk.example.com"}.For(time.Time{}, 1)
	failed, other, rsa := passed, passed, passed
	failed.Problem, other.Name, rsa.Key = "The name server refused the update.", "other.example.com", certs.KeyRSA
	for what, tt := range map[string]struct {
		tested *system.ACMERun
		form   url.Values
		test   bool
	}{
		"no test ran":                               {nil, nil, true},
		"the last test failed":                      {&failed, nil, true},
		"the last test was of another hostname":     {&other, nil, true},
		"the last test was of another key":          {&rsa, nil, true},
		"a credential is entered with it":           {&passed, url.Values{"var.DNSUPDATE_NAMESERVER": {"192.0.2.53"}}, true},
		"the saved values are replaced with it":     {&passed, url.Values{"replace": {"on"}}, true},
		"a test of these choices passed":            {&passed, nil, false},
		"a test passed and a field is sent blank":   {&passed, url.Values{"var.DNSUPDATE_NAMESERVER": {""}}, false},
		"a test passed and another method is saved": {&passed, url.Values{"method": {system.MethodHTTP}}, true},
	} {
		f := setup(t)
		session := f.signIn()
		f.rootLists(updateLists)
		f.rootStatus(system.Status{ACME: system.ACMEState{Terms: terms, Tested: tt.tested}})
		form := url.Values{"do": {"on"}, "name": {"Kiosk.Example.com"}, "terms": {terms}}
		maps.Copy(form, tt.form)
		w := f.request("POST", "/admin/certificate/acme", session, form)
		request, want := f.system.Request(), orders
		if tt.test {
			want = tests
		}
		if a := request.ACME; w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "Successfully enabled Let&#39;s Encrypt. "+want) ||
			!a.On || a.Terms != terms || a.Name != "kiosk.example.com" {
			t.Errorf("turning on when %s: status %d and the request %+v; want 200, the notice %q and the choices saved as turned on: %s", what, w.Code, a, want, w.Body)
		}
		if asked := request.ACME.Test != 0 && request.ACME.Test == request.Serial; asked != tt.test {
			t.Errorf("turning on when %s asked for a test: %t (test %d of request %d), want %t", what, asked, request.ACME.Test, request.Serial, tt.test)
		}
		if sent, kept := form.Get("var.DNSUPDATE_NAMESERVER"), f.system.Credentials().Values["DNSUPDATE_NAMESERVER"]; kept != sent {
			t.Errorf("turning on when %s: the credential is stored: %t, want it stored as sent with the form", what, kept != "")
		}
		if !strings.Contains(f.logs.String(), `"changed":"lets encrypt on"`) {
			t.Errorf("turning on when %s is not recorded as that change", what)
		}
		// The button pressed again while that test has not reported asks
		// for no second one, and says that the first has not ended.
		if tt.test && tt.form == nil {
			w := f.request("POST", "/admin/certificate/acme", session, form)
			if again := f.system.Request().ACME; w.Code != http.StatusOK || again.Test != request.ACME.Test || !again.On ||
				!strings.Contains(w.Body.String(), "A test of these settings is in progress. A certificate is ordered and installed after the test passes.") {
				t.Errorf("turning on again when %s: status %d and the test %d; want 200, the test %d as before and the notice that it has not ended: %s", what, w.Code, again.Test, request.ACME.Test, w.Body)
			}
		}
	}
}

// A data directory copied from the old disk brings a request that names a
// test, which ran on the old server: the new one's root job takes it as
// handled and starts none. The operator reference says to select Save and
// test, so the button asks for a test here, and the page does not follow one
// that never comes.
func TestLetsEncryptTestOfACopiedRequestIsAskedForAgain(t *testing.T) {
	t.Parallel()
	const terms = "https://ca.example.net/terms.pdf"
	f := setup(t)
	session := f.signIn()
	f.rootLists(updateLists)
	f.rootStatus(system.Status{ACME: system.ACMEState{Terms: terms}})
	form := url.Values{"do": {"test"}, "name": {"kiosk.example.com"}, "terms": {terms}}
	f.request("POST", "/admin/certificate/acme", session, form)
	copied := f.system.Request()
	if copied.ACME.Test != copied.Serial {
		t.Fatalf("the request asks for no test: %+v", copied.ACME)
	}
	// The new server's root job has answered the request and started nothing.
	f.rootStatus(system.Status{ACME: system.ACMEState{Terms: terms}})
	body := f.request("GET", "/admin/certificate", session, nil).Body.String()
	if strings.Contains(body, "<span>Test: starting</span>") || strings.Contains(body, `id="progress" data-live`) {
		t.Errorf("the page follows a test that the root job never starts: %s", body)
	}
	w := f.request("POST", "/admin/certificate/acme", session, form)
	if again := f.system.Request(); w.Code != http.StatusOK || again.ACME.Test != again.Serial || again.Serial == copied.Serial ||
		!strings.Contains(w.Body.String(), "A test order is placed with the staging environment.") {
		t.Errorf("Save and test over a copied request: status %d and the test %d of request %d; want 200, a new test asked for and its notice: %s",
			w.Code, again.ACME.Test, again.Serial, w.Body)
	}
}

// After the request file was removed, the requests count again from 1, and
// the root job keeps its last test without the serial of the earlier count.
// A test asked for in the new count is then shown as starting and followed,
// not as the kept test's result.
func TestLetsEncryptTestOfANewCountIsFollowed(t *testing.T) {
	t.Parallel()
	const terms = "https://ca.example.net/terms.pdf"
	f := setup(t)
	session := f.signIn()
	f.rootLists(updateLists)
	f.rootStatus(system.Status{ACME: system.ACMEState{Terms: terms}})
	f.request("POST", "/admin/certificate/acme", session, url.Values{"do": {"test"}, "name": {"kiosk.example.com"}, "terms": {terms}})
	asked := f.system.Request()
	if asked.ACME.Test != asked.Serial {
		t.Fatalf("the request asks for no test: %+v", asked.ACME)
	}
	kept := asked.ACME.For(f.now.Add(-time.Hour), 0)
	kept.Steps = []system.Step{{Name: "Hostname"}, {Name: "Test order"}}
	f.rootStatus(system.Status{ACME: system.ACMEState{Terms: terms, Tested: &kept, Started: f.now.Add(-time.Hour)}})
	body := f.request("GET", "/admin/certificate", session, nil).Body.String()
	if !strings.Contains(body, "<span>Test: starting</span>") || strings.Contains(body, "<span>Test: passed, ") || !strings.Contains(body, `id="progress" data-live="2"`) {
		t.Errorf("with a test kept from an earlier count, the page shows it as the result of the test asked for now, or does not follow that one: %s", body)
	}
	// Its report, under the serial that asked for it, ends the wait.
	kept.Serial = asked.Serial
	f.rootStatus(system.Status{ACME: system.ACMEState{Terms: terms, Tested: &kept, Started: f.now.Add(-time.Hour)}})
	if body := f.request("GET", "/admin/certificate", session, nil).Body.String(); !strings.Contains(body, "<span>Test: passed, ") || strings.Contains(body, `id="progress" data-live`) {
		t.Errorf("once the test of the new count reported, the page does not show it as passed, or still follows it: %s", body)
	}
}

// Another validation method or DNS provider is no other certificate: the
// root job orders again when the one it has is due, up to a day later. Until
// then the page shows the order that passed, and follows nothing.
func TestLetsEncryptOrderStandsWhenOnlyTheMethodChanges(t *testing.T) {
	t.Parallel()
	const terms = "https://ca.example.net/terms.pdf"
	f := setup(t)
	session := f.signIn()
	f.rootLists(updateLists)
	now := system.ACME{On: true, Name: "kiosk.example.com", Method: system.MethodHTTP, Terms: terms}
	if err := f.system.SaveACME(now); err != nil {
		t.Fatal(err)
	}
	tested := now.For(f.now.Add(-time.Minute), 1)
	ordered := system.ACME{Name: now.Name}.For(f.now.Add(-time.Hour), 1)
	f.rootStatus(system.Status{ACME: system.ACMEState{Terms: terms, Tested: &tested, Ordered: &ordered, Started: f.now.Add(-time.Hour)}})
	body := f.request("GET", "/admin/certificate", session, nil).Body.String()
	if !strings.Contains(body, "<span>Order: passed, ") || strings.Contains(body, "<span>Order: starting</span>") ||
		strings.Contains(body, `id="progress" data-live`) || !strings.Contains(body, "<dt>Status</dt><dd>Enabled</dd>") {
		t.Errorf("after only the validation method changed, the page lacks the order that passed, shows one as starting, or is followed: %s", body)
	}
	// Another key is another certificate, which the root job orders at once.
	now.Key = "ec384"
	if err := f.system.SaveACME(now); err != nil {
		t.Fatal(err)
	}
	tested = now.For(f.now, 2)
	f.rootStatus(system.Status{ACME: system.ACMEState{Terms: terms, Tested: &tested, Ordered: &ordered, Started: f.now.Add(-time.Hour)}})
	if body := f.request("GET", "/admin/certificate", session, nil).Body.String(); !strings.Contains(body, "<span>Order: starting</span>") {
		t.Errorf("after the key changed, the page does not show the order of the new certificate as starting: %s", body)
	}
}

// A CA may name no subscriber agreement (RFC 8555), as an internal one that
// acme.conf names: there is none to accept. The first Get certificate asks
// for the test that asks the CA, as with any CA, and the second enables
// certificates, while the page says that the CA names none.
func TestLetsEncryptWithACAThatNamesNoAgreement(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	f.rootLists(updateLists)
	form := url.Values{"do": {"on"}, "name": {"kiosk.example.com"}}
	w := f.request("POST", "/admin/certificate/acme", session, form)
	asked := f.system.Request()
	if w.Code != http.StatusOK || asked.ACME.On || asked.ACME.Test != asked.Serial {
		t.Fatalf("Get certificate before the CA was asked: status %d and %+v, want 200 and a test asked for", w.Code, asked.ACME)
	}
	tested := asked.ACME.For(f.now, asked.Serial)
	tested.Steps = []system.Step{{Name: "Hostname"}, {Name: "Certificate authority"}, {Name: "Test order"}}
	f.rootStatus(system.Status{ACME: system.ACMEState{NoTerms: true, Tested: &tested}})
	body := f.request("GET", "/admin/certificate", session, nil).Body.String()
	if !strings.Contains(body, "The certificate authority names no subscriber agreement.") || strings.Contains(body, `name="terms"`) ||
		strings.Contains(body, "Displayed within seconds") || !strings.Contains(body, `<button class="primary" name="do" value="on">`) {
		t.Errorf("after the CA named no agreement, the page does not say so, offers one to accept, or offers no certificate: %s", body)
	}
	w = f.request("POST", "/admin/certificate/acme", session, form)
	if got := f.system.Request().ACME; w.Code != http.StatusOK || !got.On || got.Terms != "" ||
		!strings.Contains(w.Body.String(), "s Encrypt. A certificate is ordered, and installed after it passes its checks.") {
		t.Errorf("Get certificate with a CA that names no agreement: status %d and %+v, want 200 and certificates enabled: %s", w.Code, got, w.Body)
	}
	// Nothing is left to accept, so the main button saves and tests.
	if body := f.request("GET", "/admin/certificate", session, nil).Body.String(); !strings.Contains(body, `<button class="primary" name="do" value="test">`) ||
		!strings.Contains(body, "<dt>Status</dt><dd>In progress</dd>") {
		t.Errorf("once certificates are enabled without an agreement, the page still asks for one, or follows no order: %s", body)
	}
}

// After a failed order the root job tries again by itself, later after every
// failure, and at once when it is asked to check the renewal. The page says
// both under the failure, and is not followed: nothing comes within seconds.
// Paused, nothing comes by itself.
func TestLetsEncryptFailedOrderSaysWhatComesNext(t *testing.T) {
	t.Parallel()
	const terms = "https://ca.example.net/terms.pdf"
	f := setup(t)
	session := f.signIn()
	f.rootLists(updateLists)
	choices := system.ACME{On: true, Name: "kiosk.example.com", Terms: terms}
	failed := func() string {
		t.Helper()
		if err := f.system.SaveACME(choices); err != nil {
			t.Fatal(err)
		}
		tested, ordered := choices.For(f.now.Add(-2*time.Hour), 1), choices.For(f.now.Add(-time.Hour), 1)
		ordered.Problem = "The ACME client failed: no answer."
		f.rootStatus(system.Status{ACME: system.ACMEState{Terms: terms, Tested: &tested, Ordered: &ordered, Next: f.now.Add(time.Hour), Started: f.now.Add(-time.Hour)}})
		return f.request("GET", "/admin/certificate", session, nil).Body.String()
	}
	body := failed()
	const how = `<p class="note">To try now, select Check renewal.</p>`
	next := regexp.MustCompile(`<li class="fail">.*?<span>Order: The ACME client failed: no answer\.</span></li><li class="todo">.*?<span>Next attempt: [^<]*\d[^<]*</span></li>`)
	if !next.MatchString(body) || !strings.Contains(body, how) || strings.Contains(body, `id="progress" data-live`) {
		t.Errorf("after a failed order the page does not say when the next attempt is made and how to try now, or is followed: %s", body)
	}
	// A press of Get certificate, as after the CA changed its agreement,
	// orders nothing by itself: the order keeps its schedule.
	w := f.request("POST", "/admin/certificate/acme", session, url.Values{"do": {"on"}, "name": {"kiosk.example.com"}, "terms": {terms}})
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "A certificate is ordered, and installed") ||
		!strings.Contains(w.Body.String(), "A certificate is ordered at the next attempt, displayed under Renewal. To order now, select Check renewal.") {
		t.Errorf("Get certificate while certificates are enabled and an order waits: status %d, want 200 and the notice of the next attempt: %s", w.Code, w.Body)
	}
	choices.Paused = true
	if body := failed(); !strings.Contains(body, "<span>Next attempt: none while renewal is paused</span>") || !strings.Contains(body, how) {
		t.Errorf("after a failed order, with renewal paused, the page does not say that no attempt comes by itself: %s", body)
	}
}

// The last order counts only for the hostname and key type of the saved
// choices. The root job orders another certificate as soon as its test has
// passed, whatever became of the order before it, so the page shows neither
// that order's failure nor its schedule as this certificate's.
func TestLetsEncryptOrderOfAnotherHostnameIsNotThisOnes(t *testing.T) {
	t.Parallel()
	const terms, problem = "https://ca.example.net/terms.pdf", "The ACME client failed: no answer."
	f := setup(t)
	session := f.signIn()
	f.rootLists(updateLists)
	before := system.ACME{On: true, Name: "kiosk.example.com", Terms: terms}
	choices := system.ACME{On: true, Name: "visitor.example.com", Terms: terms}
	shown := func() string {
		t.Helper()
		if err := f.system.SaveACME(choices); err != nil {
			t.Fatal(err)
		}
		tested, ordered := choices.For(f.now.Add(-time.Minute), 1), before.For(f.now.Add(-time.Hour), 1)
		ordered.Problem = problem
		f.rootStatus(system.Status{ACME: system.ACMEState{Terms: terms, Tested: &tested, Ordered: &ordered, Next: f.now.Add(time.Hour), Started: f.now.Add(-time.Hour)}})
		return f.request("GET", "/admin/certificate", session, nil).Body.String()
	}
	foreign := func(what, body string) {
		t.Helper()
		for _, other := range []string{problem, "<dt>Last failure</dt>", "Next attempt", "To try now, select Check renewal."} {
			if strings.Contains(body, other) {
				t.Errorf("%s, the page shows %q of the order for %s as the one for %s: %s", what, other, before.Name, choices.Name, body)
			}
		}
	}
	body := shown()
	foreign("after the hostname changed and its test passed", body)
	if !strings.Contains(body, "<span>Order: starting</span>") || !strings.Contains(body, `id="progress" data-live="2"`) {
		t.Errorf("after the hostname changed and its test passed, the page does not follow the order that the root job starts: %s", body)
	}
	// Paused, the root job orders no other certificate either.
	choices.Paused = true
	body = shown()
	foreign("with renewal paused", body)
	if !strings.Contains(body, "<span>Order: renewal is paused</span>") || strings.Contains(body, `id="progress" data-live`) {
		t.Errorf("with renewal paused, the page does not say that the order of the new hostname waits for it, or is followed: %s", body)
	}
	// The same order counts once the choices name its hostname again.
	choices = before
	if body := shown(); !strings.Contains(body, `<p class="problem">`+problem+`</p>`) || !strings.Contains(body, "<dt>Last failure</dt>") ||
		!strings.Contains(body, "<span>Order: "+problem+"</span>") {
		t.Errorf("the failed order of the saved hostname is not shown as its problem, its last failure and its order: %s", body)
	}
}

// The root job orders nothing while a change of the web server waits for a
// browser's confirmation. The page says what the order waits for: an order
// shown as starting would be followed for the three minutes that the
// confirmation may take.
func TestLetsEncryptOrderWaitsForAChangeToBeConfirmed(t *testing.T) {
	t.Parallel()
	const terms = "https://ca.example.net/terms.pdf"
	f := setup(t)
	session := f.signIn()
	f.rootLists(updateLists)
	choices := system.ACME{On: true, Name: "kiosk.example.com", Terms: terms}
	if err := f.system.SaveACME(choices); err != nil {
		t.Fatal(err)
	}
	tested := choices.For(f.now.Add(-time.Minute), 1)
	report := system.Status{ACME: system.ACMEState{Terms: terms, Tested: &tested}}
	report.Web.Pending = &system.Pending{Serial: 1, Deadline: f.now.Add(time.Minute)}
	f.rootStatus(report)
	const waits = "<span>Order: pending the confirmation of the web server settings</span>"
	body := f.request("GET", "/admin/certificate", session, nil).Body.String()
	if !strings.Contains(body, waits) || strings.Contains(body, "<span>Order: starting</span>") || strings.Contains(body, `id="progress" data-live`) ||
		!strings.Contains(body, "<dt>Status</dt><dd>Enabled</dd>") {
		t.Errorf("while a change waits for its confirmation, the page does not say that the order waits for it, shows the order as starting, or follows it: %s", body)
	}
	// Confirmed or undone, the change holds nothing up.
	report.Web.Pending = nil
	f.rootStatus(report)
	if body := f.request("GET", "/admin/certificate", session, nil).Body.String(); strings.Contains(body, waits) || !strings.Contains(body, "<span>Order: starting</span>") {
		t.Errorf("once no change waits, the page does not show the order as starting: %s", body)
	}
}

// Settings that Test only saved are no enabled certificates: the status
// reads Disabled, so the button that deletes them says that it deletes them,
// and so does its answer.
func TestLetsEncryptSettingsWithoutCertificatesAreDeleted(t *testing.T) {
	t.Parallel()
	const terms = "https://ca.example.net/terms.pdf"
	f := setup(t)
	session := f.signIn()
	f.rootLists(updateLists)
	f.rootStatus(system.Status{ACME: system.ACMEState{Terms: terms}})
	for _, c := range []struct {
		do, button, notice string
	}{
		{"test", "<span>Delete Let's Encrypt settings</span>", "Successfully deleted the Let's Encrypt settings and the saved DNS provider credentials."},
		{"on", "<span>Disable Let's Encrypt</span>", "Successfully disabled Let's Encrypt. The active certificate remains until it expires or is replaced."},
	} {
		f.request("POST", "/admin/certificate/acme", session, url.Values{"do": {c.do}, "name": {"kiosk.example.com"}, "terms": {terms}})
		f.rootStatus(system.Status{ACME: system.ACMEState{Terms: terms}})
		body := f.request("GET", "/admin/certificate", session, nil).Body.String()
		if strings.Count(body, "<span>Delete Let's Encrypt settings</span>")+strings.Count(body, "<span>Disable Let's Encrypt</span>") != 1 || !strings.Contains(body, c.button) {
			t.Errorf("after %q the page lacks the one button %q", c.do, c.button)
		}
		w := f.request("POST", "/admin/certificate/acme", session, url.Values{"do": {"off"}})
		if w.Code != http.StatusOK || f.system.Request().ACME.Name != "" || !strings.Contains(w.Body.String(), html.EscapeString(c.notice)) {
			t.Errorf("the button after %q: status %d, want 200, no settings left and the notice %q: %s", c.do, w.Code, c.notice, w.Body)
		}
	}
}

//go:build browser

package kiosk

// These tests run the kiosk page in a real browser: a headless Chromium
// loads the page from the handlers, and the test simulates a guest's taps.
// No other test runs the page's script, so these tests are the only proof
// that the guest flow works. They are behind a build tag because they need
// the browser, which the lab's builder has:
//
//	go test -tags browser -run InABrowser ./internal/kiosk

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/browsertest"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/web"
)

// browser is the driver plus helpers specific to the kiosk page: its
// screens and its form.
type browser struct {
	*browsertest.Browser
	t *testing.T
}

func startBrowser(t *testing.T) browser {
	t.Helper()
	return browser{browsertest.Start(t), t}
}

// screen waits until the named screen is the only one shown.
func (b browser) screen(name string) {
	b.t.Helper()
	b.Wait("the "+name+" screen",
		`document.readyState === 'complete' && document.querySelectorAll('main > section:not([hidden])').length === 1 && !document.querySelector('#`+name+`').hidden && !document.querySelector('#`+name+`').inert`,
		5*time.Second)
}

// fill types into the About you form as a guest would, and submits it.
func (b browser) fill(name, company, host, purpose string) {
	b.t.Helper()
	fields := map[string]string{"name": name, "company": company, "host": host, "purpose": purpose}
	for field, value := range fields {
		data, _ := json.Marshal(value)
		b.Do(`(() => { const f = document.querySelector('#about form').elements['` + field + `']; f.value = ` + string(data) + `; f.dispatchEvent(new Event('input', { bubbles: true })); })()`)
	}
	b.Click(`#about input[name=us_person][value=yes]`)
	b.Do(`document.querySelector('#about form').requestSubmit()`)
}

// Not parallel: the page's timers are shortened, and a busy machine would
// leave the test too little time to act within them.
func TestKioskPageInABrowser(t *testing.T) {
	f := setup(t)
	f.now = time.Now() // the page's requests are spread over real seconds
	// asked counts the page's requests to the server after it has loaded:
	// every request except static files and polls of the health route.
	var asked atomic.Int64
	// held, when set, keeps the next check-in at the server until the test
	// lets it go, so that the test can act while the page waits for the
	// response.
	type gate struct{ arrived, release chan struct{} }
	var held atomic.Pointer[gate]
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" && !strings.HasPrefix(r.URL.Path, "/static/") {
			asked.Add(1)
		}
		if r.Method == http.MethodPut {
			if g := held.Swap(nil); g != nil {
				close(g.arrived)
				<-g.release
			}
		}
		f.handler.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)

	b := startBrowser(t)
	b.Cookie("__Host-kiosk", f.token, server.URL)
	b.Open(server.URL + "/")
	b.screen("welcome")
	// The icons use the look. The fill inside an icon has the opacity the
	// theme sets (the library's own style attribute would set it, but the
	// content security policy blocks style attributes), and the page uses
	// the theme's colors.
	if tint := b.Do(`getComputedStyle(document.querySelector('#welcome .icon [opacity]')).opacity`); tint != "0.15" {
		t.Errorf("the fill inside an icon has the opacity %v, want the theme's 0.15", tint)
	}
	if accent := b.Do(`getComputedStyle(document.documentElement).getPropertyValue('--accent').trim()`); accent != "#265DFA" {
		t.Errorf("the page's --accent color is %v, want #265DFA", accent)
	}
	loaded := asked.Load()

	// Check in: Welcome, About you, the agreement, Done.
	b.Click(`[data-go=about]`)
	b.screen("about")
	if focused := b.Do(`document.activeElement.name`); focused != "name" {
		t.Errorf("the About you screen focuses the field %v, want name", focused)
	}
	// A tablet in landscape orientation leaves the page about 620 pixels of
	// height in a browser tab. The whole form fits without scrolling, and a
	// field's optional mark is on the same line as its label.
	if err := b.Call("Emulation.setDeviceMetricsOverride", map[string]any{"width": 1280, "height": 620, "deviceScaleFactor": 1, "mobile": false}, nil); err != nil {
		t.Fatal(err)
	}
	b.Wait("a window of 1280 by 620 pixels", `innerWidth === 1280 && innerHeight === 620`, 3*time.Second)
	if wrong := b.Do(`(() => {
		const form = document.querySelector('#about form');
		const mark = form.querySelector('small').getBoundingClientRect();
		const field = form.elements.company.getBoundingClientRect();
		if (form.scrollHeight > form.clientHeight) return 'it holds ' + form.scrollHeight + ' pixels and shows ' + form.clientHeight;
		if (mark.bottom > field.top || mark.left <= field.left) return 'optional is not on the line of its label';
		return '';
	})()`); wrong != "" {
		t.Errorf("the About you form in a window of 1280 by 620: %v", wrong)
	}
	if err := b.Call("Emulation.clearDeviceMetricsOverride", nil, nil); err != nil {
		t.Fatal(err)
	}
	// An empty form cannot be submitted.
	b.Do(`document.querySelector('#about form').requestSubmit()`)
	time.Sleep(200 * time.Millisecond)
	b.screen("about")
	b.fill("Jane Doe", "Acme", "Sam Host", "Meeting")
	b.screen("agreement")
	if who := b.Text("#who"); who != "Jane Doe, Acme" {
		t.Errorf("the agreement screen names the guest as %q, want \"Jane Doe, Acme\"", who)
	}
	b.Wait("the I agree button to be enabled (the NDA text fits the screen)", `!document.querySelector('#agree').disabled`, 3*time.Second)
	// The request budget for a screen change is zero. The guest is on the
	// third screen, and the server has received no request since the page
	// loaded.
	if n := asked.Load() - loaded; n != 0 {
		t.Errorf("the page sent %d requests to the server between the Welcome screen and the agreement screen, want 0", n)
	}
	b.Click("#agree")
	b.screen("done")
	if title, text := b.Text("#done-title"), b.Text("#done-text"); title != "Thank you, Jane." || text != "You are checked in to see Sam Host." {
		t.Errorf("the Done screen shows the title %q and the text %q, want \"Thank you, Jane.\" and \"You are checked in to see Sam Host.\"", title, text)
	}
	visits, err := f.store.Visits(t.Context(), store.Filter{})
	if err != nil || len(visits) != 1 || visits[0].Detail.Name != "Jane Doe" || visits[0].Detail.Company != "Acme" || !visits[0].Detail.USPerson {
		t.Fatalf("stored visits: %+v, error %v, want one visit of Jane Doe of Acme, a US person", visits, err)
	}

	// Done returns to Welcome automatically (after 10 seconds, here 1), and
	// none of the last guest's data is left in the form.
	b.screen("welcome")
	if left := b.Do(`[...document.querySelector('#about form').elements].map((e) => e.type === 'radio' ? (e.checked ? 'x' : '') : e.value).join('') + document.querySelector('#who').textContent`); left != "" {
		t.Errorf("the form still contains the last guest's data: %q", left)
	}
	// The return is proven. A later passage that ends on Done and is about
	// something else leaves it by loading the page again, which does not
	// wait out the second.
	home := func() {
		t.Helper()
		b.Open(server.URL + "/")
		b.screen("welcome")
	}

	// Check out: two taps, then Undo.
	b.Click(`[data-go=checkout]`)
	b.screen("checkout")
	b.Wait("one name in the check-out list", `document.querySelectorAll('#checkout .names button').length === 1`, 3*time.Second)
	if label := b.Text("#checkout .names button"); label != "Jane D." {
		t.Errorf("the check-out list shows %q, want \"Jane D.\"", label)
	}
	if b.Do(`document.querySelector('#checkout input').hidden`) != true {
		t.Error("the search box is visible for a list of one name")
	}
	b.Click("#checkout .names button")
	b.screen("done")
	if title := b.Text("#done-title"); title != "Goodbye, Jane." {
		t.Errorf("the Done screen shows the title %q, want \"Goodbye, Jane.\"", title)
	}
	b.Click("#undo")
	b.Wait("the Done screen to show the title Check-out undone.", `document.querySelector('#done-title').textContent === 'Check-out undone.'`, 3*time.Second)
	home()
	visits, err = f.store.Visits(t.Context(), store.Filter{})
	if err != nil || len(visits) == 0 {
		t.Fatalf("stored visits after the undo: %d visits, error %v; want the visit and no error", len(visits), err)
	}
	if visits[0].State != store.StateOpen {
		t.Errorf("the visit's state after the undo is %s, want the open state", visits[0].State)
	}

	// A screen with a guest's data on it resets when nobody touches it (after
	// 60 seconds, here 1.2). Half that time after the last touch, the screen
	// has not reset yet.
	b.Click(`[data-go=about]`)
	b.screen("about")
	b.Do(`document.querySelector('#about form').elements.name.value = 'Left Behind'`)
	time.Sleep(600 * time.Millisecond)
	b.screen("about")
	b.Wait("the idle reset to the Welcome screen", `!document.querySelector('#welcome').hidden`, 5*time.Second)
	if left := b.Do(`document.querySelector('#about form').elements.name.value`); left != "" {
		t.Errorf("the idle reset left %q in the name field", left)
	}

	// A new NDA text: the idle kiosk reloads itself (it polls every 30
	// seconds, here 0.6). The text is long, so I agree stays disabled until
	// the guest scrolls to its end.
	long := strings.Repeat("Everything you see here is confidential.\n\n", 80)
	if _, err := f.store.PublishNDA(t.Context(), long, "admin@example.com", f.now); err != nil {
		t.Fatal(err)
	}
	b.Wait("the page to load the new NDA text", `document.body.dataset.nda === '2'`, 10*time.Second)
	b.screen("welcome")
	b.Click(`[data-go=about]`)
	b.screen("about")
	b.fill("Raj van der Berg", "", "Sam Host", "Delivery")
	b.screen("agreement")
	if who := b.Text("#who"); who != "Raj van der Berg" {
		t.Errorf("the agreement screen names the guest as %q, want \"Raj van der Berg\"", who)
	}
	time.Sleep(300 * time.Millisecond)
	if b.Do(`document.querySelector('#agree').disabled`) != true {
		t.Fatal("the I agree button is enabled before the guest scrolled to the end of the NDA text")
	}
	b.Do(`document.querySelector('#nda').scrollTo(0, 1e6)`)
	b.Wait("the I agree button to be enabled after scrolling to the end of the NDA text", `!document.querySelector('#agree').disabled`, 3*time.Second)

	// The text is replaced while the guest reads it: the check-in is
	// rejected, and the new text is loaded into the page while the guest
	// stays on the agreement and no typed data is lost.
	if _, err := f.store.PublishNDA(t.Context(), "A third text.", "admin@example.com", f.now); err != nil {
		t.Fatal(err)
	}
	b.Click("#agree")
	b.Wait("the page to load the third NDA text", `document.body.dataset.nda === '3' && document.querySelector('#nda').textContent.includes('A third text.')`, 5*time.Second)
	if visits, _ = f.store.Visits(t.Context(), store.Filter{}); len(visits) != 1 {
		t.Errorf("%d visits after the rejected check-in, want 1", len(visits))
	}
	b.screen("agreement")
	if who, notice := b.Text("#who"), b.Text("#notice"); who != "Raj van der Berg" || notice != "The agreement has been updated. Please read it again." {
		t.Errorf("after the new NDA text the agreement screen names the guest as %q and shows the notice %q, want \"Raj van der Berg\" and \"The agreement has been updated. Please read it again.\"", who, notice)
	}
	b.Wait("the I agree button to be enabled for the new NDA text", `!document.querySelector('#agree').disabled`, 3*time.Second)
	b.Click("#agree")
	b.screen("done")
	if visits, _ = f.store.Visits(t.Context(), store.Filter{}); len(visits) != 2 || visits[0].NDAVersion != 3 && visits[1].NDAVersion != 3 {
		t.Errorf("visits after the check-in under the third NDA text: %+v, want 2 visits, one of them with NDA version 3", visits)
	}
	home()

	// The text is replaced while a guest types: the page's own poll loads it
	// (every 30 seconds, here 0.6), and the form keeps its contents.
	b.Click(`[data-go=about]`)
	b.screen("about")
	b.Do(`document.querySelector('#about form').elements.name.value = 'Half Typed'`)
	if _, err := f.store.PublishNDA(t.Context(), "A fourth text.", "admin@example.com", f.now); err != nil {
		t.Fatal(err)
	}
	b.Wait("the page to load the fourth NDA text", `document.body.dataset.nda === '4' && document.querySelector('#nda').textContent.includes('A fourth text.')`, 10*time.Second)
	if typed := b.Do(`document.querySelector('#about form').elements.name.value`); typed != "Half Typed" || b.Do(`document.querySelector('#about').hidden`) != false {
		t.Errorf("after the new NDA text the name field contains %v, want Half Typed on a visible About you screen", typed)
	}
	b.Click(`#about [data-reset]`)

	// The text is replaced while a check-in is on its way to the server: the
	// page's poll loads the new text, and the check-in is then rejected. The
	// new text is long, so I agree is disabled when the response arrives and
	// stays disabled until the guest has scrolled to the end of the text.
	b.screen("welcome")
	b.Click(`[data-go=about]`)
	b.screen("about")
	b.fill("Mid Flight", "", "Sam Host", "An audit")
	b.screen("agreement")
	b.Wait("the I agree button to be enabled for the fourth NDA text", `!document.querySelector('#agree').disabled`, 3*time.Second)
	pending := &gate{make(chan struct{}), make(chan struct{})}
	release := sync.OnceFunc(func() { close(pending.release) })
	t.Cleanup(release) // a test that fails here must not leave the server waiting
	held.Store(pending)
	b.Click("#agree")
	select {
	case <-pending.arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("the check-in did not reach the server within 5 seconds")
	}
	if dimmed := b.Do(`getComputedStyle(document.querySelector('#agreement .actions')).opacity`); dimmed != "0.45" {
		t.Errorf("the buttons of the agreement screen have the opacity %v while the check-in is pending, want 0.45", dimmed)
	}
	if _, err := f.store.PublishNDA(t.Context(), long, "admin@example.com", f.now); err != nil {
		t.Fatal(err)
	}
	b.Wait("the page to load the fifth NDA text while the check-in is pending", `document.body.dataset.nda === '5' && document.querySelector('#agreement .actions').inert`, 5*time.Second)
	release()
	b.Wait("the response to the check-in that was held", `!document.querySelector('#agreement .actions').inert`, 5*time.Second)
	time.Sleep(300 * time.Millisecond)
	if b.Do(`document.querySelector('#agree').disabled`) != true {
		t.Fatal("the I agree button is enabled for an NDA text that arrived during the check-in, before the guest scrolled to its end")
	}
	if notice := b.Text("#notice"); notice != "The agreement has been updated. Please read it again." {
		t.Errorf("after the rejected check-in the agreement screen shows the notice %q, want \"The agreement has been updated. Please read it again.\"", notice)
	}
	if visits, _ = f.store.Visits(t.Context(), store.Filter{Query: "Mid Flight"}); len(visits) != 0 {
		t.Errorf("%d visits of the guest whose check-in was rejected, want 0", len(visits))
	}
	b.Do(`document.querySelector('#nda').scrollTo(0, 1e6)`)
	b.Wait("the I agree button to be enabled after scrolling to the end of the fifth NDA text", `!document.querySelector('#agree').disabled`, 3*time.Second)
	b.Click("#agree")
	b.screen("done")
	if visits, _ = f.store.Visits(t.Context(), store.Filter{Query: "Mid Flight"}); len(visits) != 1 || visits[0].NDAVersion != 5 {
		t.Errorf("visits of the guest after the check-in under the fifth NDA text: %+v, want 1 visit with NDA version 5", visits)
	}
	// The guests that follow agree without scrolling, so the text is short
	// again. The idle kiosk reloads itself with it.
	if _, err := f.store.PublishNDA(t.Context(), "A sixth text.", "admin@example.com", f.now); err != nil {
		t.Fatal(err)
	}
	b.Wait("the idle page to load the sixth NDA text", `document.body.dataset.nda === '6'`, 10*time.Second)

	// A guest whom a host entered before the visit taps I am expected, then
	// the name, and the form is filled in. The guest answers the remaining
	// question and agrees, and the expected guest entry is consumed.
	f.expect("NYC", 0, "Ada Lovelace")
	b.screen("welcome")
	b.Click(`[data-go=about]`)
	b.screen("about")
	b.Click(`[data-go=expected]`)
	b.screen("expected")
	b.Wait("one name in the list of expected guests", `document.querySelectorAll('#expected .names button').length === 1`, 3*time.Second)
	if label := b.Text("#expected .names button"); label != "Ada L." {
		t.Errorf("the list of expected guests shows %q, want \"Ada L.\"", label)
	}
	b.Click("#expected .names button")
	b.screen("about")
	if filled := b.Do(`['name', 'company', 'host', 'purpose'].map((n) => document.querySelector('#about form').elements[n].value).join('|')`); filled != "Ada Lovelace|Analytical Engines|Sam Host|A demonstration" {
		t.Errorf("the form was filled in with %v, want Ada Lovelace|Analytical Engines|Sam Host|A demonstration", filled)
	}
	if focused := b.Do(`document.activeElement.tagName`); focused != "H1" {
		t.Errorf("a prefilled form focuses the element %v, want H1", focused)
	}
	b.Click(`#about input[name=us_person][value=no]`)
	b.Do(`document.querySelector('#about form').requestSubmit()`)
	b.screen("agreement")
	if who := b.Text("#who"); who != "Ada Lovelace, Analytical Engines" {
		t.Errorf("the agreement screen names the guest as %q, want \"Ada Lovelace, Analytical Engines\"", who)
	}
	b.Wait("the I agree button to be enabled for the expected guest", `!document.querySelector('#agree').disabled`, 3*time.Second)
	b.Click("#agree")
	b.screen("done")
	if title, text := b.Text("#done-title"), b.Text("#done-text"); title != "Thank you, Ada." || text != "You are checked in to see Sam Host." {
		t.Errorf("the Done screen shows the title %q and the text %q, want \"Thank you, Ada.\" and \"You are checked in to see Sam Host.\"", title, text)
	}
	if visits, _ = f.store.Visits(t.Context(), store.Filter{Query: "Lovelace"}); len(visits) != 1 || visits[0].Detail.Purpose != "A demonstration" || visits[0].Detail.USPerson {
		t.Errorf("visits of the expected guest: %+v, want one visit with the purpose A demonstration, not a US person", visits)
	}
	if left, err := f.store.ExpectedGuests(t.Context(), nil); err != nil || len(left) != 0 {
		t.Errorf("expected guests after the check-in: %+v, error %v, want none", left, err)
	}
	// A guest whose host answered the US person question in advance: a tap
	// on the name leads straight to the agreement, and the visit stores the
	// host's answer. Back leads to the form, without the question.
	f.expect("NYC", 0, "Grace Hopper", true)
	home()
	b.Click(`[data-go=about]`)
	b.screen("about")
	b.Click(`[data-go=expected]`)
	b.screen("expected")
	b.Wait("one name in the list of expected guests, the guest whose host answered the US person question", `document.querySelectorAll('#expected .names button').length === 1`, 3*time.Second)
	b.Click("#expected .names button")
	b.screen("agreement")
	if who := b.Text("#who"); who != "Grace Hopper, Analytical Engines" {
		t.Errorf("the agreement screen names the guest as %q, want \"Grace Hopper, Analytical Engines\"", who)
	}
	b.Click(`#agreement [data-go=about]`)
	b.screen("about")
	if asked := b.Do(`document.querySelector('#about fieldset').hidden && document.querySelector('#about fieldset').disabled`); asked != true {
		t.Errorf("the US person question is shown or enabled for a guest whose host answered it in advance: \"hidden and disabled\" is %v, want true", asked)
	}
	b.Do(`document.querySelector('#about form').requestSubmit()`)
	b.screen("agreement")
	b.Wait("the I agree button to be enabled for the guest whose host answered the US person question", `!document.querySelector('#agree').disabled`, 3*time.Second)
	b.Click("#agree")
	b.screen("done")
	if visits, _ = f.store.Visits(t.Context(), store.Filter{Query: "Hopper"}); len(visits) != 1 || !visits[0].Detail.USPerson {
		t.Errorf("visits of the guest whose host answered the US person question: %+v, want one visit of a US person", visits)
	}
	// The next guest is asked again. Done returns to Welcome by itself here,
	// because that return is what makes the form ask.
	b.screen("welcome")
	b.Click(`[data-go=about]`)
	b.screen("about")
	if asked := b.Do(`document.querySelector('#about fieldset').hidden || document.querySelector('#about fieldset').disabled`); asked != false {
		t.Errorf("the US person question is hidden or disabled for the next guest: \"hidden or disabled\" is %v, want false", asked)
	}
	b.Click(`#about [data-reset]`)

	// With nobody expected, the list says so, and Back returns to the form.
	b.screen("welcome")
	b.Click(`[data-go=about]`)
	b.screen("about")
	b.Click(`[data-go=expected]`)
	b.screen("expected")
	b.Wait("the message for an empty list of expected guests", `!document.querySelector('#expected .lead').hidden`, 3*time.Second)
	b.Click(`#expected [data-go=about]`)
	b.screen("about")
	b.Click(`#about [data-reset]`)

	// The suggested names are part of the page. A page that is an hour old
	// reloads itself while it is idle on Welcome, and then has the names
	// from the latest directory sync. Here the page's clock is moved ahead.
	if n := b.Do(`document.querySelectorAll('#hosts option').length`); n != float64(0) {
		t.Errorf("the page suggests %v names before any is known, want 0", n)
	}
	if err := f.store.SetSitePeople(t.Context(), "NYC", people([]string{"Grace Hopper"})); err != nil {
		t.Fatal(err)
	}
	b.screen("welcome")
	b.Do(`(() => { const now = Date.now; Date.now = () => now() + 3_700_000; window.old = true; })()`)
	b.Wait("the hour-old page to reload itself with one suggested name", `window.old === undefined && document.readyState === 'complete' && document.querySelectorAll('#hosts option').length === 1`, 10*time.Second)
	if name, list := b.Do(`document.querySelector('#hosts option').value`), b.Do(`document.querySelector('#about form').elements.host.list.id`); name != "Grace Hopper" || list != "hosts" {
		t.Errorf("the host field suggests %v from the list %v, want Grace Hopper from the list hosts", name, list)
	}
	// A tablet's clock that ran ahead and is corrected moves back. The page
	// does not wait until that clock has passed the time it was loaded at:
	// a time before the page loaded makes the page as old as an hour does.
	b.screen("welcome")
	b.Do(`(() => { const now = Date.now; Date.now = () => now() - 3_700_000; window.old = true; })()`)
	b.Wait("the page whose clock was set back to reload itself", `window.old === undefined && document.readyState === 'complete' && !!document.querySelector('#welcome')`, 10*time.Second)

	// An Administrator sets the organization's name and chooses another
	// look: the idle kiosk reloads itself and shows both (it polls every 30
	// seconds, here 0.6).
	if err := f.settings.SaveGeneral(t.Context(), "Example Aerospace", "", ""); err != nil {
		t.Fatal(err)
	}
	teal := web.Presets[1].Theme
	teal.Tint = 30
	if err := f.settings.SaveTheme(t.Context(), teal); err != nil {
		t.Fatal(err)
	}
	b.Wait("the page to reload with the organization's name in the Welcome title", `document.readyState === 'complete' && document.querySelector('#welcome-title')?.textContent === 'Welcome to Example Aerospace'`, 10*time.Second)
	if accent, tint := b.Do(`getComputedStyle(document.documentElement).getPropertyValue('--accent').trim()`), b.Do(`getComputedStyle(document.querySelector('#welcome .icon [opacity]')).opacity`); accent != "#008477" || tint != "0.3" {
		t.Errorf("after the new look the --accent color is %v and the opacity of an icon's fill is %v, want #008477 and 0.3", accent, tint)
	}

	// A revoked kiosk: the next request sends the page to the enrollment page.
	kiosks, err := f.store.Kiosks(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.store.RevokeKiosk(t.Context(), kiosks[0].ID, f.now); err != nil {
		t.Fatal(err)
	}
	b.screen("welcome")
	b.Click(`[data-go=checkout]`)
	b.Wait("the enrollment page", `document.querySelector('h1').textContent === 'Enroll this tablet'`, 5*time.Second)

	report, err := f.store.Verify(t.Context(), nil)
	if err != nil || !report.OK() {
		t.Errorf("Verify: report %+v, error %v, want an intact chain", report, err)
	}
}

// A tablet enrolls through the enrollment page, and stays enrolled however
// its browser reaches the page afterwards.
//
// Not parallel: the page's timers are shortened, and a busy machine would
// leave the test too little time to act within them.
func TestEnrollmentInABrowser(t *testing.T) {
	f := setup(t)
	f.now = time.Now()
	server := httptest.NewTLSServer(f.handler)
	t.Cleanup(server.Close)
	// Another site with a link to the kiosk, such as a message, a bookmark
	// page or a search result. To a browser, a host name and an IP address
	// are two different sites.
	elsewhere := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<!doctype html><title>Elsewhere</title><a href="` + server.URL + `/">The kiosk</a>`))
	}))
	t.Cleanup(elsewhere.Close)

	_, code, err := f.store.CreateKiosk(t.Context(), "NYC", "Side door", f.now)
	if err != nil {
		t.Fatal(err)
	}
	b := startBrowser(t)
	// cookie returns the kiosk's cookie as stored in the browser.
	cookie := func() string {
		t.Helper()
		var held struct {
			Cookies []struct{ Name, Value string }
		}
		if err := b.Call("Network.getCookies", map[string]any{"urls": []string{server.URL + "/"}}, &held); err != nil {
			t.Fatal(err)
		}
		for _, c := range held.Cookies {
			if c.Name == "__Host-kiosk" {
				return c.Value
			}
		}
		return ""
	}
	// The public key the browser generated, as the form will send it.
	key := `document.querySelector('input[name=key]')?.value`
	b.Open(server.URL + "/")
	b.Wait("the browser's public key in the form", key+`.length === 44`, 5*time.Second)
	sent, _ := b.Do(key).(string)
	b.Do(`(() => { const field = document.querySelector('input[name=code]'); field.value = '` + code + `'; field.form.requestSubmit(); })()`)
	b.screen("welcome")
	first := cookie()
	enrolled, err := f.store.KioskByToken(t.Context(), first)
	if err != nil || enrolled.Label != "Side door" || base64.StdEncoding.EncodeToString(enrolled.Key) != sent {
		t.Fatalf("the enrolled kiosk is %+v (error %v), want the label Side door and the key %s that the form sent", enrolled, err, sent)
	}

	// From another site: the browser sends the cookie, and the kiosk page
	// loads.
	b.Open(strings.Replace(elsewhere.URL, "127.0.0.1", "localhost", 1) + "/")
	b.Wait("the other site's page", `document.title === 'Elsewhere'`, 5*time.Second)
	b.Click("a")
	b.Wait("the kiosk page after following a link from another site", `document.title === 'Visitor check-in'`, 5*time.Second)
	b.screen("welcome")
	// The cookie is lost but the key is kept: the browser requests a new
	// cookie with a signature, and the page loads as the same kiosk. The
	// tablet's previous token is no longer valid.
	if err := b.Call("Network.clearBrowserCookies", nil, nil); err != nil {
		t.Fatal(err)
	}
	if cookie() != "" {
		t.Fatal("the browser still has the kiosk cookie after its cookies were cleared")
	}
	// The page's last attempt is recorded an hour ahead, as it is after the
	// tablet's clock ran ahead and was corrected. The page does not wait
	// that hour out before it uses the key.
	b.Do(`sessionStorage.setItem('asked', Date.now() + 3_600_000)`)
	b.Open(server.URL + "/")
	second := ""
	for range 250 {
		if second = cookie(); second != "" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	b.Wait("the kiosk page to load with a new cookie obtained with the key", `document.title === 'Visitor check-in' && !!document.querySelector('#welcome')`, 5*time.Second)
	b.screen("welcome")
	if k, err := f.store.KioskByToken(t.Context(), second); err != nil || k.ID != enrolled.ID || second == first {
		t.Fatalf("the kiosk found by the cookie obtained with the key: %+v, error %v, want the same kiosk and a new token", k, err)
	}
	if _, err := f.store.KioskByToken(t.Context(), first); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("looking up the tablet's previous token: error %v, want store.ErrNotFound", err)
	}

	// A revoked tablet's key gets it no cookie. The page keeps the code
	// field, and the browser generates a new key for the next enrollment.
	// The test clears the page's one-minute wait between two attempts.
	if err := f.store.RevokeKiosk(t.Context(), enrolled.ID, f.now); err != nil {
		t.Fatal(err)
	}
	b.Do(`sessionStorage.clear()`)
	b.Open(server.URL + "/")
	b.Wait("a new public key in the form of a revoked tablet", key+`?.length === 44 && `+key+` !== '`+sent+`'`, 5*time.Second)
	if cookie() != second {
		t.Error("a revoked tablet was given a new cookie")
	}
}

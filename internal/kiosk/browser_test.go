//go:build browser

package kiosk

// These tests run the kiosk page in headless Chromium, the only tests that
// run the page's script. The build tag needs the browser the lab's builder
// has:
//
//	go test -tags browser -run InABrowser ./internal/kiosk

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/browsertest"
	"github.com/agentoranger/belvedere/internal/settings"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/storetest"
	"github.com/agentoranger/belvedere/internal/visit"
	"github.com/agentoranger/belvedere/internal/web"
)

// browser is the driver plus the kiosk page's helpers.
type browser struct {
	*browsertest.Browser
	t      *testing.T
	origin string // where the kiosk page is served, for a browser that tablet started
}

func startBrowser(t *testing.T) browser {
	t.Helper()
	return browser{Browser: browsertest.Start(t), t: t}
}

// tablet returns a browser enrolled as the fixture's kiosk, on Welcome. The
// page's requests pass through handler, where a scene counts or holds them.
func tablet(t *testing.T, f *fixture, handler http.Handler) browser {
	t.Helper()
	f.now = time.Now() // the page's requests are spread over real seconds
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	b := startBrowser(t)
	b.origin = server.URL
	b.Cookie("__Host-kiosk", f.token, server.URL)
	b.home()
	return b
}

// home loads the page again, rather than waiting for Done to return to
// Welcome.
func (b browser) home() {
	b.t.Helper()
	b.Open(b.origin + "/")
	b.screen("welcome")
}

// screen waits until the named screen is the only one shown. Whatever a guest
// taps or types into on it is at least 48 pixels high.
func (b browser) screen(name string) {
	b.t.Helper()
	b.Wait("the "+name+" screen",
		`document.readyState === 'complete' && document.querySelectorAll('main > section:not([hidden])').length === 1 && !document.querySelector('#`+name+`').hidden && !document.querySelector('#`+name+`').inert`,
		5*time.Second)
	if small := b.Do(`[...document.querySelectorAll('#` + name + ` :is(button, input:not([type=radio]), .choice)')]
		.filter((el) => el.getClientRects().length && el.getBoundingClientRect().height < 48).map((el) => el.outerHTML.slice(0, 80)).join('\n')`); small != "" {
		b.t.Errorf("the %s screen has touch targets under 48 pixels high:\n%v", name, small)
	}
}

// uncovered fails the test unless the shown notice is in the window and
// covers nothing a guest reads or taps on the screen.
func (b browser) uncovered(name string) {
	b.t.Helper()
	if wrong := b.Do(`(() => {
		const notice = document.querySelector('#notice').getBoundingClientRect();
		if (!notice.height || notice.top < 0 || notice.bottom > innerHeight) return 'the notice is not in the window';
		for (const el of document.querySelectorAll('#` + name + ` :is(h1, button, input, label, #nda, .who, .names)')) {
			const box = el.getBoundingClientRect();
			if (box.height && box.top < notice.bottom && box.bottom > notice.top) return 'the notice covers ' + el.outerHTML.slice(0, 80);
		}
		return '';
	})()`); wrong != "" {
		b.t.Errorf("the notice on the %s screen: %v", name, wrong)
	}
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

// intact fails the test unless the record is an intact chain.
func (f *fixture) intact() {
	f.t.Helper()
	report, err := f.store.Verify(f.t.Context(), nil)
	if err != nil || !report.OK() {
		f.t.Errorf("Verify: report %+v, error %v, want an intact chain", report, err)
	}
}

// Each scene has its own tablet and record.
//
// Not parallel: the page's timers are shortened, and a busy machine would
// leave too little time to act within them. The scenes run beside each other
// only.
func TestKioskPageInABrowser(t *testing.T) {
	for name, scene := range map[string]func(*testing.T){
		"a visit":                 visitScene,
		"a new agreement":         agreementScene,
		"expected guests":         expectedScene,
		"a list of names":         namesScene,
		"names that read alike":   alikeScene,
		"an undo with no answer":  undoScene,
		"a check-out that fails":  failedScene,
		"a check-in sent again":   resentScene,
		"an entry that is gone":   goneScene,
		"an update rolled back":   rolledBackScene,
		"the Done button":         doneScene,
		"the page reloads itself": reloadScene,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			scene(t)
		})
	}
}

// A guest checks in and out, and a screen left alone resets.
func visitScene(t *testing.T) {
	f := setup(t)
	// asked counts requests after the load, except static files and polls.
	var asked atomic.Int64
	b := tablet(t, f, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" && !strings.HasPrefix(r.URL.Path, "/static/") {
			asked.Add(1)
		}
		f.handler.ServeHTTP(w, r)
	}))
	loaded := asked.Load()

	// Check in: Welcome, About you, the agreement, Done.
	b.Click(`[data-go=about]`)
	b.screen("about")
	if focused := b.Do(`document.activeElement.name`); focused != "name" {
		t.Errorf("the About you screen focuses the field %v, want name", focused)
	}
	// A landscape tablet leaves a browser tab about 620 pixels of height: the
	// form fits unscrolled, each optional mark on its label's line.
	b.Resize(1280, 620)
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
	b.Resize(1280, 800)
	// An empty form cannot be submitted, and neither can an address the
	// server would reject after the guest read the agreement.
	b.Do(`document.querySelector('#about form').requestSubmit()`)
	time.Sleep(200 * time.Millisecond)
	b.screen("about")
	if valid := b.Do(`['jane@acme', 'jane..doe@acme.example', 'jane.doe@acme.example', ''].map((typed) => { const field = document.querySelector('#about form').elements.email; field.value = typed; return field.checkValidity(); }).join(' ')`); valid != "false false true true" {
		t.Errorf("the email field takes jane@acme, jane..doe@acme.example, jane.doe@acme.example and no address as %v, want false false true true", valid)
	}
	// Next on the on-screen keyboard arrives as Enter. It leads to the next
	// field, also to an optional one, and submits nothing.
	b.Do(`document.querySelector('#about form').elements.name.focus()`)
	for _, next := range []string{"company", "email", "host", "purpose"} {
		for _, half := range []string{"keyDown", "keyUp"} {
			if err := b.Call("Input.dispatchKeyEvent", map[string]any{"type": half, "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13, "text": "\r"}, nil); err != nil {
				t.Fatal(err)
			}
		}
		if focused := b.Do(`document.activeElement.name`); focused != next {
			t.Errorf("Next on the keyboard leads to the field %v, want %s", focused, next)
		}
	}
	b.fill("Jane Doe", "Acme", "Sam Host", "Meeting")
	b.screen("agreement")
	if who := b.Text("#who"); who != "Jane Doe, Acme" {
		t.Errorf("the agreement screen names the guest as %q, want \"Jane Doe, Acme\"", who)
	}
	b.Wait("the I agree button to be enabled (the NDA text fits the screen)", `!document.querySelector('#agree').disabled`, 3*time.Second)
	// The request budget for a screen change is zero.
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

	// Done returns to Welcome by itself (10 seconds, here 1), form emptied.
	b.screen("welcome")
	if left := b.Do(`[...document.querySelector('#about form').elements].map((e) => e.type === 'radio' ? (e.checked ? 'x' : '') : e.value).join('') + document.querySelector('#who').textContent`); left != "" {
		t.Errorf("the form still contains the last guest's data: %q", left)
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
	b.home()
	visits, err = f.store.Visits(t.Context(), store.Filter{})
	if err != nil || len(visits) != 1 {
		t.Fatalf("stored visits after the undo: %d visits, error %v; want the visit and no error", len(visits), err)
	}
	if visits[0].State != store.StateOpen {
		t.Errorf("the visit's state after the undo is %s, want the open state", visits[0].State)
	}

	// A screen with a guest's data resets when untouched (60 seconds, here
	// 1.2), and not at half that time.
	b.Click(`[data-go=about]`)
	b.screen("about")
	b.Do(`document.querySelector('#about form').elements.name.value = 'Left Behind'`)
	time.Sleep(600 * time.Millisecond)
	b.screen("about")
	b.Wait("the idle reset to the Welcome screen", `!document.querySelector('#welcome').hidden`, 5*time.Second)
	if left := b.Do(`document.querySelector('#about form').elements.name.value`); left != "" {
		t.Errorf("the idle reset left %q in the name field", left)
	}
	f.intact()
}

// The agreement is replaced while the kiosk is idle, while a guest reads it,
// while a guest types, and while a check-in is on its way to the server.
func agreementScene(t *testing.T) {
	f := setup(t)
	// held, when set, holds the next check-in at the server until released.
	type gate struct{ arrived, release chan struct{} }
	var held atomic.Pointer[gate]
	b := tablet(t, f, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			if g := held.Swap(nil); g != nil {
				close(g.arrived)
				<-g.release
			}
		}
		f.handler.ServeHTTP(w, r)
	}))

	// publish returns the condition that the page shows the text and names it.
	publish := func(text string) string {
		t.Helper()
		nda, err := f.store.PublishNDA(t.Context(), text, "admin@example.com", f.now)
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf(`document.body.dataset.nda === %q && [...document.querySelectorAll('#nda p')].map((p) => p.textContent).join('\n\n') === %q`, nda.SHA256, strings.TrimSpace(text))
	}

	// A new NDA text: the idle kiosk reloads (polls every 30 seconds, here
	// 0.6). The text is long, so I agree waits for a scroll to its end.
	long := strings.Repeat("Everything you see here is confidential.\n\n", 80)
	b.Wait("the page to load the new NDA text", publish(long), 10*time.Second)
	b.screen("welcome")
	b.Click(`[data-go=about]`)
	b.screen("about")
	b.fill("Raj van der Berg", "", "Sam Host", "Delivery")
	b.screen("agreement")
	if who := b.Text("#who"); who != "Raj van der Berg" {
		t.Errorf("the agreement screen names the guest as %q, want \"Raj van der Berg\"", who)
	}
	// The page's observer of the text's end enables I agree. Once an observer
	// made here has reported, the page's older one has too.
	if seen := b.Do(`new Promise((seen) => new IntersectionObserver((entries) => seen(entries[0].isIntersecting), { root: document.querySelector('#nda') }).observe(document.querySelector('#nda-end')))`); seen != false || b.Do(`document.querySelector('#agree').disabled`) != true {
		t.Fatalf("before the guest scrolled to the end of the NDA text, the end is on screen (%v) or the I agree button is enabled", seen)
	}
	hint := `getComputedStyle(document.querySelector('#agree-hint')).visibility`
	if shown := b.Do(hint); shown != "visible" {
		t.Errorf("while I agree is disabled, the hint that says why has the visibility %v, want visible", shown)
	}
	// The last line in view is the end: the smallest scroll that shows it.
	b.Do(`(() => {
		const text = document.querySelector('#nda');
		const last = [...text.querySelectorAll('p')].at(-1).getBoundingClientRect();
		text.scrollTop += last.bottom - (text.getBoundingClientRect().top + text.clientTop + text.clientHeight) + 2;
	})()`)
	b.Wait("the I agree button to be enabled once the last line of the NDA text is in view", `!document.querySelector('#agree').disabled`, 3*time.Second)
	if shown := b.Do(hint); shown != "hidden" {
		t.Errorf("with I agree enabled, the hint has the visibility %v, want hidden", shown)
	}

	// Replaced while the guest reads: the check-in is rejected and the new
	// text loads, the guest stays on the agreement, nothing typed is lost.
	loaded := publish("A third text.")
	b.Click("#agree")
	b.Wait("the page to load the third NDA text", loaded, 5*time.Second)
	visits, err := f.store.Visits(t.Context(), store.Filter{})
	if err != nil || len(visits) != 0 {
		t.Errorf("%d visits after the rejected check-in, error %v, want 0 and no error", len(visits), err)
	}
	b.screen("agreement")
	if who, notice := b.Text("#who"), b.Text("#notice"); who != "Raj van der Berg" || notice != "The agreement has been updated. Please read it again." {
		t.Errorf("after the new NDA text the agreement screen names the guest as %q and shows the notice %q, want \"Raj van der Berg\" and \"The agreement has been updated. Please read it again.\"", who, notice)
	}
	b.uncovered("agreement")
	b.Wait("the I agree button to be enabled for the new NDA text", `!document.querySelector('#agree').disabled`, 3*time.Second)
	b.Click("#agree")
	b.screen("done")
	if visits, _ = f.store.Visits(t.Context(), store.Filter{}); len(visits) != 1 || visits[0].NDAVersion != 3 {
		t.Errorf("visits after the check-in under the third NDA text: %+v, want 1 visit with NDA version 3", visits)
	}
	b.home()

	// Replaced while a guest types: the poll loads it, the form keeps its
	// contents.
	b.Click(`[data-go=about]`)
	b.screen("about")
	b.Do(`document.querySelector('#about form').elements.name.value = 'Half Typed'`)
	b.Wait("the page to load the fourth NDA text", publish("A fourth text."), 10*time.Second)
	if typed := b.Do(`document.querySelector('#about form').elements.name.value`); typed != "Half Typed" || b.Do(`document.querySelector('#about').hidden`) != false {
		t.Errorf("after the new NDA text the name field contains %v, want Half Typed on a visible About you screen", typed)
	}
	b.Click(`#about [data-reset]`)

	// Replaced while a check-in is in flight: the poll loads the new, long
	// text, the check-in is rejected, and I agree stays disabled until the
	// guest scrolls to the end.
	b.screen("welcome")
	b.Click(`[data-go=about]`)
	b.screen("about")
	b.fill("Dr. Mid Flight", "", "Rivera, Jordan M.", "An audit")
	b.screen("agreement")
	b.Wait("the I agree button to be enabled for the fourth NDA text", `!document.querySelector('#agree').disabled`, 3*time.Second)
	pending := &gate{make(chan struct{}), make(chan struct{})}
	release := sync.OnceFunc(func() { close(pending.release) })
	t.Cleanup(release) // a scene that fails here must not leave the server waiting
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
	b.Wait("the page to load the fifth NDA text while the check-in is pending", publish(long)+` && document.querySelector('#agreement .actions').inert`, 5*time.Second)
	release()
	b.Wait("the response to the check-in that was held", `!document.querySelector('#agreement .actions').inert`, 5*time.Second)
	// The rejection fetches the text again; nothing shows when that ends.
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
	// Each of the two names brings its own period.
	if title, text := b.Text("#done-title"), b.Text("#done-text"); title != "Thank you, Dr." || text != "You are checked in to see Rivera, Jordan M." {
		t.Errorf("the Done screen shows the title %q and the text %q, want \"Thank you, Dr.\" and \"You are checked in to see Rivera, Jordan M.\"", title, text)
	}
	if visits, _ = f.store.Visits(t.Context(), store.Filter{Query: "Mid Flight"}); len(visits) != 1 || visits[0].NDAVersion != 5 {
		t.Errorf("visits of the guest after the check-in under the fifth NDA text: %+v, want 1 visit with NDA version 5", visits)
	}
	// The page goes on polling after a check-in.
	b.Wait("the page to load the sixth NDA text", publish("A sixth text."), 10*time.Second)
	f.intact()
}

// An Undo without the service's answer: it never arrives, as when the tablet
// loses its network, or the web server answers in its place, as when the
// service went away. The service undid the check-out, and the page, which
// cannot know, must not say that the guest remains checked out. The
// connection stays open past the Done screen's own time (10 seconds, here 1),
// which must not start the page over unanswered. Only the first request is
// held: Chromium sends the request again on each connection it kept open. If
// only the first answer is lost, of the check-out and of the undo, the service
// answers the same request twice: the guest is offered the Undo all the same,
// and then reads that the check-out was undone.
//
// The check-out before it is held as well: a guest who could go back would
// miss the goodbye and the Undo, and one who could leave during the undo how
// it ended.
func undoScene(t *testing.T) {
	f := setup(t)
	var held sync.Once
	var gateway atomic.Bool
	var lose, loseOut atomic.Int32 // how many of the next answers do not arrive
	tapped := make(chan struct{})
	release := sync.OnceFunc(func() { close(tapped) })
	b := tablet(t, f, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/checkout/undo") && lose.Add(-1) >= 0 {
			f.handler.ServeHTTP(httptest.NewRecorder(), r)
			if gateway.Load() {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			held.Do(func() { time.Sleep(1500 * time.Millisecond) })
			panic(http.ErrAbortHandler) // closes the connection with no response
		}
		if strings.HasSuffix(r.URL.Path, "/checkout") {
			<-tapped
			if loseOut.Add(-1) >= 0 {
				f.handler.ServeHTTP(httptest.NewRecorder(), r)
				panic(http.ErrAbortHandler)
			}
		}
		f.handler.ServeHTTP(w, r)
	}))
	t.Cleanup(release) // a scene that fails here must not leave the server waiting
	f.checkIn(1, "Jane Doe")
	const unconfirmed = "The undo could not be confirmed.|Please open Check out. If your name is listed, you are still checked in."
	for _, step := range []struct {
		answer        string
		lost, lostOut int32
		want          string
	}{
		{"no response", 100, 0, unconfirmed},
		{"an answer of the web server", 100, 0, unconfirmed},
		{"no response at first", 1, 1, "Check-out undone.|You are still checked in."},
	} {
		answer := step.answer
		gateway.Store(answer == "an answer of the web server")
		lose.Store(step.lost)
		loseOut.Store(step.lostOut)
		b.home()
		b.Click(`[data-go=checkout]`)
		b.screen("checkout")
		b.Wait("the one name in the check-out list", `document.querySelector('#checkout .names button')?.textContent === 'Jane D.'`, 3*time.Second)
		b.Click("#checkout .names button")
		if held := b.Do(`document.querySelector('#checkout .names').inert && document.querySelector('#checkout .actions').inert`); held != true && answer == "no response" {
			t.Error("while the check-out is pending, the names or Back can still be tapped")
		}
		release()
		b.screen("done")
		if offered := b.Do(`!document.querySelector('#undo').hidden`); offered != true {
			t.Fatalf("after a check-out whose first %d answers were lost the Done screen offers no Undo", step.lostOut)
		}
		b.Click("#undo")
		if held := b.Do(`document.querySelector('#done .actions').inert`); held != true && answer == "no response" {
			t.Error("while the undo is pending, Undo or Done can still be tapped")
		}
		b.Wait("the Done screen to show the result of the undo", `document.querySelector('#done-title').textContent !== 'Goodbye, Jane.'`, 5*time.Second)
		if shown := b.Text("#done-title") + "|" + b.Text("#done-text"); shown != step.want {
			t.Errorf("after an undo that got %s the Done screen shows %q, want %q", answer, shown, step.want)
		}
		if free := b.Do(`document.querySelector('#undo').hidden && !document.querySelector('#done .actions').inert`); free != true {
			t.Errorf("after an undo that got %s the Done screen still offers Undo, or Done cannot be tapped", answer)
		}
		visits, err := f.store.Visits(t.Context(), store.Filter{})
		if err != nil || len(visits) != 1 || visits[0].State != store.StateOpen {
			t.Fatalf("stored visits after an undo that got %s: %+v, error %v; want the one visit, open", answer, visits, err)
		}
	}
	// The list the page points to shows the name again.
	b.home()
	b.Click(`[data-go=checkout]`)
	b.screen("checkout")
	b.Wait("the name back in the check-out list", `document.querySelector('#checkout .names button')?.textContent === 'Jane D.'`, 3*time.Second)
	f.intact()
}

// A check-out that the service does not confirm is no goodbye: a guest told
// goodbye would leave, and be on site in the record until midnight. The page
// says to try again, and the list takes the next tap. A visit that staff
// closed meanwhile does get the goodbye, but no Undo: this tap closed nothing.
func failedScene(t *testing.T) {
	f := setup(t)
	// refused is the status that answers a check-out in the service's place.
	var refused atomic.Int64
	b := tablet(t, f, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch code := int(refused.Load()); {
		case code == 0 || !strings.HasSuffix(r.URL.Path, "/checkout"):
			f.handler.ServeHTTP(w, r)
		case code == http.StatusInternalServerError:
			fail(w, code, errInternal) // the service, when its database fails
		default:
			w.WriteHeader(code) // the web server, when the service is away
		}
	}))
	b.Do(`window.setTimeout = () => 0`) // no screen ends by itself
	f.checkIn(1, "Jane Doe")
	b.Click(`[data-go=checkout]`)
	b.screen("checkout")
	b.Wait("the one name in the check-out list", `document.querySelector('#checkout .names button')?.textContent === 'Jane D.'`, 3*time.Second)
	for _, code := range []int{http.StatusInternalServerError, http.StatusBadGateway} {
		refused.Store(int64(code))
		b.Do(`document.querySelector('#notice').textContent = ''`)
		b.Click("#checkout .names button")
		b.Wait(fmt.Sprintf("the answer %d to the check-out", code), `!document.querySelector('#checkout .names').inert`, 3*time.Second)
		if shown := b.Do(`document.querySelector('#checkout').hidden ? document.querySelector('#done-title').textContent : document.querySelector('#notice').textContent`); shown != "The request could not be completed. Please try again." {
			t.Errorf("after a check-out that was answered with %d the page says %q, want the list of names and the notice to try again", code, shown)
		}
	}

	refused.Store(0)
	if err := f.store.StaffCheckOut(t.Context(), storetest.VisitID(1), store.User{Role: store.RoleAdministrator}, f.now); err != nil {
		t.Fatal(err)
	}
	b.Click("#checkout .names button")
	b.screen("done")
	if title, offered := b.Text("#done-title"), b.Do(`!document.querySelector('#undo').hidden`); title != "Goodbye, Jane." || offered != false {
		t.Errorf("after a tap on a visit that staff had closed the Done screen shows %q and offers Undo: %v, want \"Goodbye, Jane.\" and no Undo", title, offered)
	}
	f.intact()
}

// A check-in that is stored, but whose answer is lost: the web server answers
// in the service's place, as when the service goes away. The guest taps I agree
// again, and then goes back and continues with the form unchanged. Every
// attempt has the id of the first, by which the service knows that the visit
// is stored: with a new one, each would store the guest again. Once the screen
// has started over, the same details are another visit: under the first id it
// would be taken for a repeat, and lost.
func resentScene(t *testing.T) {
	f := setup(t)
	var mu sync.Mutex
	var sent []string // the path of each check-in; the first two answers are lost
	b := tablet(t, f, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			mu.Lock()
			sent = append(sent, r.URL.Path)
			lost := len(sent) <= 2
			mu.Unlock()
			if lost {
				f.handler.ServeHTTP(httptest.NewRecorder(), r)
				w.WriteHeader(http.StatusBadGateway)
				return
			}
		}
		f.handler.ServeHTTP(w, r)
	}))
	fill := func() {
		t.Helper()
		b.Click(`[data-go=about]`)
		b.screen("about")
		b.fill("Jane Doe", "Acme", "Sam Host", "Meeting")
	}
	agree := func() {
		t.Helper()
		b.screen("agreement")
		b.Wait("the I agree button to be enabled (the NDA text fits the screen)", `!document.querySelector('#agree').disabled`, 3*time.Second)
		b.Click("#agree")
	}

	fill()
	for range 2 {
		agree()
		b.Wait("the notice to try again after a lost answer", `document.querySelector('#notice').textContent === 'The request could not be completed. Please try again.' && !document.querySelector('#agreement .actions').inert`, 5*time.Second)
	}
	b.Click(`#agreement [data-go=about]`)
	b.screen("about")
	b.Do(`document.querySelector('#about form').requestSubmit()`)
	agree()
	b.screen("done")
	if text := b.Text("#done-text"); text != "You are checked in to see Sam Host." {
		t.Errorf("after the third attempt the Done screen shows the text %q, want \"You are checked in to see Sam Host.\"", text)
	}
	// The guest comes again later and types the same.
	b.Click(`#done [data-reset]`)
	b.screen("welcome")
	fill()
	agree()
	b.screen("done")

	visits, err := f.store.Visits(t.Context(), store.Filter{})
	if err != nil || len(visits) != 2 {
		t.Errorf("stored visits after three attempts of one check-in and a second one with the same details: %+v, error %v, want two visits", visits, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(sent) != 4 || sent[1] != sent[0] || sent[2] != sent[0] || sent[3] == sent[0] {
		t.Errorf("the check-ins sent: %q, want three with one id and a fourth with another", sent)
	}
	f.intact()
}

// An update is rolled back while a guest is partway through on the page it
// brought. The earlier service cannot read what that page sends, and its
// refusal names no field. The page then loads itself again: if it only said to
// try again, every further tap on I agree would be refused too. The same
// refusal by the page's own release costs the guest nothing they typed.
func rolledBackScene(t *testing.T) {
	f := setup(t)
	var refuses, earlier atomic.Bool
	b := tablet(t, f, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case refuses.Load() && r.Method == http.MethodPut:
			fail(w, http.StatusBadRequest, errInvalid)
		case earlier.Load() && r.URL.Path == "/":
			page := httptest.NewRecorder()
			f.handler.ServeHTTP(page, r)
			fmt.Fprint(w, strings.Replace(page.Body.String(), `data-version="`+version+`"`, `data-version="v0.1.0"`, 1))
		default:
			f.handler.ServeHTTP(w, r)
		}
	}))
	b.Click(`[data-go=about]`)
	b.screen("about")
	b.fill("Jane Doe", "Acme", "Sam Host", "Meeting")
	b.screen("agreement")
	b.Wait("the I agree button to be enabled (the NDA text fits the screen)", `!document.querySelector('#agree').disabled`, 3*time.Second)
	b.Do(`window.old = true`)

	refuses.Store(true)
	b.Click("#agree")
	b.Wait("the notice to try again after a refusal that names no field", `document.querySelector('#notice').textContent === 'The request could not be completed. Please try again.' && !document.querySelector('#agreement .actions').inert`, 3*time.Second)
	// Nothing shows when the page has compared its release with the service's.
	time.Sleep(300 * time.Millisecond)
	if stays := b.Do(`window.old === true && !document.querySelector('#agreement').hidden && document.querySelector('#who').textContent`); stays != "Jane Doe, Acme" {
		t.Errorf("after a refusal by the page's own release the agreement screen names the guest as %v, want Jane Doe, Acme on the same page", stays)
	}

	earlier.Store(true)
	b.Click("#agree")
	b.Wait("the page of the earlier release", `window.old === undefined && document.readyState === 'complete' && document.body.dataset.version === 'v0.1.0'`, 5*time.Second)
	f.intact()
}

// Done ends the last screen at once, after a check-in and after a check-out,
// which then stands. It keeps its place when Undo goes.
func doneScene(t *testing.T) {
	f := setup(t)
	b := tablet(t, f, f.handler)
	b.Do(`window.setTimeout = () => 0`) // no screen ends by itself
	buttons := `[...document.querySelectorAll('#done button:not([hidden])')].map((button) => button.textContent).join(', ')`

	b.Click(`[data-go=about]`)
	b.screen("about")
	b.fill("Jane Doe", "Acme", "Sam Host", "Meeting")
	b.screen("agreement")
	b.Wait("the I agree button to be enabled (the NDA text fits the screen)", `!document.querySelector('#agree').disabled`, 3*time.Second)
	b.Click("#agree")
	b.screen("done")
	// The focus is on the title, from which a screen reader reads the text too.
	if shown, focused := b.Do(buttons), b.Do(`document.activeElement.id`); shown != "Done" || focused != "done-title" {
		t.Errorf("after a check-in the Done screen has the buttons %v and the focus on %v, want Done alone and done-title", shown, focused)
	}
	b.Click(`#done [data-reset]`)
	b.screen("welcome")
	if left := b.Do(`document.querySelector('#about form').elements.name.value + document.querySelector('#done-title').textContent`); left != "" {
		t.Errorf("after the Done button the page still contains the last guest's data: %q", left)
	}

	b.Click(`[data-go=checkout]`)
	b.screen("checkout")
	b.Wait("one name in the check-out list", `document.querySelectorAll('#checkout .names button').length === 1`, 3*time.Second)
	b.Click("#checkout .names button")
	b.screen("done")
	if shown := b.Do(buttons); shown != "Undo, Done" {
		t.Errorf("after a check-out the Done screen has the buttons %v, want Undo, Done", shown)
	}
	for _, size := range [][2]int{{1280, 620}, {800, 1280}} {
		b.Resize(size[0], size[1])
		b.Wait(fmt.Sprintf("a window of %d by %d pixels", size[0], size[1]), fmt.Sprintf("innerWidth === %d && innerHeight === %d", size[0], size[1]), 3*time.Second)
		if wrong := b.Do(`(() => {
			const [undo, done] = document.querySelectorAll('#done button');
			const place = () => JSON.stringify(done.getBoundingClientRect());
			if (undo.getBoundingClientRect().right > done.getBoundingClientRect().left) return 'Undo is not to the left of Done';
			const before = place();
			undo.hidden = true;
			const after = place();
			undo.hidden = false;
			return before === after ? '' : 'Done moves from ' + before + ' to ' + after + ' when Undo goes';
		})()`); wrong != "" {
			t.Errorf("the Done screen in a window of %d by %d pixels: %v", size[0], size[1], wrong)
		}
	}
	// No screen takes a tap in its first third of a second, which can be the
	// second half of a double tap. Each is shown once more, and looked at just
	// before that time ends and just after it, when a tap is a guest's own.
	if taps := b.Do(`[...document.querySelectorAll('main > section')].map((screen) => {
		const taken = () => getComputedStyle(screen.querySelector('button')).pointerEvents;
		const hidden = screen.hidden;
		screen.hidden = true;
		screen.getBoundingClientRect();
		screen.hidden = false;
		for (const run of screen.getAnimations()) run.currentTime = 332;
		const first = taken();
		for (const run of screen.getAnimations()) run.currentTime = 334;
		const then = taken();
		screen.hidden = hidden;
		return screen.id + ': ' + first + ', ' + then;
	}).join('; ')`); taps != "welcome: none, auto; about: none, auto; agreement: none, auto; expected: none, auto; checkout: none, auto; done: none, auto" {
		t.Errorf("the buttons of each screen have the pointer-events, 332 and 334 milliseconds after it is shown, %v; want none, then auto", taps)
	}
	// Undo, tapped after Done and before the screen has gone, does nothing: its
	// answer would bring the screen back over the next guest's.
	if sent := b.Do(`(() => {
		document.querySelector('#done [data-reset]').click();
		document.querySelector('#undo').click();
		return document.querySelector('#done .actions').inert;
	})()`); sent != false {
		t.Error("an Undo tapped after Done, before the screen has gone, is sent")
	}
	b.screen("welcome")
	visits, err := f.store.Visits(t.Context(), store.Filter{})
	if err != nil || len(visits) != 1 || visits[0].State != store.StateCheckedOut {
		t.Errorf("stored visits after a check-out and the Done button: %+v, error %v; want the one visit, checked out", visits, err)
	}
	f.intact()
}

// Guests a host entered in advance find their names under I am expected.
func expectedScene(t *testing.T) {
	f := setup(t)
	b := tablet(t, f, f.handler)

	// A tap on the name fills in the form; after the check-in the entry is
	// consumed.
	f.expect("NYC", 0, "Ada Lovelace")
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
	if visits, _ := f.store.Visits(t.Context(), store.Filter{Query: "Lovelace"}); len(visits) != 1 || visits[0].Detail.Purpose != "A demonstration" || visits[0].Detail.USPerson {
		t.Errorf("visits of the expected guest: %+v, want one visit with the purpose A demonstration, not a US person", visits)
	}
	if left, err := f.store.ExpectedGuests(t.Context(), nil); err != nil || len(left) != 0 {
		t.Errorf("expected guests after the check-in: %+v, error %v, want none", left, err)
	}
	// The host answered the US person question: the name leads straight to
	// the agreement, and Back to the form without the question.
	f.expect("NYC", 0, "Grace Hopper", true)
	b.home()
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
	if visits, _ := f.store.Visits(t.Context(), store.Filter{Query: "Hopper"}); len(visits) != 1 || !visits[0].Detail.USPerson {
		t.Errorf("visits of the guest whose host answered the US person question: %+v, want one visit of a US person", visits)
	}
	// The next guest is asked again. Done must return to Welcome by itself:
	// that return is what makes the form ask.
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
	b.screen("welcome")
	f.intact()
}

// An entry goes while its guest is at the tablet: the host removes it, or
// another tablet uses it. A tap on the name then leads to the empty form. If
// the entry held the answer to the US person question, the check-in is refused
// and the form asks the guest after all: with the question still hidden, every
// attempt would be refused, and the guest could not check in.
func goneScene(t *testing.T) {
	f := setup(t)
	b := tablet(t, f, f.handler)
	// enter registers a guest with the host's answer and opens the list.
	enter := func() store.Expected {
		t.Helper()
		entry := f.expect("NYC", 0, "Grace Hopper", true)
		b.home()
		b.Click(`[data-go=about]`)
		b.screen("about")
		b.Click(`[data-go=expected]`)
		b.screen("expected")
		b.Wait("one name in the list of expected guests", `document.querySelectorAll('#expected .names button').length === 1`, 3*time.Second)
		return entry
	}
	remove := func(entry store.Expected) {
		t.Helper()
		if err := f.store.RemoveExpected(t.Context(), entry.ID, store.User{Role: store.RoleAdministrator}); err != nil {
			t.Fatal(err)
		}
	}
	agree := func() {
		t.Helper()
		b.screen("agreement")
		b.Wait("the I agree button to be enabled for the expected guest", `!document.querySelector('#agree').disabled`, 3*time.Second)
		b.Click("#agree")
	}

	remove(enter())
	b.Click("#expected .names button")
	b.screen("about")
	if notice := b.Text("#notice"); notice != "This name is no longer on the list. Please complete the form." {
		t.Errorf("a tap on the name of an entry that is gone shows the notice %q, want \"This name is no longer on the list. Please complete the form.\"", notice)
	}
	if filled := b.Do(`['name', 'company', 'host', 'purpose'].map((n) => document.querySelector('#about form').elements[n].value).join('|')`); filled != "|||" {
		t.Errorf("a tap on the name of an entry that is gone fills in the form with %v, want an empty form", filled)
	}

	entry := enter()
	b.Click("#expected .names button")
	b.screen("agreement")
	remove(entry)
	agree()
	b.screen("about")
	if notice, hidden := b.Text("#notice"), b.Do(`document.querySelector('#about fieldset').hidden || document.querySelector('#about fieldset').disabled`); notice != "An answer to the US person question is required." || hidden != false {
		t.Errorf("a check-in whose entry is gone: the notice %q and the question hidden or disabled %v, want \"An answer to the US person question is required.\" and false", notice, hidden)
	}
	b.Click(`#about input[name=us_person][value=no]`)
	b.Do(`document.querySelector('#about form').requestSubmit()`)
	agree()
	b.screen("done")
	visits, err := f.store.Visits(t.Context(), store.Filter{})
	if err != nil || len(visits) != 1 || visits[0].Detail.Name != "Grace Hopper" || visits[0].Detail.USPerson {
		t.Errorf("stored visits: %+v, error %v, want one visit of Grace Hopper with the guest's own answer (not a US person)", visits, err)
	}
	f.intact()
}

// Two guests whose names read alike pick their own line by what is under it,
// however long the company's name is.
func alikeScene(t *testing.T) {
	f := setup(t)
	b := tablet(t, f, f.handler)
	site, _ := f.settings.Get().Site("NYC")
	now := f.now.In(site.Zone)
	long := strings.Repeat("Unbroken", visit.MaxName/8)
	f.expect("NYC", 0, "Grace Hopper")
	ada := f.expect("NYC", 0, "Ada Lovelace")
	if _, err := f.store.Expect(t.Context(), store.Expected{Site: "NYC", Day: ada.Day, Name: "Ada Lane", Company: long, Host: "Sam Host", Purpose: "Meeting", EnteredBy: "The here"}, f.now); err != nil {
		t.Fatal(err)
	}
	for i, name := range []string{"Jane Doe", "Jane Dawson", "Raj Berg"} {
		f.checkIn(i, name)
	}
	jane := "Jane D., since " + now.Format("3:04 PM") + "|"

	shown := func(screen string) any {
		t.Helper()
		b.screen(screen)
		names := `[...document.querySelectorAll('#` + screen + ` .names button')]`
		b.Wait("three names", names+`.length === 3`, 3*time.Second)
		if cut := b.Do(names + `.filter((button) => button.scrollWidth > button.clientWidth).length`); cut != 0.0 {
			t.Errorf("on the %s screen, the text of %v names is wider than their button", screen, cut)
		}
		return b.Do(names + `.map((button) => button.innerText.replace('\n', ', ')).sort().join('|')`)
	}
	b.Click(`[data-go=about]`)
	b.screen("about")
	b.Click(`[data-go=expected]`)
	if got, want := shown("expected"), "Ada L., Analytical Engines|Ada L., "+long+"|Grace H."; got != want {
		t.Errorf("the list of expected guests shows %q, want %q", got, want)
	}
	b.Do(`[...document.querySelectorAll('#expected .names button')].find((button) => button.innerText.includes('Analytical')).id = 'mine'`)
	b.Click("#mine")
	b.screen("about")
	if name := b.Do(`document.querySelector('#about form').elements.name.value`); name != "Ada Lovelace" {
		t.Errorf("the line of Analytical Engines fills in the name %q, want Ada Lovelace", name)
	}
	b.Click(`#about [data-reset]`)
	b.screen("welcome")
	b.Click(`[data-go=checkout]`)
	if got, want := shown("checkout"), jane+jane+"Raj B."; got != want {
		t.Errorf("the check-out list shows %q, want %q", got, want)
	}
}

// A list with a search box: a full name finds its entry, also one typed
// without its accent, while the box keeps its place; a list that cannot be
// loaded says so, a late answer to an earlier request changes nothing, and an
// answer that cannot be read leaves the list usable.
func namesScene(t *testing.T) {
	f := setup(t)
	// held, when set, holds the next request for the list at the server, which
	// then fails. unreadable makes the next answer about one guest a page of
	// another server.
	type gate struct{ arrived, release chan struct{} }
	var held atomic.Pointer[gate]
	var unreadable atomic.Bool
	b := tablet(t, f, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if g := held.Load(); r.URL.Path == "/api/expected" && g != nil && held.CompareAndSwap(g, nil) {
			close(g.arrived)
			<-g.release
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/expected/") && unreadable.CompareAndSwap(true, false) {
			fmt.Fprint(w, "<!doctype html><title>Sign in to the network</title>")
			return
		}
		f.handler.ServeHTTP(w, r)
	}))
	for n := range 9 {
		f.expect("NYC", 0, fmt.Sprintf("Guest%d Zed", n))
	}
	for _, name := range []string{"Jane Doe", "Zoë Quinn", "Łukasz Nowak", "Guðþór Pálsson"} {
		f.expect("NYC", 0, name)
	}
	list := func(what string) {
		t.Helper()
		b.Click(`[data-go=expected]`)
		b.screen("expected")
		b.Wait(what, `document.querySelectorAll('#expected .names button').length === 13 && !document.querySelector('#expected input').hidden`, 3*time.Second)
	}
	b.Click(`[data-go=about]`)
	b.screen("about")
	list("thirteen names and the search box")
	place := `document.querySelector('#expected input').getBoundingClientRect().top`
	top := b.Do(place)
	// The entries read "Jane D." and "Zoë Q."; the guests type the whole name.
	for typed, want := range map[string]string{"Jane Doe": "Jane D.", "Zoe Quinn": "Zoë Q.", "zoë": "Zoë Q.", "LUKASZ": "Łukasz N.", "łuk": "Łukasz N.", "Gudthor": "Guðþór P."} {
		b.Do(`(() => { const search = document.querySelector('#expected input'); search.value = '` + typed + `'; search.dispatchEvent(new Event('input', { bubbles: true })); })()`)
		if found := b.Do(`[...document.querySelectorAll('#expected .names button:not([hidden])')].map((button) => button.textContent).join('|')`); found != want {
			t.Errorf("the search for %s shows %q, want the one entry %q", typed, found, want)
		}
		if now := b.Do(place); now != top {
			t.Errorf("the search for %s moves its box from %v to %v pixels below the top of the window, want it to stay", typed, top, now)
		}
	}

	// The list cannot be loaded: only Back is left on the screen.
	b.Click(`#expected [data-go=about]`)
	b.screen("about")
	refused := &gate{make(chan struct{}), make(chan struct{})}
	close(refused.release)
	held.Store(refused)
	b.Click(`[data-go=expected]`)
	b.screen("expected")
	b.Wait("the notice that the names could not be loaded", `document.querySelector('#notice').textContent === 'The names could not be loaded. Please go back and try again.'`, 3*time.Second)
	b.uncovered("expected")

	// The first request is held; the guest goes back and opens the list
	// again, which is answered; then the first one fails.
	b.Click(`#expected [data-go=about]`)
	b.screen("about")
	first := &gate{make(chan struct{}), make(chan struct{})}
	release := sync.OnceFunc(func() { close(first.release) })
	t.Cleanup(release) // a scene that fails here must not leave the server waiting
	held.Store(first)
	b.Click(`[data-go=expected]`)
	select {
	case <-first.arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("the request for the list did not reach the server within 5 seconds")
	}
	b.Click(`#expected [data-go=about]`)
	b.screen("about")
	list("the list of the second request")
	release()
	time.Sleep(300 * time.Millisecond)
	if names, notice := b.Do(`document.querySelectorAll('#expected .names button').length`), b.Text("#notice"); names != float64(13) || notice != "" {
		t.Errorf("after the first request failed late, the list has %v names and the notice %q, want 13 and none", names, notice)
	}

	// An answer that is no JSON: the guest is told, and can tap again.
	unreadable.Store(true)
	jane := `[...document.querySelectorAll('#expected .names button')].find((button) => button.textContent === 'Jane D.')`
	b.Do(jane + `.click()`)
	b.Wait("the notice to try again after an answer that cannot be read", `document.querySelector('#notice').textContent === 'The request could not be completed. Please try again.' && !document.querySelector('#expected .names').inert`, 3*time.Second)
	b.uncovered("expected")
	b.Do(jane + `.click()`)
	b.screen("about")
	if name := b.Do(`document.querySelector('#about form').elements.name.value`); name != "Jane Doe" {
		t.Errorf("after the second tap the form's name is %v, want Jane Doe", name)
	}
}

// The idle page stays as it is while nothing changes, and reloads when an
// hour old and when its look changes. The next request of a revoked kiosk's
// page leads to the enrollment page.
func reloadScene(t *testing.T) {
	f := setup(t)
	b := tablet(t, f, f.handler)
	// The theme sets the opacity of an icon's fill: the content security
	// policy blocks the library's own style attribute.
	if tint := b.Do(`getComputedStyle(document.querySelector('#welcome .icon [opacity]')).opacity`); tint != "0.15" {
		t.Errorf("the fill inside an icon has the opacity %v, want the theme's 0.15", tint)
	}
	if accent := b.Do(`getComputedStyle(document.documentElement).getPropertyValue('--accent').trim()`); accent != "#265DFA" {
		t.Errorf("the page's --accent color is %v, want #265DFA", accent)
	}
	// A page that reloads after a poll begins to count again.
	b.Wait("the idle page to poll twice without reloading itself", `performance.getEntriesByType('resource').filter((entry) => entry.name.endsWith('/healthz')).length >= 2`, 5*time.Second)

	// The suggested names are part of the page, so an hour-old page idle on
	// Welcome reloads to get the latest sync's. The page's clock is moved.
	if n := b.Do(`document.querySelectorAll('#hosts option').length`); n != float64(0) {
		t.Errorf("the page suggests %v names before any is known, want 0", n)
	}
	if err := f.store.SetSitePeople(t.Context(), "NYC", people([]string{"Grace Hopper"})); err != nil {
		t.Fatal(err)
	}
	b.Do(`(() => { const now = Date.now; Date.now = () => now() + 3_700_000; window.old = true; })()`)
	b.Wait("the hour-old page to reload itself with one suggested name", `window.old === undefined && document.readyState === 'complete' && document.querySelectorAll('#hosts option').length === 1`, 10*time.Second)
	if name, list := b.Do(`document.querySelector('#hosts option').value`), b.Do(`document.querySelector('#about form').elements.host.list.id`); name != "Grace Hopper" || list != "hosts" {
		t.Errorf("the host field suggests %v from the list %v, want Grace Hopper from the list hosts", name, list)
	}
	// A tablet clock corrected backwards: a time before the load counts as
	// an hour old, so the page does not wait for the clock to catch up.
	b.screen("welcome")
	b.Do(`(() => { const now = Date.now; Date.now = () => now() - 3_700_000; window.old = true; })()`)
	b.Wait("the page whose clock was set back to reload itself", `window.old === undefined && document.readyState === 'complete' && !!document.querySelector('#welcome')`, 10*time.Second)

	// A new organization name and look: the idle kiosk reloads and shows
	// both.
	if err := f.settings.SaveGeneral(t.Context(), settings.General{Organization: "Example Aerospace"}); err != nil {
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
	f.intact()
}

// A tablet enrolls through the enrollment page and stays enrolled however
// its browser reaches the page afterwards. Not parallel: the page's timers
// are shortened.
func TestEnrollmentInABrowser(t *testing.T) {
	f := setup(t)
	f.now = time.Now()
	server := httptest.NewTLSServer(f.handler)
	t.Cleanup(server.Close)
	// Another site that links to the kiosk. To a browser, a host name and an
	// IP address are different sites.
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

	// From another site, the browser still sends the cookie.
	b.Open(strings.Replace(elsewhere.URL, "127.0.0.1", "localhost", 1) + "/")
	b.Wait("the other site's page", `document.title === 'Elsewhere'`, 5*time.Second)
	b.Click("a")
	b.Wait("the kiosk page after following a link from another site", `document.title === 'Visitor check-in'`, 5*time.Second)
	b.screen("welcome")
	// The cookie is lost, the key kept: a signature gets a new cookie for the
	// same kiosk, and the previous token is invalid.
	if err := b.Call("Network.clearBrowserCookies", nil, nil); err != nil {
		t.Fatal(err)
	}
	if cookie() != "" {
		t.Fatal("the browser still has the kiosk cookie after its cookies were cleared")
	}
	// A last attempt recorded an hour ahead (a clock that ran ahead and was
	// corrected) does not make the page wait that hour out.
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

	// A revoked tablet's key gets no cookie, and the browser makes a new key.
	// Clearing sessionStorage skips the page's one-minute wait.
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

// A browser with an empty cache loads the kiosk page in four requests (the
// document, one stylesheet, one module, the color scheme's icon), under
// 100 KB compressed with the most suggested names. Headless Chromium fetches
// no icon, so the scheme's icon is counted anyway and only other icons and
// /favicon.ico are refused. The size is gzip's at Caddy's default level;
// Caddy prefers zstd (no writer in the standard library), about a tenth
// smaller here.
func TestKioskFirstLoadInABrowser(t *testing.T) {
	t.Parallel()
	for _, scheme := range []string{"light", "dark"} {
		t.Run(scheme, func(t *testing.T) {
			t.Parallel()
			f := setup(t)
			var names []string
			for i := range store.MaxSuggested {
				names = append(names, fmt.Sprintf("Maximiliana Featherstonehaugh %04d", i))
			}
			if err := f.store.SetSitePeople(t.Context(), "NYC", people(names)); err != nil {
				t.Fatal(err)
			}
			f.now = time.Now()
			var mu sync.Mutex
			var paths []string
			bodies := map[string][]byte{}
			// The poll of /healthz is not part of the load.
			counting := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				answer := httptest.NewRecorder()
				f.handler.ServeHTTP(answer, r)
				maps.Copy(w.Header(), answer.Header())
				w.WriteHeader(answer.Code)
				_, _ = w.Write(answer.Body.Bytes())
				if r.URL.Path != "/healthz" {
					mu.Lock()
					paths = append(paths, r.URL.Path)
					bodies[r.URL.Path] = answer.Body.Bytes()
					mu.Unlock()
				}
			})
			server := httptest.NewTLSServer(counting)
			t.Cleanup(server.Close)
			b := startBrowser(t)
			b.origin = server.URL
			if err := b.Call("Emulation.setEmulatedMedia", map[string]any{
				"features": []map[string]string{{"name": "prefers-color-scheme", "value": scheme}},
			}, nil); err != nil {
				t.Fatal(err)
			}
			b.Cookie("__Host-kiosk", f.token, server.URL)
			b.home()
			if dark := b.Do(`matchMedia('(prefers-color-scheme: dark)').matches`); dark != (scheme == "dark") {
				t.Fatalf("the page matches the dark scheme: %v, want %v", dark, scheme == "dark")
			}
			// A browser asks for its icon after the page has loaded.
			time.Sleep(500 * time.Millisecond)

			icon := "/static/" + version + "/belvedere-mark-" + scheme + ".svg"
			mu.Lock()
			defer mu.Unlock()
			files := 0
			for i, path := range paths {
				switch {
				case slices.Contains(paths[:i], path):
					t.Errorf("%s was requested twice", path)
				case path == icon:
				case path == "/favicon.ico" || strings.Contains(path, "belvedere-mark-"):
					t.Errorf("a browser in the %s scheme requested %s, which is not its icon", scheme, path)
				case path != "/":
					files++
				}
			}
			if files > 2 || !slices.Contains(paths, "/") {
				t.Errorf("the load requested %v: want the document, and at most two files besides the icon", paths)
			}
			if _, ok := bodies[icon]; !ok {
				_, body, _ := f.get(icon, "")
				bodies[icon] = []byte(body)
			}
			var sent, packed int
			for path, body := range bodies {
				var out bytes.Buffer
				z, err := gzip.NewWriterLevel(&out, caddyGzipLevel)
				if err == nil {
					_, err = z.Write(body)
				}
				if err == nil {
					err = z.Close()
				}
				if err != nil {
					t.Fatal(err)
				}
				t.Logf("%s: %d bytes, %d compressed", path, len(body), out.Len())
				sent, packed = sent+len(body), packed+out.Len()
			}
			t.Logf("the first load fetches %d files of %d bytes, %d compressed", len(bodies), sent, packed)
			if packed > 100<<10 {
				t.Errorf("the first load transfers %d bytes compressed, over the budget of 102400 (100 KB)", packed)
			}
		})
	}
}

// caddyGzipLevel is Caddy's gzip level when its configuration names none.
const caddyGzipLevel = 5

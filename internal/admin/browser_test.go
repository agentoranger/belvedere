//go:build browser

package admin

// The staff pages in a real browser: Chromium, and for what a browser decides
// by itself Firefox, too. The handler tests prove every page works without
// JavaScript; these prove what the JavaScript adds.
//
//	go test -tags browser -run InABrowser ./internal/admin

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/audit"
	"github.com/agentoranger/belvedere/internal/browsertest"
	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/storetest"
	"github.com/agentoranger/belvedere/internal/system"
	"github.com/agentoranger/belvedere/internal/visit"
)

// unsteady is the service behind a slow network, or while it is down.
type unsteady struct {
	http.Handler
	// down makes the next POST get the web server's answer while the service
	// is down.
	down atomic.Bool
	next atomic.Pointer[held]
}

// held is a request that the service carried out, and whose answer waits
// until the test closes pass.
type held struct {
	method        string
	arrived, pass chan struct{}
}

// hold holds back the answer to the next request with this method.
func (u *unsteady) hold(method string) *held {
	h := &held{method: method, arrived: make(chan struct{}), pass: make(chan struct{})}
	u.next.Store(h)
	return h
}

// wait waits until the service has carried the request out.
func (h *held) wait(t *testing.T) {
	t.Helper()
	select {
	case <-h.arrived:
	case <-time.After(5 * time.Second):
		t.Fatalf("waited 5s for a %s request, and none arrived", h.method)
	}
}

func (u *unsteady) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	service := u.Handler
	if r.Method == http.MethodPost && u.down.CompareAndSwap(true, false) {
		service = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
		})
	}
	h := u.next.Load()
	if h == nil || h.method != r.Method || !u.next.CompareAndSwap(h, nil) {
		service.ServeHTTP(w, r)
		return
	}
	answer := httptest.NewRecorder()
	service.ServeHTTP(answer, r)
	close(h.arrived)
	select {
	case <-h.pass:
	case <-r.Context().Done():
	}
	maps.Copy(w.Header(), answer.Header())
	w.WriteHeader(answer.Code)
	_, _ = w.Write(answer.Body.Bytes())
}

const (
	// loaded is true once the page's script has run.
	loaded = `document.readyState === 'complete' && document.documentElement.classList.contains('scripted')`
	// asksFirst is whether the browser asks before the page is left.
	asksFirst = `(() => { const event = new Event('beforeunload', { cancelable: true }); dispatchEvent(event); return event.defaultPrevented; })()`
	// counts makes window.answers the number of answers that the page's
	// script has dealt with.
	counts = `(() => {
		const real = window.fetch;
		window.answers = 0;
		window.fetch = async (...request) => {
			const answer = await real(...request);
			const text = answer.text.bind(answer);
			answer.text = () => text().finally(() => setTimeout(() => window.answers++));
			return answer;
		};
	})()`
)

// typed is the script that types a text into the field.
func typed(field, text string) string {
	return `(() => { const field = document.querySelector('` + field + `'); field.value = '` + text + `'; field.dispatchEvent(new Event('input', { bubbles: true })); })()`
}

// The page's timers are shortened, but still leave time to act while the
// package's other tests use every core, so it runs in parallel.
func TestStaffPagesInABrowser(t *testing.T) {
	t.Parallel()
	browsertest.Each(t, staffPages)
}

func staffPages(t *testing.T, b *browsertest.Browser) {
	f := setup(t)
	session := f.signIn()
	// looks counts script requests, which do not extend the session.
	var looks atomic.Int64
	service := &unsteady{Handler: f.handler}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Sec-Fetch-Dest") == "empty" {
			looks.Add(1)
		}
		service.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	b.Cookie("__Host-admin", session["__Host-admin"], server.URL)
	const patience = 5 * time.Second

	// The console shows a requested run at once, and its output without a
	// reload.
	f.rootAnswers("", nil)
	if err := f.system.UpdateNow(); err != nil {
		t.Fatal(err)
	}
	f.installCaddy("v2.11.9-go1.27.5+v4_7b9623a3")
	b.Open(server.URL + "/admin/updates")
	b.Wait("the Updates page to show the requested update run", loaded+` && document.querySelector('#output')?.textContent === 'Update requested. Starting.'`, patience)
	b.Do(`window.kept = true`)
	b.Do(`document.querySelectorAll('.components a')[80].focus()`)
	output := func(lines int, end string) {
		t.Helper()
		text := &strings.Builder{}
		text.WriteString("12:00:01 Update started (manual)\n")
		for n := range lines {
			fmt.Fprintf(text, "12:00:02 line %d\n", n+1)
		}
		text.WriteString(end)
		path := filepath.Join(f.answers, system.OutputFile)
		if err := errors.Join(os.WriteFile(path, []byte(text.String()), 0o644), os.Chtimes(path, f.now.Add(-time.Second), f.now.Add(-time.Second))); err != nil {
			t.Fatal(err)
		}
	}
	ends := func(with string) string {
		return `document.querySelector('#output').textContent.endsWith('` + with + `')`
	}
	// Output comes before the status reports the start, so the page never
	// sees a moment without either.
	output(200, "")
	f.rootAnswers("", nil)
	b.Wait("the first 200 output lines of the update run", ends("line 200"), patience)
	if top := b.Do(`document.querySelector('.output').scrollTop`); top != float64(0) {
		t.Errorf("the scrollTop of the console is %v, want 0 (scrolled to the newest line)", top)
	}
	// A reader who scrolled back keeps their place while lines arrive.
	b.Do(`(() => { const box = document.querySelector('.output'); box.scrollTop = -600; window.place = box.scrollHeight + box.scrollTop; })()`)
	output(260, "")
	b.Wait("output lines 201 to 260 of the update run", ends("line 260"), patience)
	if moved := b.Do(`(() => { const box = document.querySelector('.output'); return Math.abs(box.scrollHeight + box.scrollTop - window.place); })()`); moved.(float64) > 1 {
		t.Errorf("the scroll position of the console moved by %v pixels while new lines arrived, want at most 1", moved)
	}
	if kept := b.Do(`window.kept === true`); kept != true {
		t.Error("the page was reloaded during the update run")
	}
	if looks.Load() == 0 {
		t.Error("no request of the page's script arrived with the header Sec-Fetch-Dest: empty")
	}
	// At the run's end the page refreshes in place, with all that the run left,
	// and stops polling. A reader of the components keeps their place, also
	// when nothing is held back any longer.
	if err := os.WriteFile(filepath.Join(f.answers, system.CaddyFile), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	output(260, "12:03:10 Update completed\n")
	b.Wait("the page to show the completed update run and stop polling", loaded+` && window.kept === true && !document.querySelector('[data-live]') && !document.querySelector('button[disabled]') && `+ends("Update completed"), patience)
	if marks := b.Do(`document.querySelectorAll('.components .due').length`); marks != float64(0) {
		t.Errorf("once the update run ended, the page still shows %v newer versions that the run left out of its list", marks)
	}
	if focused := b.Do(`document.activeElement.matches('.components a')`); focused != true {
		t.Error("the end of the update run takes the focus from the list of components")
	}
	asked := looks.Load()
	time.Sleep(500 * time.Millisecond)
	if looks.Load() != asked {
		t.Error("the page still polls the server after the update run ended")
	}

	// Copy puts the console text on the clipboard and briefly shows Copied.
	if shown := b.Do(`getComputedStyle(document.querySelector('[data-copy=output]')).display`); shown == "none" {
		t.Error("the Copy button is hidden although JavaScript runs")
	}
	b.Do(`Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: async (text) => { window.copied = text; } } })`)
	b.Click(`[data-copy=output]`)
	b.Wait("the console text on the clipboard and the button label Copied", `window.copied === document.querySelector('#output').textContent && document.querySelector('[data-copy=output] span').textContent === 'Copied'`, patience)
	b.Wait("the button label to return to Copy", `document.querySelector('[data-copy=output] span').textContent === 'Copy'`, patience)

	// An irreversible button asks first, with the focus on Cancel.
	revoked := func() bool {
		t.Helper()
		list, err := f.store.Kiosks(t.Context())
		if err != nil {
			t.Fatalf("listing the kiosks: error %v; want at least one kiosk", err)
		}
		if len(list) == 0 {
			t.Fatal("listing the kiosks: the list is empty, want at least one kiosk")
		}
		return !list[len(list)-1].RevokedAt.IsZero()
	}
	b.Open(server.URL + "/admin/kiosks")
	b.Wait("the kiosk list with a Revoke button", loaded+` && !!document.querySelector('form[action$="/revoke"] button')`, patience)
	b.Do(`window.kept = true`)
	question := `document.querySelector('dialog').open && document.querySelector('dialog p').textContent.startsWith('Revoke kiosk')`
	b.Click(`form[action$="/revoke"] button`)
	b.Wait("the confirmation dialog for revoking the kiosk", question, patience)
	if focused := b.Do(`document.activeElement.textContent`); focused != "Cancel" {
		t.Errorf("the confirmation dialog puts the focus on %v, want Cancel", focused)
	}
	b.Click(`dialog button[value=""]`)
	b.Wait("the confirmation dialog to close", `!document.querySelector('dialog').open`, patience)
	time.Sleep(200 * time.Millisecond)
	if revoked() {
		t.Fatal("Cancel revoked the kiosk")
	}
	b.Click(`form[action$="/revoke"] button`)
	b.Wait("the confirmation dialog to open a second time", question, patience)
	if said := b.Text(`dialog button[value=yes]`); said != "Revoke" {
		t.Errorf("the confirm button of the dialog is labelled %q, want \"Revoke\"", said)
	}
	b.Click(`dialog button[value=yes]`)
	b.Wait("the kiosk list to show the kiosk as Revoked", loaded+` && document.querySelector('#kiosks').innerText.includes('Revoked')`, patience)
	if !revoked() {
		t.Error("the page shows Revoked, but the kiosk is not revoked in the database")
	}

	// The kiosk list refreshes until the tablet enters its one-time code,
	// then shows the full page without it. Until then only the list is
	// renewed: the notice of the last action stays.
	b.Do(counts)
	b.Do(`(() => { const form = document.querySelector('form[action="/admin/kiosks"]'); form.elements.label.value = 'Side door'; form.requestSubmit(); })()`)
	b.Wait("the one-time code and the self-refreshing kiosk list", loaded+` && !!document.querySelector('code.big') && document.querySelector('#kiosks').dataset.live === '5'`, patience)
	b.Wait("the answer and two refreshes of the kiosk list", `window.answers >= 3`, patience)
	if said := b.Text("body > .ok"); said == "" {
		t.Error("a refresh of the kiosk list took the notice of the last action off the page")
	}
	if _, err := f.store.Enroll(t.Context(), b.Text("code.big"), nil, f.now); err != nil {
		t.Fatal(err)
	}
	b.Wait("the kiosk list to show the tablet as Enrolled, without the one-time code", loaded+` && !document.querySelector('code.big') && !document.querySelector('[data-live]') && document.querySelector('#kiosks').innerText.includes('Enrolled')`, patience)
	if kept := b.Do(`window.kept === true`); kept != true {
		t.Error("the page was reloaded for a POST or for a poll")
	}

	// Leaving a changed form asks first; a saved one does not.
	b.Open(server.URL + "/admin/settings")
	b.Wait("the Settings page with its guarded form", loaded+` && !!document.querySelector('form[data-guard]')`, patience)
	if asks := b.Do(asksFirst); asks != false {
		t.Error("leaving an unchanged form asks for confirmation")
	}
	b.Do(`(() => { const field = document.querySelector('input[name=organization]'); field.value = 'Example Works'; field.dispatchEvent(new Event('input', { bubbles: true })); })()`)
	if asks := b.Do(asksFirst); asks != true {
		t.Error("leaving a changed form does not ask for confirmation")
	}
	b.Do(`document.querySelector('form[data-guard]').requestSubmit()`)
	b.Wait("the notice Successfully saved the settings.", loaded+` && document.body.innerText.includes('Successfully saved the settings.')`, patience)
	// The result is a notice fixed over the window's corner for 15 seconds.
	if said := b.Do(`(() => { const s = getComputedStyle(document.querySelector('body > .ok')); return s.position + ' ' + s.animationName + ' ' + s.animationDelay; })()`); said != "fixed said 15s" {
		t.Errorf("the notice of a saved form has the position, animation name and animation delay %v, want \"fixed said 15s\"", said)
	}
	if asks := b.Do(asksFirst); asks != false {
		t.Error("leaving a saved form asks for confirmation")
	}
	if f.settings.Get().Organization != "Example Works" {
		t.Errorf("the saved organization is %q, want \"Example Works\"", f.settings.Get().Organization)
	}
	// Nor does one that was saved and is answered with an error all the same.
	b.Open(server.URL + "/admin/m365")
	b.Wait("the Microsoft 365 page with its guarded form", loaded+` && !!document.querySelector('form[data-guard] input[name=tenant]')`, patience)
	b.Do(typed("input[name=tenant]", "7e57ab1e-0000-4000-8000-0000000000ff") + `; document.querySelector('form[data-guard]').requestSubmit()`)
	b.Wait("the notice that the registration was saved, and that its test failed", `document.querySelector('body > .problem').textContent.startsWith('Successfully saved the settings.\nFailed to connect')`, patience)
	if asks := b.Do(asksFirst); asks != false {
		t.Error("leaving a form that was saved asks for confirmation when the test after it failed")
	}

	// An action that answers as the last one did writes its notice again,
	// which a screen reader announces; and what the reader opened stays open.
	b.Open(server.URL + "/admin/database")
	b.Wait("the Database page", loaded+` && !!document.querySelector('details')`, patience)
	b.Do(`(() => {
		document.querySelector('details').open = true;
		window.said = 0;
		new MutationObserver(() => { if (document.querySelector('body > .ok').textContent) window.said++; })
			.observe(document.querySelector('body > .ok'), { childList: true, characterData: true, subtree: true });
	})()`)
	for n := range 2 {
		b.Click(`button[value=checkpoint]`)
		b.Wait("the notice of a completed checkpoint, written again", `window.said > `+strconv.Itoa(n)+` && !document.querySelector('form[aria-busy]') && document.querySelector('body > .ok').textContent === 'Successfully completed the checkpoint.'`, patience)
	}
	if open := b.Do(`document.querySelector('details').open`); open != true {
		t.Error("an opened disclosure was closed by an action on its page")
	}

	// Users: sites and role save as they change, with the site list kept
	// open. The table fits the window. The Edit panel saves an address with
	// its own button and stays open.
	jo := f.local("jo", store.RoleHost)
	id := strconv.FormatInt(jo.ID, 10)
	stored := func() store.User {
		t.Helper()
		user, err := f.store.User(t.Context(), jo.ID)
		if err != nil {
			t.Fatal(err)
		}
		return user
	}
	said := func(words string) string {
		return `document.querySelector('body > .ok').textContent.startsWith('` + words + `') && window.kept === true`
	}
	b.Open(server.URL + "/admin/users")
	b.Wait("the Users page with the row of the new Host", loaded+` && !!document.querySelector('#edit-`+id+`')`, patience)
	b.Do(`window.kept = true`)
	if fits := b.Do(`(() => { const box = document.querySelector('.scroll'); return box.scrollWidth <= box.clientWidth; })()`); fits != true {
		t.Error("the Users table is wider than the window")
	}
	if shown := b.Do(`getComputedStyle(document.querySelector('button[form="edit-` + id + `"]')).display`); shown != "none" {
		t.Errorf("the Save button of the row has the display value %v although JavaScript runs, want none", shown)
	}
	b.Click(`[popovertarget="sites-` + id + `"]`)
	b.Click(`#sites-` + id + ` input[value=STL]`)
	b.Wait("the notice that the Host's sites were saved, with the site list still open", said("Successfully saved the sites of The jo.")+` && document.querySelector('#sites-`+id+`').matches(':popover-open') &&
		document.querySelector('#sites-`+id+` input[value=STL]').checked && document.querySelector('[popovertarget="sites-`+id+`"]').textContent.trim() === 'STL'`, patience)
	if sites := stored().Sites; !slices.Equal(sites, []string{"STL"}) {
		t.Errorf("the stored sites of the Host are %v, want [STL]", sites)
	}
	// The button's accessible name follows the sites it shows.
	if name := b.Do(`document.querySelector('[popovertarget="sites-` + id + `"]').getAttribute('aria-label')`); name != "Sites of The jo: STL" {
		t.Errorf("the accessible name of the sites button is %q after STL was selected, want \"Sites of The jo: STL\"", name)
	}
	if name := b.Do(`document.querySelector('[popovertarget="account-` + id + `"]').getAttribute('aria-label')`); name != "Edit email and password of The jo" {
		t.Errorf("the accessible name of the Edit button is %q, want \"Edit email and password of The jo\", which contains the word on the button", name)
	}
	b.Click(`[popovertarget="account-` + id + `"]`)
	b.Do(typed("#account-"+id+" input[name=mail]", "jo@example.com"))
	b.Click(`#account-` + id + ` button[value=edit]`)
	b.Wait("the notice that the email address was saved, with the Edit panel still open", said("Successfully saved the email address of The jo.")+` && document.querySelector('#account-`+id+`').matches(':popover-open') &&
		document.querySelector('#account-`+id+` input[name=mail]').value === 'jo@example.com'`, patience)
	if mail := stored().Mail; mail != "jo@example.com" {
		t.Errorf("the stored email address is %q, want \"jo@example.com\"", mail)
	}
	b.Do(`(() => { const field = document.querySelector('select[form="edit-` + id + `"]'); field.value = 'administrator'; field.dispatchEvent(new Event('change', { bubbles: true })); })()`)
	b.Wait("the notice that the Host is now an Administrator", said("Successfully changed the role of The jo to Administrator.")+` && !document.querySelector('#sites-`+id+`') &&
		document.querySelector('select[form="edit-`+id+`"]').value === 'administrator'`, patience)
	if role := stored().Role; role != store.RoleAdministrator {
		t.Errorf("the stored role is %q, want the Administrator role", role)
	}

	// A POST's response applies in place: no reload, and scroll, focus and
	// text typed into another form are kept.
	dark := `document.querySelector('button[name=mode][value=dark]')`
	b.Open(server.URL + "/admin/appearance")
	b.Wait("the Appearance page with the dark mode button", loaded+` && !!`+dark, patience)
	// The custom theme's samples show light and dark whatever the page mode.
	if schemes := b.Do(`['.look-light', '.look-dark'].map((s) => getComputedStyle(document.querySelector('.sample' + s)).colorScheme).join(' ')`); schemes != "light dark" {
		t.Errorf("the two samples of the custom theme have the color schemes %q, want \"light dark\"", schemes)
	}
	b.Do(typed("input[name=color]", "#123456"))
	// The page is scrolled, with the button still in the window.
	b.Do(`(() => { window.kept = true; scrollTo(0, 100); window.place = scrollY; ` + dark + `.focus(); })()`)
	b.Click(`button[name=mode][value=dark]`)
	b.Wait("the dark mode applied in place, with the notice Successfully saved the mode.", dark+`.classList.contains('on') && document.querySelector('body > .ok').textContent.startsWith('Successfully saved the mode.') &&
		getComputedStyle(document.documentElement).colorScheme === 'dark' && document.querySelectorAll('link[rel=stylesheet]').length === 1`, patience)
	for what, holds := range map[string]string{
		"the page was reloaded":                     `window.kept === true`,
		"the scroll position changed":               `window.place > 0 && scrollY === window.place`,
		"the focus left the button":                 `document.activeElement === ` + dark,
		"the text typed into another form was lost": `document.querySelector('input[name=color]').value === '#123456'`,
	} {
		if b.Do(holds) != true {
			t.Errorf("after a POST whose response was applied in place, %s", what)
		}
	}
	if mode := f.settings.Get().Mode; mode != "dark" {
		t.Errorf("the saved mode is %q, want \"dark\"", mode)
	}
	// The notice stays the element a screen reader watches, and a repeated
	// message shows again for its full duration.
	if seen := b.Do(`(() => { window.note = document.querySelector('body > .ok'); document.getAnimations().find((run) => run.animationName === 'said').finish(); return getComputedStyle(window.note).visibility; })()`); seen != "hidden" {
		t.Errorf("the notice has the visibility %v once its 15 seconds have passed, want hidden", seen)
	}
	b.Click(`button[name=mode][value=dark]`)
	// The text too: the element is emptied while the POST is on its way, and
	// an empty one is not hidden by its visibility.
	b.Wait("the notice shown again by the element that showed it before", `document.querySelector('body > .ok') === window.note &&
		window.note.textContent.startsWith('Successfully saved the mode.') && getComputedStyle(window.note).visibility === 'visible'`, patience)
	// Every theme and mode button says whether it is the selected one.
	if modes := b.Do(`[...document.querySelectorAll('button[name=mode]')].map((b) => b.value + ' ' + b.getAttribute('aria-pressed')).join(', ')`); modes != "light false, dark true, auto false" {
		t.Errorf("the mode buttons say %q about which one is pressed, want \"light false, dark true, auto false\"", modes)
	}
	if b.Do(`document.querySelectorAll('button[name=preset]').length > 0 && !document.querySelector('button[name=preset]:not([aria-pressed])')`) != true {
		t.Error("a theme button has no aria-pressed attribute, so it is not announced as a button that is pressed or not")
	}
	// A marked form submits on any field change; its button is hidden but
	// kept for a browser without JavaScript.
	b.Do(`(() => { const field = document.querySelector('select[name=corners]'); field.value = 'square'; field.dispatchEvent(new Event('change', { bubbles: true })); })()`)
	b.Wait("the square corners applied without a page reload", `getComputedStyle(document.documentElement).getPropertyValue('--corner').trim() === '2px' && window.kept === true`, patience)
	if shown := b.Do(`getComputedStyle(document.querySelector('form[data-now] > button')).display`); shown != "none" || f.settings.Get().Theme.Corners != "square" {
		t.Errorf("the saved corners are %q, want \"square\"; the button of the auto-submitting form has the display value %v, want none", f.settings.Get().Theme.Corners, shown)
	}
	// A POST that would discard a guarded form's changes is left to the
	// browser, which asks first; the form's own POST saves them.
	b.Do(typed("input[name=welcome]", "Good morning"))
	if taken := b.Do(`(() => { let taken; addEventListener('submit', (event) => { taken = event.defaultPrevented; event.preventDefault(); }, { once: true }); ` + dark + `.click(); return taken; })()`); taken != false {
		t.Error("the script sent another form's POST although a guarded form has unsaved changes")
	}
	b.Do(`document.querySelector('input[name=welcome]').form.requestSubmit()`)
	b.Wait("the notice Successfully saved the welcome message.", `document.querySelector('body > .ok').textContent.startsWith('Successfully saved the welcome message.') && window.kept === true`, patience)
	if asks := b.Do(asksFirst); asks != false || f.settings.Get().Welcome != "Good morning" {
		t.Errorf("the saved welcome message is %q, want \"Good morning\"; leaving the page asks for confirmation: %v, want false", f.settings.Get().Welcome, asks)
	}
	// An answer not from this service, such as the web server's error during
	// a restart, would leave an empty page in place, so the browser reloads.
	service.down.Store(true)
	b.Click(`button[name=mode][value=light]`)
	b.Wait("the page loaded again after an answer that is no page", loaded+` && window.kept !== true && !!document.querySelector('button[name=mode][value=light]')`, patience)
	if mode := f.settings.Get().Mode; mode != "dark" {
		t.Errorf("a POST that the service did not get changed the mode to %q, want \"dark\"", mode)
	}
	b.Do(`window.kept = true`)
	// After the session ended, an action gives way to the sign-in page, which
	// says that it was not done.
	if err := f.store.DeleteSession(t.Context(), session["__Host-admin"]); err != nil {
		t.Fatal(err)
	}
	b.Click(`button[name=mode][value=light]`)
	b.Wait("the sign-in page with the reason", `document.body.className === 'door' && window.kept === true &&
		document.querySelector('.problem').textContent === 'Failed to complete the action: the session has ended. Sign in and try again.'`, patience)
	if mode := f.settings.Get().Mode; mode != "dark" {
		t.Errorf("a POST without a session changed the mode to %q, want \"dark\"", mode)
	}
	// The sign-in page is also used on a touch screen.
	if small := b.Do(`[...document.querySelectorAll('main :is(a, button, input:not([type=hidden]))')]
		.filter((el) => el.getClientRects().length && el.getBoundingClientRect().height < 48).map((el) => el.outerHTML.slice(0, 80)).join('\n')`); small != "" {
		t.Errorf("the sign-in page has touch targets under 48 pixels high:\n%v", small)
	}
	// A response from another URL, such as the Dashboard after a sign-in, is
	// shown at that URL.
	f.local("boss", store.RoleAdministrator)
	b.Do(typed("input[name=name]", "boss") + `; ` + typed("input[name=password]", chosen) + `; document.querySelector('form.stack').requestSubmit()`)
	b.Wait("the Dashboard after signing in again", `location.pathname === '/admin/' && document.body.className === 'app' && window.kept === true`, patience)
}

// A hidden page asks for nothing. A refresh that came due meanwhile is made as
// soon as the page is shown again, not at the next interval.
func TestHiddenPageIsUpToDateOnceShownInABrowser(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	var polls atomic.Int64
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Sec-Fetch-Dest") == "empty" {
			polls.Add(1)
		}
		f.handler.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	b := browsertest.Start(t)
	b.Cookie("__Host-admin", session["__Host-admin"], server.URL)
	// The page is hidden from its start until the test shows it.
	if err := b.Call("Page.addScriptToEvaluateOnNewDocument", map[string]any{
		"source": `Object.defineProperty(document, 'hidden', { get: () => !window.shown })`}, nil); err != nil {
		t.Fatal(err)
	}
	b.Open(server.URL + "/admin/")
	b.Wait("the Dashboard", loaded+` && !!document.querySelector('#day[data-live="30"]')`, 5*time.Second)
	// The page's one refresh is due after 0.6 seconds in a test's browser. No
	// timer is set after it, so that only the page's return can bring the guest.
	b.Do(`window.setTimeout = () => 0`)
	time.Sleep(time.Second)
	if n := polls.Load(); n != 0 {
		t.Errorf("a hidden page was refreshed %d times, want 0", n)
	}
	f.checkIn(1, "Ada Lovelace", "Example Works", f.now)
	b.Do(`window.shown = true; document.dispatchEvent(new Event('visibilitychange', { bubbles: true }))`)
	b.Wait("the guest who checked in while the page was hidden", `document.querySelector('#day').innerText.includes('Ada Lovelace')`, 5*time.Second)
	if n := polls.Load(); n != 1 {
		t.Errorf("the page shown again was refreshed %d times, want 1", n)
	}
}

// A refresh puts a new row in its place and takes an old one away, and the
// Site Summary with the user's second site. The rows that stay are the same
// elements, and the focus stays in them.
func TestRefreshKeepsTheOtherRowsInABrowser(t *testing.T) {
	t.Parallel()
	f := setup(t)
	expect := func(name string) store.Expected {
		t.Helper()
		guest, err := f.store.Expect(t.Context(), store.Expected{Site: "NYC", Day: f.day(0), Name: name, Host: "Sam Host", Purpose: "Meeting", EnteredBy: "admin@example.com"}, f.now)
		if err != nil {
			t.Fatal(err)
		}
		return guest
	}
	bob := expect("Bob Brown")
	expect("Cleo Clark")
	session := f.signIn()
	server := httptest.NewTLSServer(f.handler)
	t.Cleanup(server.Close)
	b := browsertest.Start(t)
	b.Cookie("__Host-admin", session["__Host-admin"], server.URL)
	b.Open(server.URL + "/admin/")
	shows := func(names string) {
		t.Helper()
		b.Wait("the Dashboard to list "+names, loaded+` && [...document.querySelectorAll('#day tbody a')].map((a) => a.textContent).join(', ') === '`+names+`'`, 5*time.Second)
	}
	shows("Bob Brown, Cleo Clark")
	b.Do(`window.cleo = [...document.querySelectorAll('#day tbody a')].at(-1); window.cleo.focus()`)

	// Visits are listed before the guests who are expected.
	f.checkIn(1, "Ada Adams", "Example Works", f.now)
	shows("Ada Adams, Bob Brown, Cleo Clark")
	if err := f.store.RemoveExpected(t.Context(), bob.ID, store.User{Role: store.RoleAdministrator}); err != nil {
		t.Fatal(err)
	}
	shows("Ada Adams, Cleo Clark")
	expect("Dan Dean")
	shows("Ada Adams, Cleo Clark, Dan Dean")
	if err := f.settings.RemoveSite(t.Context(), "STL", f.now); err != nil {
		t.Fatal(err)
	}
	b.Wait("the Overview alone, as wide as the page", `(() => {
		const row = document.querySelector('#day .columns');
		return row.children.length === 1 && row.firstElementChild.offsetWidth === row.clientWidth;
	})()`, 5*time.Second)
	if b.Do(`document.activeElement === window.cleo && window.cleo.textContent === 'Cleo Clark'`) != true {
		t.Error("a row that stayed on the page lost the focus in a refresh, or became another guest's")
	}
}

// Side-by-side buttons have one gap on every page. Five seconds per page is
// enough in parallel with the package's other tests.
func TestButtonsSideBySideHaveOneGapInABrowser(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	server := httptest.NewTLSServer(f.handler)
	t.Cleanup(server.Close)
	b := browsertest.Start(t)
	b.Cookie("__Host-admin", session["__Host-admin"], server.URL)
	// gaps lists the rem between neighboring buttons on one line of a card
	// or Save bar. Table rows and rows of labeled fields have their own rules.
	gaps := `(() => {
		const rem = parseFloat(getComputedStyle(document.documentElement).fontSize);
		const buttons = [...document.querySelectorAll('main button, main a.button')]
			.filter((b) => b.getClientRects().length && !b.closest('table, .filters, .presets, [popover]'));
		const found = [];
		buttons.forEach((b, i) => {
			const next = buttons[i + 1];
			if (!next || next.closest('section, .save') !== b.closest('section, .save')) return;
			const [here, there] = [b.getBoundingClientRect(), next.getBoundingClientRect()];
			if (Math.abs(there.top - here.top) < 1) found.push(((there.left - here.right) / rem).toFixed(2));
		});
		return found.length + ' pairs: ' + [...new Set(found)].join(' ');
	})()`
	for _, path := range []string{"/admin/database", "/admin/backup", "/admin/updates", "/admin/web"} {
		b.Open(server.URL + path)
		b.Wait("the page "+path, `document.readyState === 'complete' && document.documentElement.classList.contains('scripted') && !!document.querySelector('main section')`, 5*time.Second)
		if found, _ := b.Do(gaps).(string); strings.HasPrefix(found, "0 ") || !strings.HasSuffix(found, " pairs: 0.80") {
			t.Errorf("%s: the gaps between buttons side by side are %q, want at least one pair and 0.80 rem between every two", path, found)
		}
	}
}

// The staff pages at 1366 by 768, the size DESIGN names. No page and no table
// scrolls sideways, and nothing reaches out of its card, also not an address
// without a place to break; the list of pages shows the current page's
// entry. No field cuts its value, placeholder or longest option; a one-line
// explanation is one line, and those that follow one another are equally
// close; Copy stands beside its value; side-by-side fields
// share a line with their labels; Sign out is in the window. A control that
// has the focus is not behind the Save bar or the box that asks to confirm a
// change, which is in the window at the end of the page, too; both also on a
// phone. Five seconds per page is enough in parallel.
func TestStaffPagesFitTheirWindowInABrowser(t *testing.T) {
	t.Parallel()
	browsertest.Each(t, staffPagesFit)
}

func staffPagesFit(t *testing.T, b *browsertest.Browser) {
	f := setup(t)
	f.local("jo.host", store.RoleHost, "NYC")
	f.checkIn(1, "Ada Guest", "Example Works", f.now.Add(-time.Hour))
	// A visit that the system closed, whose row is the widest.
	f.checkIn(3, "Ada Guest", "Example Works", f.now.AddDate(0, 0, -1))
	if _, err := f.store.AutoClose(t.Context(), "NYC", f.now.Add(-2*time.Hour), f.now); err != nil {
		t.Fatal(err)
	}
	// A visit whose address and purpose have no place to break, and two
	// expected guests.
	unbroken := visit.Detail{VisitID: storetest.VisitID(2), Name: "Grace Brewster Hopper", Company: "Example Works", Email: strings.Repeat("averylongmailboxname", 4) + "@subdomain.example.org",
		Host: "Sam Host", Purpose: strings.Repeat("unbroken", 20), USPerson: true}
	if _, err := f.store.CheckIn(t.Context(), f.kiosk, unbroken, f.nda.SHA256, "", true, f.now.Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	// The log with a field that has no place to break, and forwarded with a
	// client certificate.
	f.wrote("", logLine(f.now, "ERROR", "request", `,"route":"GET /admin/{$}","status":500,"error":"`+strings.Repeat("unbroken", 30)+`"`))
	client, err := certs.Credential(f.now)
	if err == nil {
		err = errors.Join(f.audit.SetClient(client), f.audit.Save(t.Context(), audit.Settings{Syslog: audit.Syslog{Way: audit.TLS, Host: "logs.example.com"}}))
	}
	if err != nil {
		t.Fatal(err)
	}
	// The Web Server page as on a kiosk with the stock Caddy: what it reads
	// from Caddy, the longest FIPS reason, a proof, a CA certificate for
	// client certificates, and a configuration with a line longer than a card.
	web := system.Defaults().Web
	authority, _ := newAuthority(t, f.now)
	web.Authorities = []system.Authority{system.Trust(authority)}
	if err := f.system.SaveWeb(web); err != nil {
		t.Fatal(err)
	}
	matcher := "\t@staff expression `" + strings.Repeat("{http.request.host} == 'visitor.example.com' || ", 8) + "false`\n"
	if err := os.WriteFile(filepath.Join(f.answers, system.ConfigFile), []byte("https:// {\n"+matcher+"}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.rootStatus(system.Status{At: f.now, Web: system.WebState{Active: &web,
		Capabilities: system.Capabilities{Caddy: "v2.11.9", Go: "go1.27.4", Groups: []string{"x25519mlkem768", "x25519", "secp256r1", "secp384r1"},
			Suites: []string{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"}, Module: "v1.26.0-00000000"},
		Verified: &system.Verification{At: f.now, Version: "TLS 1.3", Group: "x25519mlkem768", Suite: "TLS_CHACHA20_POLY1305_SHA256",
			Fingerprint: strings.Repeat("C5", 32), Checks: 14},
	}})
	// A refused address without a place to break.
	f.missed[store.ByMail] = []string{unbroken.Email}
	session := f.signIn()
	for i, name := range []string{"Ada Lovelace", "Katherine Johnson"} {
		form := guest("NYC", f.day(i), name)
		form.Set("email", "guest@example.org")
		if w := f.request("POST", "/admin/expected", session, form); w.Code != http.StatusOK {
			t.Fatalf("registering the expected guest %s: status %d, want 200", name, w.Code)
		}
	}
	server := httptest.NewTLSServer(f.handler)
	t.Cleanup(server.Close)
	b.Cookie("__Host-admin", session["__Host-admin"], server.URL)
	// covered lists the controls that are behind a bar when they have the
	// focus. Each gets it down the page and up again, as with the keyboard: it
	// comes into view at the end of the window that it is nearer to. Then each
	// gets it from two pixels behind a bar, where a browser can take it for in
	// view.
	covered := `(async () => {
		// The Web Server page has no Save bar while it shows its Overview.
		const bars = [...document.querySelectorAll('.save, form.notice')].filter((bar) => bar.getClientRects().length);
		const controls = [...document.querySelectorAll('main :is(a[href], button, input, select, textarea, summary):not(:disabled)')]
			.filter((el) => bars.length && el.getClientRects().length && !bars.some((bar) => bar.contains(el)));
		const found = new Set();
		const focus = async (el) => {
			// A control that has the focus already does not come into view.
			document.activeElement.blur();
			el.focus();
			// Firefox scrolls to a text area's caret with the next frame.
			if (el.matches('textarea')) await new Promise(requestAnimationFrame);
			const at = el.getBoundingClientRect();
			if (bars.map((bar) => bar.getBoundingClientRect()).some((bar) => at.bottom > bar.top + 0.5 && at.top < bar.bottom - 0.5)) found.add(el.name || el.textContent.trim().slice(0, 50));
		};
		for (const el of [...controls, ...controls.toReversed()]) await focus(el);
		for (const el of controls) {
			for (const bar of bars) {
				// Twice: a bar is at its edge only once the page has scrolled.
				for (let i = 0; i < 2; i++) {
					const [at, edge] = [el, bar].map((box) => box.getBoundingClientRect());
					scrollBy(0, bar.matches('.save') ? at.bottom - edge.top - 2 : at.top - edge.bottom + 2);
				}
				await focus(el);
			}
		}
		scrollTo(0, document.documentElement.scrollHeight);
		if (document.querySelector('form.notice')?.getBoundingClientRect().top < 0) found.add('Confirm, which is outside the window at the end of the page');
		return [...found].join('; ');
	})()`
	// defects lists what does not fit, by element name or first words.
	defects := `(() => {
		for (const folded of document.querySelectorAll('details')) folded.open = true;
		// A card whose first field disables its feature is measured enabled.
		for (const box of document.querySelectorAll('.switched > label:first-of-type input[type=checkbox]')) box.checked = true;
		for (const list of document.querySelectorAll('.switched > label:first-of-type select')) list.selectedIndex ||= 1;
		const found = [];
		const say = (what, el) => found.push(what + ' ' + (el.name || el.textContent.trim().slice(0, 50)));
		const shown = (el) => el.getClientRects().length > 0;
		const wide = document.documentElement.scrollWidth;
		if (wide > innerWidth) found.push('the page scrolls sideways, ' + wide + ' pixels wide');
		for (const card of document.querySelectorAll('main :is(section, .card), .said > *')) {
			const box = card.getBoundingClientRect();
			const out = [...card.querySelectorAll('*')].find((el) => {
				const inner = el.getBoundingClientRect();
				return shown(el) && !el.closest('.scroll, pre, textarea') && (inner.right > box.right + 1 || inner.left < box.left - 1);
			});
			if (out) say('it reaches out of its card:', out);
		}
		for (const el of document.querySelectorAll('.scroll')) {
			if (el.scrollWidth > el.clientWidth + 1) say('the table scrolls sideways in its card:', el.closest('section') ?? el);
		}
		const pages = document.querySelector('.side nav').getBoundingClientRect();
		const here = document.querySelector('.side nav [aria-current]')?.getBoundingClientRect();
		if (here && (here.top < pages.top + 4 || here.bottom > pages.bottom - 4)) found.push('the entry of the current page, with the outline that it has with the focus, is outside the list of pages');
		if (here && document.querySelector('.side nav').scrollTop > 0 && here.bottom < pages.bottom - 10) found.push('the list of pages is scrolled further than to the entry of the current page');
		const pen = document.createElement('canvas').getContext('2d');
		const needs = (el, text) => {
			const style = getComputedStyle(el);
			pen.font = style.font;
			return pen.measureText(text).width + parseFloat(style.paddingLeft) + parseFloat(style.paddingRight);
		};
		for (const el of document.querySelectorAll('main :is(input, select)')) {
			if (!shown(el) || /^(checkbox|radio|file|color|hidden|password|date)$/.test(el.type)) continue;
			const texts = el.options ? [...el.options].map((option) => option.text) : [el.value || el.placeholder];
			if (Math.max(...texts.map((text) => needs(el, text))) > el.clientWidth + 0.5) say('the field cuts what it holds:', el);
		}
		// A visit's record lists what the guest typed, which wraps.
		const record = location.pathname.startsWith('/admin/visits/');
		for (const el of record ? [] : document.querySelectorAll('main dd:not(:has(code)), main p.note')) {
			const line = parseFloat(getComputedStyle(el).lineHeight);
			if (shown(el) && el.getBoundingClientRect().height > 1.6 * line) say('the explanation is longer than one line:', el);
		}
		// A notice that asks for an answer: its button stands clear of its
		// text, at the middle of the text's lines.
		for (const box of document.querySelectorAll('form.notice')) {
			const [text, button] = [box.querySelector('span'), box.querySelector('button')].map((part) => part.getBoundingClientRect());
			if (button.top >= text.bottom) continue;
			if (button.left < text.right + 8) say('the button of the notice is less than 8 pixels after its text:', box);
			if (Math.abs(text.top + text.bottom - button.top - button.bottom) > 2) say('the button of the notice is not at the middle of its text:', box);
		}
		// Notes that follow one another are one block, also where the first of
		// them ends a stack of fields, and a note under a choice is as far from
		// it as a field is.
		const half = parseFloat(getComputedStyle(document.documentElement).fontSize) / 2;
		for (const note of document.querySelectorAll('main p.note')) {
			let above = note.previousElementSibling;
			while (above && !shown(above)) above = above.previousElementSibling;
			if (above?.matches('.stack')) above = [...above.children].filter(shown).at(-1);
			const gap = parseFloat(getComputedStyle(note.parentElement).rowGap);
			if (!shown(note) || !above?.matches('p.note, label.choice') || !(gap > 0)) continue;
			const [space, want] = [note.getBoundingClientRect().top - above.getBoundingClientRect().bottom, above.matches('p.note') ? gap - half : gap];
			if (Math.abs(space - want) > 1) say('the note is ' + Math.round(space) + ' pixels under the ' + (above.matches('p.note') ? 'note' : 'choice') + ' before it, not ' + Math.round(want) + ':', note);
		}
		for (const el of document.querySelectorAll('main dd > [data-copy]')) {
			if (el.getBoundingClientRect().top >= el.previousElementSibling.getBoundingClientRect().bottom) say('the Copy button is under its value:', el.previousElementSibling);
		}
		for (const row of document.querySelectorAll('main :is(.fields, .filters)')) {
			const boxes = [...row.children].filter((el) => el.matches('label:not(.choice)') && shown(el));
			boxes.forEach((el, i) => {
				const [here, next] = [el.getBoundingClientRect(), boxes[i + 1]?.getBoundingClientRect()];
				const beside = next && next.top < here.bottom && here.top < next.bottom;
				if (beside && (Math.abs(here.top - next.top) > 1 || Math.abs(here.bottom - next.bottom) > 1)) say('the field is not on a line with the next one:', el);
			});
		}
		const out = document.querySelector('.me button').getBoundingClientRect();
		if (out.top < 0 || out.bottom > innerHeight) found.push('Sign out is outside the window, at ' + Math.round(out.bottom) + ' of ' + innerHeight + ' pixels');
		return found.join('; ');
	})()`
	// fits measures the page, and again with each choice that shows fields of
	// its own: a radio button by its selector, or a list's option as list=value.
	fits := func(path string, choices ...string) {
		t.Helper()
		b.Resize(1366, 768)
		b.Open(server.URL + path)
		b.Wait("the page "+path, `document.readyState === 'complete' && location.pathname === '`+path+`' && document.documentElement.classList.contains('scripted') && !!document.querySelector('main')`, 5*time.Second)
		measure := func(what string) {
			t.Helper()
			if found := b.Do(defects); found != "" {
				t.Errorf("%s at 1366 by 768 pixels: %v", what, found)
			}
			if found := b.Do(covered); found != "" {
				t.Errorf("%s at 1366 by 768 pixels: behind a bar with the focus: %v", what, found)
			}
		}
		measure(path)
		for _, choice := range choices {
			if list, value, ok := strings.Cut(choice, "="); ok && !strings.Contains(choice, "[") {
				b.Do(`document.querySelector('select[name=` + list + `]').value = '` + value + `'`)
			} else {
				b.Click(choice)
			}
			measure(path + " with " + choice)
		}
		// On a phone, both bars have more lines.
		b.Resize(390, 844)
		if found := b.Do(covered); found != "" {
			t.Errorf("%s at 390 by 844 pixels: behind a bar with the focus: %v", path, found)
		}
	}
	for _, page := range strings.Fields("home visits visits/" + unbroken.VisitID + " expected sites kiosks nda verify backup users sources m365 notifications auditing settings appearance web certificate updates database log account") {
		fits("/admin/"+strings.TrimSuffix(page, "home"), map[string][]string{
			"backup":        {`input[name=schedule][value=daily]`, `input[name=destination][value=ssh]`, `input[name=destination][value=smb]`},
			"notifications": {"way=graph", "way=smtp"},
			"m365":          {"cloud=other"},
		}[page]...)
	}
	// The kiosk's own build has a validated module, which the page names. A
	// change waits for its confirmation, which three pages ask for.
	const build = "v2.11.9-go1.27.5+v4_7b9623a3"
	f.installCaddy(build)
	f.rootStatus(system.Status{At: f.now, Web: system.WebState{Active: &web, Pending: &system.Pending{Serial: 1, Deadline: f.now.Add(3 * time.Minute)},
		Capabilities: system.Capabilities{Caddy: "v2.11.9", Go: "go1.27.5", Build: build, Module: "v1.26.0-cd900eea",
			Groups: system.Values(system.Groups), Suites: system.Values(system.Suites)}}})
	fits("/admin/certificate", `input[name=source][value=acme]`, `input[name=source][value=request]`, `input[name=source][value=self]`)
	fits("/admin/updates")
	// What there is to notice about a component is marked in a color.
	if colors := b.Do(`(() => {
		const drawn = (el) => getComputedStyle(el).color;
		const named = (name) => {
			const el = document.body.appendChild(document.createElement('i'));
			el.style.color = 'var(' + name + ')';
			const color = drawn(el);
			el.remove();
			return color;
		};
		return [...document.querySelectorAll('.components small')].map((mark) => {
			const [name] = ['ok', 'warn', 'muted'].filter((name) => drawn(mark) === named('--' + name));
			return mark.textContent + ': ' + (mark.checkVisibility() ? name : 'hidden');
		}).join('; ');
	})()`); colors != "updated from 3.25.0: ok; 1.1.0 available: warn; 1.44.0 held back: muted" {
		t.Errorf("the marks in the list of components have the colors: %v", colors)
	}
	// The components have their three columns in every window.
	for _, width := range []int{1920, 768, 390, 320} {
		b.Resize(width, 844)
		if cut := b.Do(`[...document.querySelectorAll('.scroll:has(.components), .components :is(th, td)')].filter((el) => el.scrollWidth > el.clientWidth + 1).map((el) => el.textContent.trim().slice(0, 50)).join('; ')`); cut != "" {
			t.Errorf("/admin/updates at %d pixels wide: the list of components is wider than its card, or a cell than its column: %v", width, cut)
		}
	}
	// The Web Server page shows one section at a time: the Overview and then
	// each tab is measured, the client certificates with what they require of
	// other sections, and the hostnames and the client certificates again
	// while they are separate.
	fits("/admin/web", `input[name="view"][value="hosts"]`, `input[name="view"][value="clients"]`, "clients=required", `input[name="view"][value="networks"]`,
		`input[name="view"][value="http"]`, `input[name="view"][value="tls"]`, `input[name="view"][value="hosts"]`, `input[name="split"]`, `input[name="view"][value="clients"]`)
	// The list of pages, open at the entry of a page near its end, is then
	// free to be scrolled.
	b.Resize(1366, 768)
	b.Wait("the list of pages to scroll to its top", `(() => { const list = document.querySelector('.side nav'); list.scrollTop = 0; return list.scrollTop === 0; })()`, 5*time.Second)
	// In a window as low as at 400 percent zoom, 768 pixels less the browser's
	// own bars, the box and the Save bar would leave no room for the page, so
	// the box scrolls away with it.
	b.Resize(341, 162)
	if away := b.Do(`scrollTo(0, 2000), document.querySelector('form.notice').getBoundingClientRect().bottom < 0`); away != true {
		t.Error("in a window 162 pixels high, the box that asks for the confirmation still covers the page")
	}
	// Above the Save bar there is room for a drop-down and for the first line
	// of a text area, whose letters begin some pixels under its top. Half a
	// pixel does not count, because a page scrolls by whole ones. Firefox can
	// leave a part of either outside.
	if cut := b.Do(`(() => {
		const cut = new Set();
		for (const el of navigator.userAgent.includes('Firefox') ? [] : document.querySelectorAll('main :is(select, textarea)')) {
			for (let from = -60; from < 200; from += 10) {
				document.activeElement.blur();
				scrollBy(0, el.getBoundingClientRect().top - from);
				el.focus();
				const at = el.getBoundingClientRect();
				const [top, bottom] = el.matches('textarea') ? [at.top + 15, at.top + 28] : [at.top, at.bottom];
				if (top < -0.5 || bottom > document.querySelector('.save').getBoundingClientRect().top + 0.5) cut.add(el.name);
			}
		}
		return [...cut].join('; ');
	})()`); cut != "" {
		t.Errorf("in a window 162 pixels high, a control that has the focus is cut off or behind the Save bar: %v", cut)
	}
}

// The Web Server page shows the Verification card, the tabs and the selected
// tab's card, one under the other. The card has its buttons at the end of
// its title's line and its facts side by side, each whole, on one line in a
// wide window. A page opens on the Overview, which lists the settings in
// force in as many columns as fit, with nothing reaching out of the card,
// and has no Save bar. A tab shows its section alone, in the same place. A
// section has its groups side by side in two columns, and under one another
// in a window too narrow for two: each name on one line above its fields,
// and what to know about the group under them. No width scrolls sideways,
// and no tab wraps its name. What
// client certificates require of other sections reads as met or not by the
// form's choices. TLS 1.2's suites, the lockout warning, the networks, the
// proxies and the selected addresses show only while chosen, and what is
// hidden, with its section or by a choice, keeps its value in the form.
func TestWebServerPageLayoutInABrowser(t *testing.T) {
	t.Parallel()
	f := setup(t)
	web := system.Defaults().Web
	f.rootStatus(system.Status{At: f.now, Web: system.WebState{Active: &web,
		Capabilities: system.Capabilities{Caddy: "v2.11.9", Go: "go1.27.4", Build: "v2.11.9-go1.27.4+v4_7b9623a3", Module: "v1.26.0-cd900eea",
			Groups: []string{"x25519mlkem768", "x25519", "secp256r1", "secp384r1"},
			Suites: []string{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"}},
		Verified: &system.Verification{At: f.now, Version: "TLS 1.3", Group: "x25519mlkem768", Suite: "TLS_CHACHA20_POLY1305_SHA256",
			Fingerprint: strings.Repeat("C5", 32), Checks: 14, Requests: 5},
	}})
	session := f.signIn()
	server := httptest.NewTLSServer(f.handler)
	t.Cleanup(server.Close)
	b := browsertest.Start(t)
	b.Cookie("__Host-admin", session["__Host-admin"], server.URL)
	open := func(width int) {
		t.Helper()
		b.Resize(width, 900)
		b.Open(server.URL + "/admin/web")
		b.Wait("the Web Server page", `document.readyState === 'complete' && document.documentElement.classList.contains('scripted') && !!document.querySelector('main .card')`, 5*time.Second)
	}
	view := func(section string) {
		t.Helper()
		b.Click(`input[name="view"][value="` + section + `"]`)
	}
	// failing returns the conditions that do not hold, each a call of the
	// helpers below on the Verification card, the tabs and the cards of the
	// sections, named by their last class.
	failing := func(conditions ...string) any {
		checks := make([]string, len(conditions))
		for i, condition := range conditions {
			checks[i] = fmt.Sprintf("[%q, %s]", condition, condition)
		}
		return b.Do(`(() => {
			const at = {};
			const named = (box) => box.classList[box.classList.length - 1];
			const shown = (box) => box.getClientRects().length > 0;
			const place = (box) => box.getBoundingClientRect();
			for (const box of document.querySelectorAll('.web :is(.card, .tabs)')) at[named(box)] = place(box);
			const gap = parseFloat(getComputedStyle(document.querySelector('.web')).rowGap);
			const near = (a, b) => Math.abs(a - b) <= 1;
			const under = (box, above) => near(at[box].top, at[above].bottom + gap) && near(at[box].left, at[above].left);
			const all = (selector, held) => [...document.querySelectorAll(selector)].filter(shown).every(held);
			// A tab is higher than its line by its padding.
			const single = (line) => {
				const style = getComputedStyle(line);
				return place(line).height - parseFloat(style.paddingTop) - parseFloat(style.paddingBottom) < 1.6 * parseFloat(style.lineHeight);
			};

			const only = (section) => [...document.querySelectorAll('.panel')].filter(shown).map(named).join() === section;
			const whole = () => all('.tabs label, .panel legend', single);
			const saves = () => shown(document.querySelector('.save'));
			const fits = () => document.documentElement.scrollWidth <= document.documentElement.clientWidth;
			// Every explanation and every value that is no name, on one line,
			// also in what a card folds away.
			const plain = () => {
				for (const folded of document.querySelectorAll('.web details')) folded.open = true;
				return all('.web :is(dd:not(:has(code)), p.note)', single);
			};

			// The Verification card: its buttons beside its title, and its facts
			// whole, on at most so many lines.
			const headed = () => {
				const [head, title, buttons] = ['', ' h2', ' form'].map((part) => place(document.querySelector('.verified header' + part)));
				return buttons.top < title.bottom && near(buttons.right, head.right);
			};
			const brief = () => all('.glance dd', single);
			const strip = (most) => brief() && new Set([...document.querySelectorAll('.glance > div')].map((fact) => Math.round(place(fact).top))).size <= most;
			// The values of the facts that share a line stand on one baseline
			// and are as high as each other, also a value in the smaller code
			// font. A box without a size at the end of a value's text stands on
			// the text's baseline.
			const level = () => {
				const lines = new Map();
				for (const value of document.querySelectorAll('.glance dd')) {
					const probe = document.createElement('span');
					probe.style.display = 'inline-block';
					(value.lastElementChild ?? value).append(probe);
					const line = Math.round(place(value.parentElement).top);
					lines.set(line, [...lines.get(line) ?? [], [place(probe).bottom, place(value).height]]);
					probe.remove();
				}
				return [...lines.values()].every((values) => values.every((value) => value.every((edge, i) => Math.abs(edge - values[0][i]) <= 0.5)));
			};

			// The Overview: its groups in so many columns, all inside the card.
			const columns = (n) => new Set([...document.querySelectorAll('.overview .sheet > div')].map((group) => Math.round(place(group).left))).size === n;
			const inside = () => all('.overview .sheet *', (el) => place(el).left >= at.overview.left && place(el).right < at.overview.right);

			// A section's groups: in so many columns, each with its name above
			// its fields and what to know about it under them.
			const groups = (n) => new Set([...document.querySelectorAll('.panel fieldset')].filter(shown).map((group) => Math.round(place(group).left))).size === n &&
				all('.panel fieldset', (group) => {
					const [name, fields, ...notes] = [...group.children].filter(shown).map(place);
					return [name, fields, ...notes].every((part) => near(part.left, place(group).left)) && fields.top >= name.bottom && notes.every((note) => note.top >= fields.bottom);
				});
			return [` + strings.Join(checks, ", ") + `].filter(([, held]) => !held).map(([condition]) => condition).join('; ');
		})()`)
	}
	for _, width := range []int{1920, 1600, 1440, 1366, 1280, 1024, 768, 390} {
		wants := []string{"fits()", "whole()", "only('overview')", "under('tabs', 'verified')", "under('overview', 'tabs')", "inside()", "!saves()", "level()"}
		// The explanations are written for a window of 1,366 pixels, in which
		// a section has two columns of groups.
		groups, plain := "groups(2)", width >= 1366
		switch {
		case width >= 1920:
			wants = append(wants, "headed()", "strip(1)", "columns(3)")
		case width >= 1366:
			wants = append(wants, "headed()", "strip(2)", "columns(2)")
		case width >= 1280:
			wants = append(wants, "headed()", "brief()", "columns(2)")
		case width >= 768:
			wants, groups = append(wants, "headed()", "brief()", "columns(1)"), "groups(1)"
		default:
			wants, groups = append(wants, "columns(1)"), "groups(1)"
		}
		if plain {
			wants = append(wants, "plain()")
		}
		open(width)
		if found := failing(wants...); found != "" {
			t.Errorf("at %d pixels wide: %v", width, found)
		}
		for _, section := range []string{"hosts", "clients", "networks", "http", "tls"} {
			view(section)
			wants := []string{"fits()", "whole()", "only('" + section + "')", "under('" + section + "', 'tabs')", "saves()", groups}
			if plain {
				wants = append(wants, "plain()")
			}
			if found := failing(wants...); found != "" {
				t.Errorf("at %d pixels wide, with the section %s selected: %v", width, section, found)
			}
		}
	}

	open(1366)
	shown := func(selector string) bool {
		return b.Do(`document.querySelector('`+selector+`').getClientRects().length > 0`) == true
	}
	// Selecting a tab is no unsaved input, and sends nothing.
	view("clients")
	if b.Do(asksFirst) != false || b.Do(`new FormData(document.querySelector('form[action="/admin/web"]')).has('view')`) != false {
		t.Error("selecting a section counts as unsaved input, or the form sends the selection")
	}
	// What client certificates require shows while a hostname asks for one:
	// listed hostnames only, a matching server name, TLS 1.3 only, and no
	// trusted proxies, each with the one word that the form's choices make true.
	met := func(among string) string {
		return fmt.Sprint(b.Do(`['listed', 'strict', 'modern', 'direct'].map((need) => ['pass', 'fail']
			.filter((word) => document.querySelector('` + among + `.' + need + ' > .' + word)?.getClientRects().length > 0).join('+') || 'none').join()`))
	}
	if got := met(".asks"); got != "none,none,none,none" {
		t.Errorf("while no hostname asks for a client certificate, the requirements read %s, want none", got)
	}
	b.Do(typed(`select[name="clients"]`, "required"))
	if got := met(".asks"); got != "fail,fail,pass,pass" {
		t.Errorf("with client certificates required and the form's defaults, the requirements read %s, want fail,fail,pass,pass", got)
	}
	b.Click(`input[name="restrict"]`)
	if got := met(".asks"); got != "pass,fail,pass,pass" {
		t.Errorf("with listed hostnames only, the requirements read %s, want pass,fail,pass,pass", got)
	}
	for _, choice := range []string{`input[name="restrict"]`, `input[name="strict_sni"]`, `input[name="tls"][value="1.2"]`, `input[name="trust_proxies"]`} {
		b.Click(choice)
	}
	if got := met(".asks"); got != "fail,pass,fail,fail" {
		t.Errorf("with any hostname, a matching server name, TLS 1.2 and trusted proxies, the requirements read %s, want fail,pass,fail,fail", got)
	}
	// Separate hostnames ask by audience, and require the same of the hostnames.
	b.Click(`input[name="split"]`)
	if got := met(".asks"); got != "none,none,none,none" {
		t.Errorf("with separate hostnames of which none asks for a client certificate, the requirements read %s, want none", got)
	}
	b.Do(typed(`select[name="kiosk_clients"]`, "optional"))
	if got := met(".asks"); got != "fail,pass,fail,fail" {
		t.Errorf("with the kiosk's hostnames asking for a client certificate, the requirements read %s, want fail,pass,fail,fail", got)
	}
	view("hosts")
	if got := met(".separate"); got != "fail,pass,none,none" {
		t.Errorf("the requirements of separate hostnames read %s, want fail,pass and no other", got)
	}

	open(1366)
	view("tls")
	suite := `input[name="suite"][value="TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"]`
	sent := `new FormData(document.querySelector('form[action="/admin/web"]')).getAll('suite').length`
	if shown(".suites label.tls12") || shown(".suites .tls12") || !shown(".suites .tls13") {
		t.Error("under TLS 1.3 only, the suites or Enabled show, or Disabled does not")
	}
	if ticked := b.Do(`document.querySelectorAll('input[name="suite"]:checked:enabled').length`); ticked == 0.0 || b.Do(sent) != ticked {
		t.Errorf("under TLS 1.3 only, the form sends %v suites, want the %v selected", b.Do(sent), ticked)
	}
	b.Click(`input[name="tls"][value="1.2"]`)
	if !shown(".suites label.tls12") || !shown(".suites .tls12") || shown(".suites .tls13") {
		t.Error("selecting TLS 1.2 does not show its suites and Enabled")
	}
	b.Click(suite)
	b.Click(`input[name="tls"][value="1.3"]`)
	b.Click(`input[name="tls"][value="1.2"]`)
	if b.Do(`document.querySelector('`+suite+`').checked`) != false {
		t.Error("a suite cleared under TLS 1.2 is selected again after TLS 1.3 only and back")
	}
	view("hosts")
	if shown(".lockout") {
		t.Error("the lockout warning shows while the hostnames are not restricted")
	}
	b.Click(`input[name="restrict"]`)
	if !shown(".lockout") {
		t.Error("the lockout warning does not show while the hostnames are restricted")
	}
	// A list shows with the choice it belongs to, in its section, and the
	// hostnames' warning is not the networks'.
	for field, choice := range map[string]string{
		"admin_networks": `input[name="admin_access"][value="restrict"]`, "kiosk_networks": `input[name="kiosk_access"][value="restrict"]`,
		"proxies": `input[name="trust_proxies"]`, "addresses": `input[name="listen"][value="selected"]`, "admin_names": `input[name="split"]`,
	} {
		section := "networks"
		if field == "admin_names" {
			section = "hosts"
		}
		view(section)
		area := `textarea[name="` + field + `"]`
		if shown(area) || shown(".admin-listed.notice") && field == "admin_networks" {
			t.Errorf("the field %s shows before its choice is made", field)
		}
		b.Do(`document.querySelector('` + area + `').value = '192.0.2.7'`)
		b.Click(choice)
		if !shown(area) || b.Do(`new FormData(document.querySelector('form[action="/admin/web"]')).get('`+field+`')`) != "192.0.2.7" {
			t.Errorf("the field %s does not show with its choice, or the form does not send what it held while hidden", field)
		}
	}
	view("networks")
	if !shown(".admin-listed.notice") {
		t.Error("the warning to save from a listed address does not show while the staff pages are restricted")
	}
	// Separate hostnames show each audience's client certificates and trust
	// in place of the shared ones, and shared hostnames the reverse.
	view("clients")
	each, one := []string{`select[name="admin_clients"]`, `select[name="kiosk_clients"]`, `input[name="ca_admin"]`, `input[name="ca_kiosk"]`},
		[]string{`select[name="clients"]`, `input[name="ca_shared"]`}
	if slices.ContainsFunc(one, shown) || slices.ContainsFunc(each, func(field string) bool { return !shown(field) }) {
		t.Error("with separate hostnames, a field of shared hostnames shows or one of each audience's does not")
	}
	b.Click(`input[name="split"]`)
	if slices.ContainsFunc(each, shown) || slices.ContainsFunc(one, func(field string) bool { return !shown(field) }) {
		t.Error("with shared hostnames, a field of each audience's hostnames shows or one of the shared ones does not")
	}

	// A post-quantum mode disables what it refuses, which the form then does
	// not send, and says why beside it while that mode is selected. A refused
	// group or TLS 1.2 keeps its tick for when another mode is selected; the
	// TLS version is then not sent, which the server reads as TLS 1.3 only.
	view("tls")
	hybrid, classical, legacy := `.groups label:has([value="x25519mlkem768"]) .pqc-off`, `.groups label:has([value="x25519"]) .pqc-require`, `.panel.tls label:has([name="tls"][value="1.2"]) .pqc-require`
	refused := func() string {
		return fmt.Sprint(b.Do(`['x25519mlkem768', 'x25519', '1.2'].map((v) => document.querySelector('input[value="' + v + '"]').disabled).join()`))
	}
	form := `new FormData(document.querySelector('form[action="/admin/web"]'))`
	if shown(hybrid) || shown(classical) || shown(legacy) || refused() != "false,false,false" {
		t.Errorf("under Prefer post-quantum, an option is refused (hybrid, X25519, TLS 1.2 disabled: %s)", refused())
	}
	b.Click(`input[name="pqc"][value="off"]`)
	if !shown(hybrid) || shown(classical) || shown(legacy) || refused() != "true,false,false" || b.Do(form+`.getAll('group').includes('x25519mlkem768')`) != false {
		t.Errorf("under post-quantum off, the hybrid group is not the one refused and unsent (hybrid, X25519, TLS 1.2 disabled: %s)", refused())
	}
	b.Click(`input[name="pqc"][value="require"]`)
	if shown(hybrid) || !shown(classical) || !shown(legacy) || refused() != "false,true,true" {
		t.Errorf("under Require post-quantum, X25519 and TLS 1.2 are not the ones refused (hybrid, X25519, TLS 1.2 disabled: %s)", refused())
	}
	if sent := b.Do(form + `.getAll('group').join() + ' ' + ` + form + `.get('tls')`); sent != "x25519mlkem768 null" || shown(".suites label.tls12") || !shown(".suites .tls13") {
		t.Errorf("under Require post-quantum, the form sends the groups and TLS version %v, want x25519mlkem768 and none, with TLS 1.2 shown as disabled", sent)
	}
	b.Click(`input[name="pqc"][value="prefer"]`)
	ticks := `['x25519', '1.2'].map((v) => document.querySelector('input[value="' + v + '"]').checked).join()`
	if refused() != "false,false,false" || b.Do(ticks) != "true,true" || !shown(".suites label.tls12") {
		t.Errorf("back under Prefer post-quantum, an option stays refused (%s), or X25519 and TLS 1.2 lost their ticks (%v), or the suites are hidden", refused(), b.Do(ticks))
	}
	// Why the selected modes refuse an option is one line under it, in the
	// color of a note: it names the post-quantum mode, FIPS 140-3 mode, or
	// both while both refuse the option.
	reasons := func() string {
		return fmt.Sprint(b.Do(`['x25519', 'x25519mlkem768', 'TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256', '1.2'].map((value) => {
			const note = getComputedStyle(document.querySelector('.panel.tls p.note')).color;
			return [...document.querySelectorAll('.panel.tls label:has(input[value="' + value + '"]) small > span')]
				.filter((line) => line.getClientRects().length > 0)
				.map((line) => line.textContent + (getComputedStyle(line).color === note ? '' : ' (in another color)')).join(' and ');
		}).join(' | ')`))
	}
	// FIPS 140-3 mode disables what it refuses as a post-quantum mode does:
	// the option keeps its tick and is not sent.
	disabled := func() string {
		return fmt.Sprint(b.Do(`['x25519', 'x25519mlkem768', 'TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256', '1.2'].map((value) => {
			const option = document.querySelector('.panel.tls input[value="' + value + '"]');
			return (option.disabled ? 'disabled' : 'enabled') + (option.checked ? '' : ', not ticked');
		}).join(' | ')`))
	}
	const byPQC, byFIPS, byBoth = "Unsupported by the post-quantum configuration.", "Unsupported by the FIPS configuration.", "Unsupported by the post-quantum and FIPS configuration."
	for _, c := range []struct{ when, click, want, options string }{
		{"under Prefer post-quantum without FIPS 140-3 mode", `input[name="pqc"][value="prefer"]`, " |  |  | ", "enabled | enabled | enabled | enabled"},
		{"with FIPS 140-3 mode required", `input[name="fips"][value="required"]`, byFIPS + " |  | " + byFIPS + " | ", "disabled | enabled | disabled | enabled"},
		// TLS 1.2 is refused with its suites, which are then out of view.
		{"with FIPS 140-3 mode and Require post-quantum", `input[name="pqc"][value="require"]`, byBoth + " |  |  | " + byPQC, "disabled | enabled | disabled | disabled"},
		{"under Require post-quantum without FIPS 140-3 mode", `input[name="fips"][value=""]`, byPQC + " |  |  | " + byPQC, "disabled | enabled | enabled | disabled"},
		{"under post-quantum off", `input[name="pqc"][value="off"]`, " | " + byPQC + " |  | ", "enabled | disabled | enabled | enabled"},
	} {
		b.Click(c.click)
		if got := reasons(); got != c.want {
			t.Errorf("%s, the reasons under X25519, the hybrid group, a ChaCha20-Poly1305 suite and TLS 1.2 read %q, want %q", c.when, got, c.want)
		}
		if got := disabled(); got != c.options {
			t.Errorf("%s, X25519, the hybrid group, a ChaCha20-Poly1305 suite and TLS 1.2 are %q, want %q", c.when, got, c.options)
		}
	}
	// With FIPS 140-3 mode alone, the form sends neither X25519 nor the
	// ChaCha20-Poly1305 suite, and both come back with the mode disabled.
	b.Click(`input[name="pqc"][value="prefer"]`)
	b.Click(`input[name="fips"][value="required"]`)
	sends := form + `.getAll('group').concat(` + form + `.getAll('suite')).join()`
	if sent := fmt.Sprint(b.Do(sends)); strings.Contains(sent, "x25519,") || strings.Contains(sent, "CHACHA20") || !strings.Contains(sent, "secp256r1") {
		t.Errorf("with FIPS 140-3 mode required, the form sends the groups and suites %s, want neither X25519 nor a ChaCha20-Poly1305 suite, and P-256", sent)
	}
	b.Click(`input[name="fips"][value=""]`)
	if sent := fmt.Sprint(b.Do(sends)); !strings.Contains(sent, "x25519,") || !strings.Contains(sent, "CHACHA20") {
		t.Errorf("with FIPS 140-3 mode disabled again, the form sends the groups and suites %s, want X25519 and the ChaCha20-Poly1305 suite again", sent)
	}
	b.Click(`input[name="pqc"][value="prefer"]`)
	// A refused selection does not stop a submission, and the page that
	// answers it refuses the same options and shows the same section.
	b.Click(`input[name="restrict"]`)
	b.Click(`input[name="pqc"][value="require"]`)
	b.Click(`button[name="preview"]`)
	problems := `[...document.querySelectorAll('.problem')].map((p) => p.textContent).join('').trim()`
	b.Wait("the preview of Require post-quantum", `!!document.querySelector('#preview') || !!`+problems, 5*time.Second)
	if problem := b.Do(problems); problem != "" || refused() != "false,true,true" {
		t.Errorf("previewing Require post-quantum: problem %q, hybrid, X25519, TLS 1.2 disabled %s, want no problem and false,true,true", problem, refused())
	}
	if found := failing("only('tls')"); found != "" {
		t.Errorf("after the preview, the page no longer shows the section that was selected: %v", found)
	}

	// The fingerprint's Copy button, on the Overview, copies the whole value
	// and says so, or says it did not where the browser refuses.
	view("overview")
	origin := strings.TrimSuffix(server.URL, "/")
	if err := b.Call("Emulation.setFocusEmulationEnabled", map[string]any{"enabled": true}, nil); err != nil {
		t.Fatal(err)
	}
	for setting, want := range map[string]string{"granted": "Copied", "denied": "Not copied"} {
		for _, name := range []string{"clipboard-write", "clipboard-read"} {
			if err := b.Call("Browser.setPermission", map[string]any{"permission": map[string]any{"name": name}, "setting": setting, "origin": origin}, nil); err != nil {
				t.Fatal(err)
			}
		}
		b.Click(`[data-copy="fingerprint"]`)
		b.Wait("the Copy button to say "+want, `document.querySelector('[data-copy="fingerprint"] span').textContent === '`+want+`'`, 5*time.Second)
		if setting == "granted" && b.Do(`navigator.clipboard.readText()`) != "C5"+strings.Repeat(":C5", 31) {
			t.Errorf("the clipboard holds %v, want the whole fingerprint", b.Do(`navigator.clipboard.readText()`))
		}
		b.Wait("the Copy button to say Copy again", `document.querySelector('[data-copy="fingerprint"] span').textContent === 'Copy'`, 5*time.Second)
	}
}

// The Web Server page while a saved change is applied. Whatever the root job
// answers, the page keeps what is not saved: text typed since, also beside
// choices that the script disabled, a preview, and a refused form. Confirm is
// sent without leaving the page, which keeps that text as well; not on another
// page, where its answer would take the place of the text.
func TestWebServerPageShowsItsAnswerInABrowser(t *testing.T) {
	t.Parallel()
	f := setup(t)
	web := system.Defaults().Web
	web.Groups = []string{"x25519mlkem768"}
	session := f.signIn()
	server := httptest.NewTLSServer(f.handler)
	t.Cleanup(server.Close)
	b := browsertest.Start(t)
	b.Cookie("__Host-admin", session["__Host-admin"], server.URL)
	const patience = 5 * time.Second
	// waiting opens the page after a change, and types a hostname into it.
	waiting := func(name string) {
		t.Helper()
		if err := f.system.SaveWeb(web); err != nil {
			t.Fatal(err)
		}
		b.Open(server.URL + "/admin/web")
		b.Wait("the Web Server page, waiting for the root job", loaded+` && !!document.querySelector('#answer[data-live]')`, patience)
		b.Do(typed("textarea[name=names]", name) + `; window.kept = true`)
	}
	// status is the root job's answer to the change, and answered waits for it.
	status := func(problem string, pending *system.Pending) {
		f.rootStatus(system.Status{Problem: problem, Web: system.WebState{Active: &web, Pending: pending, Verified: &system.Verification{At: f.now, Checks: len(web.Groups)},
			Capabilities: system.Capabilities{Caddy: "v2.11.9", Go: "go1.27.5", Groups: system.Values(system.Groups), Suites: system.Values(system.Suites)}}})
	}
	answered := func(problem string, pending *system.Pending) {
		t.Helper()
		status(problem, pending)
		b.Wait("the root job's answer", `!document.querySelector('#answer[data-live]') && document.querySelector('#verified').textContent.includes('v2.11.9')`, patience)
	}
	holds := func(name, after string) {
		t.Helper()
		if names := b.Do(`document.querySelector('textarea[name=names]').value`); names != name || b.Do(`window.kept`) != true || b.Do(asksFirst) != true {
			t.Errorf("after %s, the hostnames typed are %q, on the same page: %v, asked about before it is left: %v; want %q, true and true", after, names, b.Do(`window.kept`), b.Do(asksFirst), name)
		}
	}

	// The root job has never reported, then answers with two things at once.
	waiting("typed.example.com")
	pending := &system.Pending{Serial: f.system.Request().Serial, Deadline: f.now.Add(3 * time.Minute)}
	answered("Failed to delete the expired logs.", pending)
	holds("typed.example.com", "an answer that asks for a confirmation and reports a problem")
	b.Click("form.notice button")
	b.Wait("the notice that the change was confirmed", `document.querySelector('.ok[role]').textContent.startsWith('Successfully confirmed')`, patience)
	if got := f.system.Request().Confirm; got != pending.Serial {
		t.Errorf("Confirm recorded the serial %d, want %d", got, pending.Serial)
	}
	holds("typed.example.com", "the confirmation")

	for button, name := range map[string]string{`button[name="preview"]`: "previewed.example.com", ".save .primary": "refused_name"} {
		waiting(name)
		b.Click(button)
		b.Wait("the service's answer to "+button, `!document.querySelector('[aria-busy]') && !!document.querySelector('.problem[role]:not(:empty), .ok[role]:not(:empty)')`, patience)
		answered("", nil)
		holds(name, "the root job's answer that followed "+button)
		b.Do(typed("textarea[name=names]", "saved.example.com"))
		b.Click(".save .primary")
		b.Wait("the notice that the settings were saved", `document.querySelector('.ok[role]').textContent.startsWith('Successfully saved')`, patience)
		if b.Do(asksFirst) != false {
			t.Errorf("after %s and then Save, the page asks before it is left", button)
		}
	}
	b.Click(`button[name="preview"]`)
	b.Wait("the preview of the saved settings", `document.querySelector('.ok[role]').textContent.startsWith('Successfully generated a preview')`, patience)
	if b.Do(asksFirst) != false {
		t.Error("after a preview of what is saved, the page asks before it is left")
	}

	// Nobody confirms: the box goes, and the card shows what is restored.
	waiting("typed.example.com")
	answered("", &system.Pending{Serial: f.system.Request().Serial, Deadline: f.now.Add(3 * time.Minute)})
	web = system.Defaults().Web
	status("Failed to keep the change.", nil)
	b.Wait("the restored settings", fmt.Sprintf(`!document.querySelector('form.notice, [data-live]') && document.querySelector('#active').textContent.includes('Preferred') &&
		document.querySelector('#verified').textContent.includes('%d handshakes')`, len(web.Groups)), patience)
	holds("typed.example.com", "the undoing of the change")

	status("", &system.Pending{Serial: f.system.Request().Serial, Deadline: f.now.Add(3 * time.Minute)})
	b.Open(server.URL + "/admin/updates")
	b.Wait("the Updates page, which asks for the confirmation", loaded+` && !!document.querySelector('form.notice')`, patience)
	b.Do(typed("select[name=delay]", "0"))
	if left := b.Do(`document.querySelector('form.notice').dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))`); left != true {
		t.Error("the script sends Confirm from the Updates page, whose unsaved schedule the answer replaces")
	}
	status("Failed to keep the change.", nil)
	b.Wait("the end of the change on the Updates page, beside the schedule that is not saved", `!document.querySelector('form.notice, [data-live]') &&
		document.querySelector('#answer').textContent.includes('Failed to keep the change.') && document.querySelector('select[name=delay]').value === '0'`, patience)
}

// The Let's Encrypt form while the ACME client is installed and runs its
// first test. What is typed meanwhile stays, also when somebody else saves
// the form, and the DNS providers with the fields of the chosen one, the
// progress and the result, the agreement, and what the client lacks appear
// in it and around it. Another change is shown as soon as it is
// made, not only after the test. A refused form beside it keeps what was
// typed as well.
func TestLetsEncryptFormShowsItsTestInABrowser(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	server := httptest.NewTLSServer(f.handler)
	t.Cleanup(server.Close)
	b := browsertest.Start(t)
	b.Cookie("__Host-admin", session["__Host-admin"], server.URL)
	const patience = 5 * time.Second
	open := func() {
		t.Helper()
		b.Open(server.URL + "/admin/certificate")
		b.Wait("the TLS Certificate page, waiting for the root job", loaded+` && !!document.querySelector('#answer[data-live]')`, patience)
		b.Do(typed("input[name=contact]", "new@example.com") + `; window.kept = true`)
	}
	served, err := certs.SelfSigned([]string{"kiosk.example.com"}, "", f.now)
	if err = errors.Join(err, f.system.SaveACME(system.ACME{Name: "kiosk.example.com", Contact: "old@example.com"}), f.system.TestACME()); err != nil {
		t.Fatal(err)
	}
	open()
	if waits := b.Do(`!!document.querySelector('#provider[data-live]') && !document.querySelector('.acme form [name^="var."], .acme form [name=preview], .acme form [name=terms]') &&
		document.querySelector('.acme form .actions button.primary').value === 'on' && document.querySelectorAll('.acme form .actions button').length === 2`); waits != true {
		t.Error("before the ACME client is installed, the part of the DNS provider is not followed, has a field or a preview, or the form's buttons are not Get certificate and a test")
	}
	f.rootLists(cloudflareLists, updateLists)
	f.rootStatus(system.Status{ACME: system.ACMEState{Running: true}})
	b.Wait("the ACME client to run, and its providers with the fields of the chosen one", `document.querySelector('#renewal dd:nth-of-type(2)').textContent === 'In progress' && !document.querySelector('#answer[data-live]') &&
		[...document.querySelectorAll('select[name=provider][data-now] option')].map((option) => option.value).join() === 'cloudflare,dnsupdate' && !document.querySelector('#provider[data-live]') &&
		document.querySelector('.acme form input[name="var.DNSUPDATE_NAMESERVER"]')?.type === 'password' && window.kept === true &&
		document.querySelector('#progress .steps').textContent.startsWith('Test: running for ')`, patience)

	if err := f.system.SaveWeb(system.Defaults().Web); err != nil {
		t.Fatal(err)
	}
	open()
	f.rootServes(served)
	f.rootStatus(system.Status{ACME: system.ACMEState{Running: true}})
	b.Wait("the certificate that is active now, while the ACME client runs", `!!document.querySelector('#renewal[data-live]') && document.querySelector('#served').textContent.includes('Self-signed')`, patience)

	// When the run ends, the whole page is current: a certificate that the
	// run brought shows as the active one without a reload.
	brought, err := certs.SelfSigned([]string{"brought.example.com"}, "", f.now)
	if err = errors.Join(err, f.system.SaveACME(system.ACME{Name: "kiosk.example.com", Contact: "other@example.com"})); err != nil {
		t.Fatal(err)
	}
	f.rootServes(brought)
	f.rootStatus(system.Status{ACME: system.ACMEState{Ready: "The credentials are missing.", Terms: "https://ca.example.net/terms.pdf",
		Tested: &system.ACMERun{At: f.now, Serial: f.system.Request().Serial, Steps: []system.Step{{Name: "Order", Problem: "refused"}}}}})
	b.Wait("the result of the test", `!document.querySelector('[data-live]') && window.kept === true && document.querySelector('.acme').textContent.includes('The credentials are missing.') &&
		document.querySelector('.acme form .steps')?.textContent === 'Order: refused' && !!document.querySelector('.acme form input[name=terms]') &&
		document.querySelector('#served').textContent.includes('brought.example.com') &&
		document.querySelector('.acme form input[name="var.DNSUPDATE_NAMESERVER"]')?.type === 'password' &&
		document.querySelector('.acme form .actions button.primary').value === 'on' && document.querySelectorAll('.acme form .actions button').length === 2`, patience)
	if contact, asks := b.Do(`document.querySelector('input[name=contact]').value`), b.Do(asksFirst); contact != "new@example.com" || asks != true {
		t.Errorf("the contact address typed during the test is now %q, asked about before the page is left: %v; want new@example.com and true", contact, asks)
	}

	// An agreement that is shown is not exchanged under the reader's tick.
	// reported is the record of the test that was asked for last, without
	// which the page waits for that test.
	reported := func() *system.ACMERun { return &system.ACMERun{At: f.now, Serial: f.system.Request().Serial} }
	if err := f.system.TestACME(); err != nil {
		t.Fatal(err)
	}
	open()
	b.Click("input[name=terms]")
	f.rootStatus(system.Status{ACME: system.ACMEState{Terms: "https://ca.example.net/terms-2.pdf", Tested: reported()}})
	b.Wait("the result of the next test", `!document.querySelector('[data-live]') && window.kept === true`, patience)
	if ticked := b.Do(`document.querySelector('input[name=terms]:checked')?.value`); ticked != "https://ca.example.net/terms.pdf" {
		t.Errorf("the agreement ticked before the CA named a newer one is now %v, want the one that was shown", ticked)
	}

	// A change that waits for its confirmation is followed to its end, also
	// while the ACME client runs.
	f.rootStatus(system.Status{ACME: system.ACMEState{Running: true}, Web: system.WebState{Pending: &system.Pending{Serial: 1, Deadline: f.now.Add(3 * time.Minute)}}})
	b.Open(server.URL + "/admin/certificate")
	b.Wait("the box that asks for the confirmation, while the ACME client runs", loaded+` && !!document.querySelector('form.notice') && !!document.querySelector('#renewal[data-live]')`, patience)
	f.rootStatus(system.Status{ACME: system.ACMEState{Running: true}, Problem: "Failed to keep the change."})
	b.Wait("the end of the change, while the ACME client still runs", `!document.querySelector('form.notice') && !!document.querySelector('#renewal[data-live]') &&
		document.querySelector('#answer').textContent.includes('Failed to keep the change.')`, patience)

	for _, way := range []string{".request", ".self"} {
		f.rootStatus(system.Status{ACME: system.ACMEState{Running: true}})
		b.Open(server.URL + "/admin/certificate")
		b.Wait("the TLS Certificate page, while the ACME client runs", loaded+` && !!document.querySelector('#renewal[data-live]')`, patience)
		b.Do(typed(way+" textarea", "refused_name"))
		b.Click(way + " form button")
		b.Wait("the refusal", `document.querySelector('.problem[role]').textContent.includes('refused_name')`, patience)
		f.rootStatus(system.Status{ACME: system.ACMEState{Tested: reported()}})
		b.Wait("the end of the run", `!document.querySelector('[data-live]')`, patience)
		if names, asks := b.Do(`document.querySelector('`+way+` textarea').value`), b.Do(asksFirst); names != "refused_name" || asks != true {
			t.Errorf("after the run, the refused form %s holds %q, asked about before the page is left: %v; want refused_name and true", way, names, asks)
		}
	}
}

// Choosing a DNS provider on the Let's Encrypt form shows its fields at once:
// the script asks for the preview that the Show fields button asks for
// without it. What was typed into the rest of the form stays, nothing is
// saved, and the form still holds unsaved input. Enter in a field saves and
// tests, as the form's own button does, although the button of the
// provider's part comes before it.
func TestLetsEncryptProviderShowsItsFieldsInABrowser(t *testing.T) {
	t.Parallel()
	browsertest.Each(t, providerFields)
}

func providerFields(t *testing.T, b *browsertest.Browser) {
	f := setup(t)
	session := f.signIn()
	f.rootLists(cloudflareLists, updateLists, bareLists)
	server := httptest.NewTLSServer(f.handler)
	t.Cleanup(server.Close)
	b.Cookie("__Host-admin", session["__Host-admin"], server.URL)
	const patience = 5 * time.Second
	shown := func(selector string) bool {
		return b.Do(`document.querySelector('`+selector+`').getClientRects().length > 0`) == true
	}
	said := func(words string) string {
		return `document.querySelector('body > .ok').textContent.startsWith('` + words + `') && !document.querySelector('form[aria-busy]')`
	}
	b.Open(server.URL + "/admin/certificate")
	b.Wait("the TLS Certificate page of a new installation", loaded+` && !!document.querySelector('select[name=provider][data-now]')`, patience)
	b.Click(`.tabs input[value="acme"]`)
	if !shown(`input[name="var.DNSUPDATE_NAMESERVER"]`) || !shown(`input[name="var.DNSUPDATE_TSIG_SECRET"]`) || shown("button[name=preview]") || shown(".acme form > button[hidden]") {
		t.Error("the form does not open on the default provider's fields, the additional ones too, or shows a button that is for a browser without the script, or the hidden one")
	}
	// Without the script, the button is what shows another provider's fields.
	b.Do(`document.documentElement.classList.remove('scripted')`)
	if !shown("button[name=preview]") || shown(".acme form > button[hidden]") {
		t.Error("without the script, the Show fields button is hidden, or the hidden button shows")
	}
	b.Do(`document.documentElement.classList.add('scripted')`)

	choose := func(code string) {
		t.Helper()
		b.Do(`(() => { const list = document.querySelector('select[name=provider]'); list.value = '` + code + `';
			for (const kind of ['input', 'change']) list.dispatchEvent(new Event(kind, { bubbles: true })); })()`)
	}
	b.Do(typed("input[name=name]", "typed.example.com") + `; ` + typed(`input[name="var.DNSUPDATE_NAMESERVER"]`, "192.0.2.53") + `; window.kept = true`)
	b.Click(`input[name="key"][value="rsa3072"]`)
	choose("cloudflare")
	b.Wait("the fields of the chosen provider", said("Successfully listed the fields of Cloudflare without saving the settings.")+` &&
		!!document.querySelector('input[name="var.CLOUDFLARE_DNS_API_TOKEN"]') && !document.querySelector('[name^="var.DNSUPDATE"]') && window.kept === true`, patience)
	form := `(() => { const form = document.querySelector('.acme form'); return [form.elements.name.value, form.querySelector('select').value, form.elements.key.value,
		form.elements['var.CLOUDFLARE_DNS_API_TOKEN'].value, form.querySelector('details').open, document.querySelector('.replace > .acme').getClientRects().length > 0].join(); })()`
	if got, asks := b.Do(form), b.Do(asksFirst); got != "typed.example.com,cloudflare,rsa3072,,false,true" || asks != true {
		t.Errorf("after another provider was chosen, the hostname, provider, key, token, unfolded and shown are %v, asked about before the page is left: %v; "+
			"want what was typed with the provider's empty fields, and true", got, asks)
	}
	if request, kept := f.system.Request(), f.system.Credentials(); request.Serial != 0 || kept.Provider != "" {
		t.Errorf("choosing a provider saved the request %d or credentials of %q, want nothing saved", request.Serial, kept.Provider)
	}
	// A provider chosen next is shown as well: the list is the page's new one.
	choose("bare")
	b.Wait("the note of a provider without fields", said("Successfully listed the fields of bare")+` && !document.querySelector('[name^="var."]') &&
		document.querySelector('select[name=provider]').value === 'bare' && document.querySelector('input[name=name]').value === 'typed.example.com'`, patience)
	choose("cloudflare")
	b.Wait("the fields of the provider chosen again", said("Successfully listed the fields of Cloudflare")+` && !!document.querySelector('input[name="var.CLOUDFLARE_EMAIL"]')`, patience)

	// Enter in a field is the form's own button, not the first one shown.
	b.Do(typed(`input[name="var.CLOUDFLARE_DNS_API_TOKEN"]`, "token-of-the-provider") + `; document.querySelector('input[name=name]').focus()`)
	b.Enter()
	b.Wait("the answer to Enter in the hostname field", said("Successfully saved the settings. A test order is placed"), patience)
	request, kept := f.system.Request(), f.system.Credentials()
	if a := request.ACME; a.Name != "typed.example.com" || a.Provider != "cloudflare" || a.Key != certs.KeyRSA || a.Test != request.Serial || a.On ||
		kept.Provider != "cloudflare" || kept.Values["CLOUDFLARE_DNS_API_TOKEN"] != "token-of-the-provider" {
		t.Errorf("Enter in the hostname field saved %+v with the credentials of %q, want the form saved and its test asked for", a, kept.Provider)
	}
	if asks, token := b.Do(asksFirst), b.Do(`document.querySelector('input[name="var.CLOUDFLARE_DNS_API_TOKEN"]').value`); asks != false || token != "" {
		t.Errorf("after the form was saved, the page asks before it is left: %v, and the token's field holds %q; want false and an empty field", asks, token)
	}
}

// The TLS Certificate page lists the active certificate and its renewal in
// the groups of one card, beside one another as far as the window holds
// them, the ways to replace it below. One way shows at a time, an import
// first; the DNS provider only for DNS-01. The fingerprint's lines are
// copied as one value.
func TestCertificatePageInABrowser(t *testing.T) {
	t.Parallel()
	f := setup(t)
	served, err := certs.SelfSigned([]string{"visitor.example.com", "192.0.2.10"}, "", f.now)
	if err != nil {
		t.Fatal(err)
	}
	f.rootAnswers("", served)
	session := f.signIn()
	server := httptest.NewTLSServer(f.handler)
	t.Cleanup(server.Close)
	b := browsertest.Start(t)
	b.Cookie("__Host-admin", session["__Host-admin"], server.URL)
	box := func(selector string) string {
		return fmt.Sprint(b.Do(`(() => { const r = document.querySelector('` + selector + `').getBoundingClientRect(); return [Math.round(r.left), Math.round(r.top), Math.round(r.bottom)].join(); })()`))
	}
	for width, columns := range map[int]int{1920: 3, 1366: 2, 768: 1} {
		b.Resize(width, 900)
		b.Open(server.URL + "/admin/certificate")
		b.Wait("the TLS Certificate page", `document.readyState === 'complete' && document.documentElement.classList.contains('scripted') && !!document.querySelector('main .card')`, 5*time.Second)
		layout := b.Do(`(() => {
			const [served, replace] = ['#served', '.replace'].map((s) => document.querySelector(s).getBoundingClientRect());
			const groups = [...document.querySelectorAll('#served .sheet > div')].map((group) => group.getBoundingClientRect());
			const fits = document.documentElement.scrollWidth <= document.documentElement.clientWidth;
			const inside = groups.every((group) => group.left >= served.left && group.right <= served.right);
			return [fits, new Set(groups.map((group) => Math.round(group.left))).size, inside, Math.abs(replace.left - served.left) <= 1 && replace.top > served.bottom].join();
		})()`)
		if want := fmt.Sprintf("true,%d,true,true", columns); layout != want {
			t.Errorf("at %d pixels wide: fits, columns of groups, groups inside the card, replace below are %v, want %s (card %s, renewal %s)", width, layout, want, box("#served"), box("#renewal"))
		}
	}

	shown := func(selector string) bool {
		return b.Do(`document.querySelector('`+selector+`').getClientRects().length > 0`) == true
	}
	panels := func() string {
		return fmt.Sprint(b.Do(`['acme', 'import', 'request', 'self'].filter((s) => document.querySelector('.replace > .' + s).getClientRects().length).join()`))
	}
	if got := panels(); got != "import" {
		t.Errorf("the page opens on %q, want only the import", got)
	}
	// The Source tabs are one row, as the Web Server page's.
	row := `(() => { const r = [...document.querySelectorAll('.replace > .tabs > label')].map((l) => l.getBoundingClientRect());
		return r.length === 4 && r.slice(1).every((b, i) => b.left >= r[i].right && Math.abs(b.top - r[i].top) <= 1); })()`
	if b.Do(row) != true {
		t.Error("the Source tabs are not four in one row")
	}
	b.Click(`.tabs input[value="self"]`)
	if got := panels(); got != "self" || !shown(`.self textarea[name="names"]`) {
		t.Errorf("choosing Self-signed shows %q, want only its form", got)
	}
	b.Click(`.tabs input[value="acme"]`)
	if got := panels(); got != "acme" || !shown(".provider") {
		t.Errorf("choosing Let's Encrypt shows %q, or no DNS provider under DNS-01", got)
	}
	b.Click(`input[name="method"][value="http"]`)
	if shown(".provider") {
		t.Error("the DNS provider shows under HTTP-01")
	}
	if got := b.Do(`document.querySelector('#fingerprint').textContent`); got != certs.Describe(served.Leaf, nil).Fingerprint {
		t.Errorf("the fingerprint's text is %v, want the whole fingerprint", got)
	}
}

// Each Users row's form sends only its own fields: in the full list, in a
// search, after a save that failed to arrive, and after a reload, at which
// Firefox restores the boxes of a page that it may store. A ticked box changes
// only its row and keeps the focus through the in-place update. Five seconds
// per step is enough in parallel.
func TestUsersRowsSendTheirOwnFieldsInABrowser(t *testing.T) {
	t.Parallel()
	browsertest.Each(t, usersRows)
}

func usersRows(t *testing.T, b *browsertest.Browser) {
	f := setup(t)
	session := f.signIn()
	_, hosts := crowd(f)
	service := &unsteady{Handler: f.handler}
	server := httptest.NewTLSServer(service)
	t.Cleanup(server.Close)
	t.Cleanup(server.CloseClientConnections) // Close would wait for an answer that a failed test still holds
	b.Cookie("__Host-admin", session["__Host-admin"], server.URL)
	const patience = 5 * time.Second
	// sent lists each row's form fields, sorted, one row per line.
	sent := `[...document.querySelectorAll('form[data-now]')].map((form) =>
		[...new FormData(form)].map(([name, value]) => name + '=' + value).sort().join('&')).join('\n')`
	// stored is what sent must be for the shown Hosts; a directory account's
	// Role box sends nothing.
	stored := func(shown []store.User) string {
		t.Helper()
		var rows []string
		for _, host := range shown {
			u, err := f.store.User(t.Context(), host.ID)
			if err != nil {
				t.Fatal(err)
			}
			fields := []string{"action=edit", "host=1"}
			for _, site := range u.Sites {
				fields = append(fields, "site="+site)
			}
			slices.Sort(fields)
			rows = append(rows, strings.Join(fields, "&"))
		}
		return strings.Join(rows, "\n")
	}
	check := func(when string, shown []store.User) {
		t.Helper()
		if got, want := b.Do(sent), stored(shown); got != want {
			t.Errorf("%s, the rows' forms send fields that differ from the stored accounts:\n%v\nwant:\n%s", when, got, want)
		}
	}
	b.Open(server.URL + "/admin/users?q=host")
	b.Wait("the Users page with a full page of Hosts", loaded+` && document.querySelectorAll('form[data-now]').length === 100`, patience)
	b.Do(`window.kept = true`)
	check("on the loaded page", hosts)
	if shown := b.Do(`getComputedStyle(document.querySelector('.pick')).display`); shown == "none" {
		t.Error("the button that opens a row's sites is hidden although JavaScript runs")
	}

	// tick toggles a row's first unticked (or ticked) box with the focus on
	// it, and waits for the notice.
	tick := func(host store.User, checked bool) {
		t.Helper()
		id := strconv.FormatInt(host.ID, 10)
		state := ":not(:checked)"
		if checked {
			state = ":checked"
		}
		b.Click(`[popovertarget="sites-` + id + `"]`)
		b.Do(`(() => { window.box = document.querySelector('#sites-` + id + ` input` + state + `'); window.box.focus(); window.box.click(); })()`)
		b.Wait("the notice that the sites of "+host.Name+" were saved", `document.querySelector('body > .ok')?.textContent === 'Successfully saved the sites of `+host.Name+`.' && !document.querySelector('form[aria-busy]')`, patience)
		if still := b.Do(`document.activeElement === window.box && window.box.isConnected && document.querySelector('#sites-` + id + `').matches(':popover-open') && window.kept === true`); still != true {
			t.Errorf("after the sites of %s were saved, the ticked box lost the focus, the list closed, or the page was reloaded", host.Name)
		}
	}
	tick(hosts[50], false)
	check("after a box of one row was ticked", hosts)

	// A click on the words of the last site that shows whole leaves the list
	// where it is. Under the second click of a double click would otherwise be
	// the next site, and saved at once.
	b.Do(counts)
	var x, y float64
	if _, err := fmt.Sscan(fmt.Sprint(b.Do(`(() => {
		window.list = document.querySelector(':popover-open');
		list.scrollTop = 50;
		const words = [...list.children].findLast((label) => label.getBoundingClientRect().bottom <= list.getBoundingClientRect().bottom);
		window.box = words.firstChild;
		window.was = box.checked;
		const { left, right, top, bottom } = words.getBoundingClientRect();
		return (left + right) / 2 + ' ' + (top + bottom) / 2;
	})()`)), &x, &y); err != nil {
		t.Fatal(err)
	}
	b.Press(x, y)
	b.Wait("the answer to a click on a site's words", `window.answers === 1 && !document.querySelector('form[aria-busy]')`, patience)
	if moved := b.Do(`box.checked === was ? 'nothing was ticked' : list.scrollTop === 50 ? '' : 'the list moved from 50 to ' + list.scrollTop`); moved != "" {
		t.Errorf("after a click on a site's words: %v", moved)
	}
	check("after a click on a site's words", hosts)

	// Two rows changed at once, the answer to the first being late: the page
	// ends with both, and asks before it is left while the second one waits.
	b.Do(`window.answers = 0`)
	first := service.hold(http.MethodPost)
	for _, host := range hosts[30:32] {
		b.Do(`(() => { window.box = document.querySelector('#sites-` + strconv.FormatInt(host.ID, 10) + ` input:not(:checked)'); window.box.click(); })()`)
	}
	first.wait(t)
	if asks := b.Do(asksFirst); asks != true {
		t.Error("the page can be left without a question while a change waits for the answer to the one before it")
	}
	close(first.pass)
	b.Wait("the answers to two rows changed at once", `window.answers === 2 && !document.querySelector('form[aria-busy]')`, patience)
	check("after two rows were changed at once", hosts)
	if still := b.Do(`window.box.isConnected && window.kept === true`); still != true {
		t.Error("the answer to one row's change replaced the row whose change was still waiting, or the page was reloaded")
	}
	if asks := b.Do(asksFirst); asks != false {
		t.Error("the page asks before it is left although every change has been answered")
	}

	// A search lists one row, whose form posts to the search's URL.
	b.Open(server.URL + "/admin/users?q=Number007")
	b.Wait("the search for one Host", loaded+` && document.querySelectorAll('form[data-now]').length === 1`, patience)
	b.Do(`window.kept = true`)
	tick(hosts[7], true)
	if where := b.Do(`location.search`); where != "?q=Number007" {
		t.Errorf("after a save in a search, the page is at %v, want ?q=Number007", where)
	}
	check("after a box was unticked in a search", hosts[7:8])

	// A save that fails to arrive reloads the page with the stored sites.
	b.Open(server.URL + "/admin/users?q=host")
	b.Wait("the Users page again", loaded+` && document.querySelectorAll('form[data-now]').length === 100`, patience)
	b.Do(`window.kept = true`)
	service.down.Store(true)
	id := strconv.FormatInt(hosts[20].ID, 10)
	b.Click(`[popovertarget="sites-` + id + `"]`)
	b.Click(`#sites-` + id + ` input:not(:checked)`)
	b.Wait("the page loaded again after a save that did not reach the service", loaded+` && window.kept !== true && document.querySelectorAll('form[data-now]').length === 100`, patience)
	check("after a save that did not reach the service", hosts)
}

// While a POST waits for its answer, an open question stays as it is, the
// page asks before it is left with another change still unsent, a link leads
// where it says even in a browser that ends the POST, and Sign out does not
// wait. After it, an older refresh changes nothing.
func TestUnansweredPostInABrowser(t *testing.T) {
	t.Parallel()
	browsertest.Each(t, unansweredPost)
}

func unansweredPost(t *testing.T, b *browsertest.Browser) {
	f := setup(t)
	session := f.signIn()
	for _, name := range []string{"Ada Lovelace", "Grace Hopper", "Mary Shelley"} {
		if _, err := f.store.Expect(t.Context(), store.Expected{Site: "NYC", Day: f.day(0), Name: name, Host: "Sam Host", Purpose: "Meeting", EnteredBy: "admin@example.com"}, f.now); err != nil {
			t.Fatal(err)
		}
	}
	service := &unsteady{Handler: f.handler}
	server := httptest.NewTLSServer(service)
	t.Cleanup(server.Close)
	t.Cleanup(server.CloseClientConnections) // as in usersRows
	b.Cookie("__Host-admin", session["__Host-admin"], server.URL)
	const patience = 5 * time.Second

	// The list of kiosks refreshes until the new one is enrolled, and is then
	// replaced with the whole page: not under a question.
	revoke := `form[action$="/revoke"] button`
	question := `document.querySelector('dialog').open && document.querySelector('dialog p').textContent.startsWith('Revoke kiosk') && document.querySelector('dialog .danger').textContent === 'Revoke'`
	register := func(label string) {
		t.Helper()
		b.Do(`(() => { const form = document.querySelector('form[action="/admin/kiosks"]'); form.elements.label.value = '` + label + `'; form.requestSubmit(); })()`)
	}
	b.Open(server.URL + "/admin/kiosks")
	b.Wait("the kiosk list with a Revoke button", loaded+` && !!document.querySelector('`+revoke+`')`, patience)
	b.Do(`window.kept = true`)
	b.Do(counts)
	register("Side door")
	b.Wait("the one-time code", `!!document.querySelector('code.big')`, patience)
	b.Click(revoke)
	if _, err := f.store.Enroll(t.Context(), b.Text("code.big"), nil, f.now); err != nil {
		t.Fatal(err)
	}
	b.Do(`window.answers = 0`)
	b.Wait("two more looks at the kiosk list", `window.answers >= 2`, patience)
	if b.Do(question+` && !!document.querySelector('code.big')`) != true {
		t.Error("a refresh changed the page under an open question")
	}
	b.Click(`dialog button[value=""]`)
	b.Wait("the kiosk list to show the tablet as enrolled", `window.kept === true && !document.querySelector('code.big')`, patience)

	// An answer that adds a row to the list leaves the question alone too,
	// and its Revoke still reaches the kiosk's form.
	b.Do(`window.answers = 0`)
	added := service.hold(http.MethodPost)
	register("Back door")
	added.wait(t)
	b.Click(revoke)
	close(added.pass)
	b.Wait("the answer about the new kiosk", `window.answers === 1`, patience)
	if b.Do(question+` && !document.querySelector('#kiosks').innerText.includes('Back door')`) != true {
		t.Error("an answer changed the page under an open question")
	}
	b.Click(`dialog button[value=yes]`)
	b.Wait("the new kiosk and the revoked one", `window.kept === true && ['Back door', 'Revoked'].every((text) => document.querySelector('#kiosks').innerText.includes(text))`, patience)

	// A refresh from before a change that arrives after its answer does not
	// take the change off the page again. No later refresh is made, which
	// would put it back.
	late := service.hold(http.MethodGet)
	late.wait(t)
	b.Do(`(() => { const real = window.setTimeout; window.setTimeout = (fn, ms) => ms ? 0 : real(fn); window.answers = 0; })()`)
	register("Dock door")
	third := `document.querySelector('#kiosks').innerText.includes('Dock door')`
	b.Wait("the answer about the third kiosk", `window.answers === 1 && `+third, patience)
	close(late.pass)
	b.Wait("the late refresh", `window.answers === 2`, patience)
	if b.Do(third) != true {
		t.Error("a refresh that arrived late took the new kiosk off the page")
	}

	// Three guests removed at once. The answer to the first replaces the
	// other two rows, and the third removal still waits.
	rows := func(n int) string {
		return loaded + ` && document.querySelectorAll('form[action$="/remove"]').length === ` + strconv.Itoa(n)
	}
	b.Open(server.URL + "/admin/expected")
	b.Wait("three expected guests", rows(3), patience)
	first := service.hold(http.MethodPost)
	b.Do(`document.querySelectorAll('form[action$="/remove"] button').forEach((button) => button.click())`)
	first.wait(t)
	second := service.hold(http.MethodPost)
	close(first.pass)
	b.Wait("two expected guests", rows(2), patience)
	second.wait(t)
	if asks := b.Do(asksFirst); asks != true {
		t.Error("the page can be left without a question while the third removal waits")
	}
	close(second.pass)
	b.Wait("no expected guests", rows(0), patience)
	if asks := b.Do(asksFirst); asks != false {
		t.Error("the page asks before it is left although every removal has been answered")
	}

	// Firefox ends a POST once a link is followed. Its lost answer must not
	// reload the page at once, in the link's place. The page's timers stand
	// still, so that a slow machine cannot have it reload in time either.
	b.Open(server.URL + "/admin/database")
	b.Wait("the Database page", loaded+` && !!document.querySelector('button[value=checkpoint]')`, patience)
	b.Do(`window.setTimeout = () => 0`)
	service.down.Store(true)
	lost := service.hold(http.MethodPost)
	b.Click(`button[value=checkpoint]`)
	lost.wait(t)
	next := service.hold(http.MethodGet)
	b.Click(`nav a[href="/admin/backup"]`)
	next.wait(t)
	close(lost.pass)
	time.Sleep(200 * time.Millisecond)
	close(next.pass)
	b.Wait("the page that the link leads to", loaded+` && location.pathname === '/admin/backup'`, patience)

	// Sign out does not wait, and no late answer brings a staff page back.
	b.Open(server.URL + "/admin/database")
	b.Wait("the Database page again", loaded+` && !!document.querySelector('button[value=checkpoint]')`, patience)
	b.Do(`window.kept = true`)
	checkpoint := service.hold(http.MethodPost)
	b.Click(`button[value=checkpoint]`)
	checkpoint.wait(t)
	b.Click(`.me button`)
	b.Wait("the sign-in page before the answer to Checkpoint", loaded+` && location.pathname === '/admin/login' && window.kept !== true`, patience)
	if _, err := f.store.Session(t.Context(), session["__Host-admin"], f.now); err == nil {
		t.Error("the session is still valid after Sign out")
	}
	close(checkpoint.pass)
}

// A form whose answer is awaited takes no second click, and shows it: also
// the Web Server page's, whose Save bar stands outside the form, beside its
// cards. And a field that its choice hides never keeps a form from being
// sent: the browser would refuse without naming a field that is out of view,
// so the server judges the Backups and Notifications forms and its notice
// names the field.
func TestFormsShowTheirWaitAndAreSentWithHiddenFieldsInABrowser(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	defaults := system.Defaults().Web
	f.rootStatus(system.Status{Web: system.WebState{Active: &defaults}})
	service := &unsteady{Handler: f.handler}
	server := httptest.NewTLSServer(service)
	t.Cleanup(server.Close)
	t.Cleanup(server.CloseClientConnections)
	b := browsertest.Start(t)
	b.Cookie("__Host-admin", session["__Host-admin"], server.URL)
	const patience = 5 * time.Second

	b.Open(server.URL + "/admin/web")
	b.Wait("the Web Server page", loaded, patience)
	sent := service.hold(http.MethodPost)
	b.Click(`button[name="preview"]`)
	sent.wait(t)
	const inert = `[...document.querySelectorAll('.web > .save button')].map((button) => getComputedStyle(button).pointerEvents + ' ' + getComputedStyle(button).opacity).join(', ')`
	if got := b.Do(inert); got != "none 0.45, none 0.45, none 0.45" {
		t.Errorf("while the Web Server form waits for its answer, the buttons of its Save bar have pointer-events and opacity %v; want none and 0.45 for each of the three", got)
	}
	close(sent.pass)
	b.Wait("the answer to the preview", `!document.querySelector('[aria-busy]') && !!document.querySelector('.ok[role]:not(:empty)')`, patience)
	if got := b.Do(inert); got != "auto 1, auto 1, auto 1" {
		t.Errorf("after the answer, the buttons of the Save bar have pointer-events and opacity %v; want auto and 1", got)
	}

	// Daily, the time cleared, then Disabled: the field is out of view.
	b.Open(server.URL + "/admin/backup")
	b.Wait("the Backups page", loaded, patience)
	b.Click(`input[name="schedule"][value="daily"]`)
	b.Do(typed(`input[name="time"]`, ""))
	b.Click(`input[name="schedule"][value="off"]`)
	if hidden := b.Do(`getComputedStyle(document.querySelector('.daily')).display`); hidden != "none" {
		t.Fatalf("the time's field shows while the schedule is Disabled: display %v", hidden)
	}
	b.Click(`form[action="/admin/backup"] .save button`)
	b.Wait("the server's notice about the time", `document.querySelector('.problem[role]')?.textContent.includes('Time must be in HH:MM format')`, patience)

	// A mistyped address, then Disabled.
	b.Open(server.URL + "/admin/notifications")
	b.Wait("the Notifications page", loaded, patience)
	b.Do(`(() => { const way = document.querySelector('select[name="way"]'); way.value = 'smtp'; way.dispatchEvent(new Event('change', { bubbles: true })); })()`)
	b.Do(typed(`input[name="alerts"]`, "not an address"))
	b.Do(`(() => { const way = document.querySelector('select[name="way"]'); way.value = ''; way.dispatchEvent(new Event('change', { bubbles: true })); })()`)
	b.Click(`form[action="/admin/notifications"] .save button`)
	b.Wait("the server's notice about the address", `!!document.querySelector('.problem[role]:not(:empty), .ok[role]:not(:empty)')`, patience)
	if said := b.Text(".problem[role]"); !strings.Contains(said, "Alert email address") {
		t.Errorf("Save with a mistyped address in a hidden field answers %q; want the server's notice that names the alert email address", said)
	}
}

// The card of a pending CSR goes with the answer that renews the whole page,
// once its certificate is in force or the CSR is discarded elsewhere. A form
// of the page that holds typed input stays as it is then, and so does the
// tab that shows it.
func TestCertificatePageKeepsTypedInputWhenTheCSRGoesInABrowser(t *testing.T) {
	t.Parallel()
	f := setup(t)
	served, err := certs.SelfSigned([]string{"visitor.example.com"}, "", f.now)
	if err != nil {
		t.Fatal(err)
	}
	f.rootAnswers("", served)
	key, request, err := certs.Request([]string{"visitor.example.com"}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	web := system.Defaults().Web
	web.Groups = []string{"x25519mlkem768"}
	// A change waits for the root job, so the page follows its answer.
	if err := errors.Join(f.system.SetPending(key, request), f.system.SaveWeb(web)); err != nil {
		t.Fatal(err)
	}
	session := f.signIn()
	server := httptest.NewTLSServer(f.handler)
	t.Cleanup(server.Close)
	b := browsertest.Start(t)
	b.Cookie("__Host-admin", session["__Host-admin"], server.URL)
	const patience = 5 * time.Second
	b.Open(server.URL + "/admin/certificate")
	b.Wait("the TLS Certificate page with the CSR's card, waiting for the root job", loaded+` && !!document.querySelector('#request') && !!document.querySelector('#answer[data-live]')`, patience)
	b.Click(`.tabs input[value="self"]`)
	b.Do(typed(`.self textarea[name="names"]`, "typed.example.com") + `; window.kept = true`)
	if err := f.system.DropPending(); err != nil {
		t.Fatal(err)
	}
	f.rootAnswers("", served)
	b.Wait("the root job's answer, without the CSR's card", `!document.querySelector('#answer[data-live]') && !document.querySelector('#request')`, patience)
	names := b.Do(`document.querySelector('.self textarea[name="names"]').value`)
	if tab := b.Do(`document.querySelector('.tabs input:checked').value`); names != "typed.example.com" || tab != "self" || b.Do(`window.kept`) != true {
		t.Errorf("after the CSR's card went, the self-signed form holds %q under the tab %v, on the same page: %v; want what was typed, under its own tab", names, tab, b.Do(`window.kept`))
	}
}

// The script's part in a row of tabs and in the confirmation of a change.
// The address names the selected tab, so a reload opens on it and a link
// leads to it. A tab is marked while its part of the page holds unsaved
// input, through a preview, another form's answer and a refusal, until its
// form is saved. The confirmation counts down the time left.
func TestTabsAndTheTimeLeftInABrowser(t *testing.T) {
	t.Parallel()
	browsertest.Each(t, tabsAndTimeLeft)
}

func tabsAndTimeLeft(t *testing.T, b *browsertest.Browser) {
	f := setup(t)
	web := system.Defaults().Web
	status := func(pending *system.Pending) {
		f.rootStatus(system.Status{Web: system.WebState{Active: &web, Pending: pending, Verified: &system.Verification{At: f.now, Checks: len(web.Groups)},
			Capabilities: system.Capabilities{Caddy: "v2.11.9", Go: "go1.27.5", Groups: system.Values(system.Groups), Suites: system.Values(system.Suites)}}})
	}
	status(nil)
	session := f.signIn()
	server := httptest.NewTLSServer(f.handler)
	t.Cleanup(server.Close)
	b.Cookie("__Host-admin", session["__Host-admin"], server.URL)
	const patience = 5 * time.Second
	open := func(address string) {
		t.Helper()
		b.Open(server.URL + address)
		b.Wait("the page "+address, loaded+` && !!document.querySelector('[data-tabs]')`, patience)
	}
	selected := func() string {
		return fmt.Sprint(b.Do(`document.querySelector('[data-tabs] input:checked').value + ' ' + location.hash`))
	}
	shown := func(selector string) bool {
		return b.Do(`document.querySelector('`+selector+`').getClientRects().length > 0`) == true
	}

	// A page opens on the tab that the server chose, and names none.
	open("/admin/web")
	if got := selected(); got != "overview " {
		t.Errorf("the Web Server page opens on the tab and fragment %q, want overview and none", got)
	}
	b.Click(`input[name="view"][value="tls"]`)
	if got := selected(); got != "tls #view=tls" || !shown(".panel.tls") {
		t.Errorf("after TLS was selected, the tab and fragment are %q, want tls and #view=tls, with its section in view", got)
	}
	b.Do(`window.kept = true; location.reload()`)
	b.Wait("the page loaded again", `window.kept !== true && `+loaded+` && !!document.querySelector('[data-tabs]')`, patience)
	if got := selected(); got != "tls #view=tls" || !shown(".panel.tls") {
		t.Errorf("after a reload, the tab and fragment are %q, want tls and #view=tls, with its section in view", got)
	}
	// A link on the page leads to a tab, and a fragment that names none
	// changes nothing.
	b.Do(`location.hash = '#view=http'`)
	b.Wait("the tab that the fragment names", `document.querySelector('[data-tabs] input:checked').value === 'http'`, patience)
	for _, fragment := range []string{"#main", "#view=none", "#source=acme", "#view=http&x"} {
		b.Do(`window.moved = false; addEventListener('hashchange', () => setTimeout(() => (window.moved = true)), { once: true }); location.hash = '` + fragment + `'`)
		b.Wait("the fragment "+fragment, `window.moved`, patience)
		if got := selected(); got != "http "+fragment {
			t.Errorf("with the fragment %s, which names no tab of the page, the tab and fragment are %q, want http still", fragment, got)
		}
	}
	open("/admin/certificate#source=self")
	if got := selected(); got != "self #source=self" || !shown(".replace > .self") || shown(".replace > .import") {
		t.Errorf("a link to the Self-signed tab opens on the tab and fragment %q, want self, with its form alone in view", got)
	}

	// The tabs that carry the mark, by their values.
	marked := func() string {
		return fmt.Sprint(b.Do(`[...document.querySelectorAll('[data-tabs] label')].filter((tab) => getComputedStyle(tab, '::after').content !== 'none')
			.map((tab) => tab.querySelector('input').value).join()`))
	}
	said := func(what, starts string) {
		t.Helper()
		b.Wait(what, `!document.querySelector('[aria-busy]') && document.querySelector('.problem[role], .ok[role]:not(:empty)') !== null &&
			[...document.querySelectorAll('.problem[role], .ok[role]')].some((notice) => notice.textContent.startsWith('`+starts+`'))`, patience)
	}
	b.Do(typed(".request textarea[name=names]", "typed.example.com"))
	if got := marked(); got != "request" {
		t.Errorf("after input for a signing request, the marked tabs are %q, want request alone", got)
	}
	open("/admin/web#view=hosts")
	if got := marked(); got != "" {
		t.Errorf("a page without input marks the tabs %q, want none", got)
	}
	b.Do(typed("textarea[name=names]", "typed.example.com"))
	b.Click(`input[name="view"][value="tls"]`)
	b.Click(`input[name="group"][value="secp384r1"]`)
	if got := marked(); got != "hosts,tls" {
		t.Errorf("after input on two tabs, the marked tabs are %q, want hosts and tls", got)
	}
	heights := fmt.Sprint(b.Do(`['hosts', 'http'].map((tab) => Math.round(document.querySelector('[data-tabs] label:has([value="' + tab + '"])').getBoundingClientRect().height)).join(' ')`))
	if with, without, _ := strings.Cut(heights, " "); with != without {
		t.Errorf("a marked tab is %s pixels high and one without a mark %s, want the mark on the line of the tab's name", with, without)
	}
	b.Click(`button[name="preview"]`)
	said("the preview", "Successfully generated a preview")
	if got := marked(); got != "hosts,tls" || b.Do(asksFirst) != true {
		t.Errorf("after a preview, the marked tabs are %q and the page asks before it is left: %v; want hosts and tls, and true", got, b.Do(asksFirst))
	}
	b.Click(`#verified button[value="verify"]`)
	said("the answer to Verify now", "Successfully")
	if got := marked(); got != "hosts,tls" {
		t.Errorf("after the answer to another form, the marked tabs are %q, want hosts and tls", got)
	}
	b.Do(typed("textarea[name=names]", "refused_name"))
	b.Click(".save .primary")
	said("the refusal", "Hostnames")
	if got := marked(); got != "hosts,tls" || b.Do(asksFirst) != true {
		t.Errorf("after a refused form, the marked tabs are %q and the page asks before it is left: %v; want hosts and tls, and true", got, b.Do(asksFirst))
	}
	b.Do(typed("textarea[name=names]", "saved.example.com"))
	b.Click(".save .primary")
	said("the saved settings", "Successfully saved")
	if got := marked(); got != "" || b.Do(asksFirst) != false || selected() != "tls #view=tls" {
		t.Errorf("after the form was saved, the marked tabs are %q, the page asks before it is left: %v, and the tab and fragment are %q; want none, false, and tls still", got, b.Do(asksFirst), selected())
	}

	// The confirmation counts the three minutes down, in a timer, which a
	// screen reader does not read out at every second.
	status(&system.Pending{Serial: f.system.Request().Serial, Deadline: f.now.Add(3 * time.Minute)})
	b.Resize(1366, 900)
	open("/admin/web")
	left := `document.querySelector('form.notice [role="timer"]').textContent`
	b.Wait("the time left", `/^within (3:00|2:5\d)$/.test(`+left+`)`, patience)
	first := b.Do(left)
	b.Wait("less time left", `/^within 2:5\d$/.test(`+left+`) && `+left+` !== '`+fmt.Sprint(first)+`'`, patience)
	if text := b.Text("form.notice"); !strings.Contains(text, "Select Confirm within 2:5") || !strings.Contains(text, ", or the previous settings are restored.") {
		t.Errorf("the confirmation reads %q, want the time left in its sentence", text)
	}
	// The sentence is one line beside its button in a laptop's window.
	if lines := b.Do(`(() => { const sentence = document.querySelector('form.notice > span');
		return Math.round(sentence.getBoundingClientRect().height / parseFloat(getComputedStyle(sentence).lineHeight)); })()`); lines != float64(1) {
		t.Errorf("the confirmation's sentence takes %v lines in a window 1,366 pixels wide, want 1", lines)
	}
}

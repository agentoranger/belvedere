//go:build browser

package admin

// The staff pages in a real browser. Every page works fully without
// JavaScript, as the handler tests prove. Only a browser runs the
// JavaScript, so this test proves what it adds: the console that follows an
// update run, the list that refreshes itself, the confirmation before an
// irreversible button, the warning before leaving a changed form, the Copy
// button, the response to a POST applied in place, and the Users list, whose
// rows are saved as they change.
//
//	go test -tags browser -run InABrowser ./internal/admin

import (
	"errors"
	"fmt"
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

	"github.com/agentoranger/belvedere/internal/browsertest"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/system"
)

// The page's timers are shortened, and the shortest still leave the test
// time to act within them while the package's other tests use every core,
// so it runs beside them.
func TestStaffPagesInABrowser(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	// looks counts the requests that the browser marks as script requests.
	// These requests do not extend the session.
	var looks atomic.Int64
	// down makes the next POST get the answer that the web server gives
	// while the service is not running.
	var down atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Sec-Fetch-Dest") == "empty" {
			looks.Add(1)
		}
		if r.Method == http.MethodPost && down.CompareAndSwap(true, false) {
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
			return
		}
		f.handler.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	b := browsertest.Start(t)
	b.Cookie("__Host-admin", session["__Host-admin"], server.URL)
	const patience = 5 * time.Second
	loaded := `document.readyState === 'complete' && document.documentElement.classList.contains('scripted')`

	// The console. A requested run appears on the page at once, and its
	// output arrives without a page reload.
	if err := f.system.UpdateNow(); err != nil {
		t.Fatal(err)
	}
	b.Open(server.URL + "/admin/updates")
	b.Wait("the Updates page to show the requested update run", loaded+` && document.querySelector('#output')?.textContent === 'Update requested. Starting.'`, patience)
	b.Do(`window.kept = true`)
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
	// The run writes its output before the root job's status reports that
	// the run started, so the page never sees a moment without either.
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
	// When the run ends, the whole page is refreshed in place and stops
	// polling.
	output(260, "12:03:10 Update completed\n")
	b.Wait("the page to show the completed update run and stop polling", loaded+` && window.kept === true && !document.querySelector('[data-live]') && !document.querySelector('button[disabled]') && `+ends("Update completed"), patience)
	asked := looks.Load()
	time.Sleep(500 * time.Millisecond)
	if looks.Load() != asked {
		t.Error("the page still polls the server after the update run ended")
	}

	// Copy puts the console text on the clipboard, and the button shows
	// Copied for a moment.
	if shown := b.Do(`getComputedStyle(document.querySelector('[data-copy=output]')).display`); shown == "none" {
		t.Error("the Copy button is hidden although JavaScript runs")
	}
	b.Do(`Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: async (text) => { window.copied = text; } } })`)
	b.Click(`[data-copy=output]`)
	b.Wait("the console text on the clipboard and the button label Copied", `window.copied === document.querySelector('#output').textContent && document.querySelector('[data-copy=output] span').textContent === 'Copied'`, patience)
	b.Wait("the button label to return to Copy", `document.querySelector('[data-copy=output] span').textContent === 'Copy'`, patience)

	// An irreversible button asks for confirmation first, and Cancel has
	// the keyboard focus.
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

	// The kiosk list refreshes itself until the tablet enters its one-time
	// code. Then the full page is shown again, without the code.
	b.Do(`(() => { const form = document.querySelector('form[action="/admin/kiosks"]'); form.elements.label.value = 'Side door'; form.requestSubmit(); })()`)
	b.Wait("the one-time code and the self-refreshing kiosk list", loaded+` && !!document.querySelector('code.big') && document.querySelector('#kiosks').dataset.live === '5'`, patience)
	if _, err := f.store.Enroll(t.Context(), b.Text("code.big"), nil, f.now); err != nil {
		t.Fatal(err)
	}
	b.Wait("the kiosk list to show the tablet as Enrolled, without the one-time code", loaded+` && !document.querySelector('code.big') && !document.querySelector('[data-live]') && document.querySelector('#kiosks').innerText.includes('Enrolled')`, patience)
	if kept := b.Do(`window.kept === true`); kept != true {
		t.Error("the page was reloaded for a POST or for a poll")
	}

	// Leaving a changed form asks for confirmation. Leaving a saved form
	// does not.
	leaving := `(() => { const event = new Event('beforeunload', { cancelable: true }); dispatchEvent(event); return event.defaultPrevented; })()`
	b.Open(server.URL + "/admin/settings")
	b.Wait("the Settings page with its guarded form", loaded+` && !!document.querySelector('form[data-guard]')`, patience)
	if asks := b.Do(leaving); asks != false {
		t.Error("leaving an unchanged form asks for confirmation")
	}
	b.Do(`(() => { const field = document.querySelector('input[name=organization]'); field.value = 'Example Works'; field.dispatchEvent(new Event('input', { bubbles: true })); })()`)
	if asks := b.Do(leaving); asks != true {
		t.Error("leaving a changed form does not ask for confirmation")
	}
	b.Do(`document.querySelector('form[data-guard]').requestSubmit()`)
	b.Wait("the notice Successfully saved the settings.", loaded+` && document.body.innerText.includes('Successfully saved the settings.')`, patience)
	// The layout shows the result as a notice fixed over the corner of the
	// window, for 15 seconds.
	if said := b.Do(`(() => { const s = getComputedStyle(document.querySelector('body > .ok')); return s.position + ' ' + s.animationName + ' ' + s.animationDelay; })()`); said != "fixed said 15s" {
		t.Errorf("the notice of a saved form has the position, animation name and animation delay %v, want \"fixed said 15s\"", said)
	}
	if asks := b.Do(leaving); asks != false {
		t.Error("leaving a saved form asks for confirmation")
	}
	if f.settings.Get().Organization != "Example Works" {
		t.Errorf("the saved organization is %q, want \"Example Works\"", f.settings.Get().Organization)
	}

	typed := func(field, text string) string {
		return `(() => { const field = document.querySelector('` + field + `'); field.value = '` + text + `'; field.dispatchEvent(new Event('input', { bubbles: true })); })()`
	}

	// The Users list. A Host's sites and role are saved as they change, and
	// the site list stays open while its check boxes are ticked. The table
	// fits the window, so no action is off the screen. The Edit panel saves
	// an email address with its own button and also stays open.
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
	if shown := b.Do(`getComputedStyle(document.querySelector('#edit-` + id + ` > button:not([type=button])')).display`); shown != "none" {
		t.Errorf("the Save button of the row has the display value %v although JavaScript runs, want none", shown)
	}
	b.Click(`[popovertarget="sites-` + id + `"]`)
	b.Click(`#sites-` + id + ` input[value=STL]`)
	b.Wait("the notice that the Host's sites were saved, with the site list still open", said("Successfully saved the sites of The jo.")+` && document.querySelector('#sites-`+id+`').matches(':popover-open') &&
		document.querySelector('#sites-`+id+` input[value=STL]').checked && document.querySelector('[popovertarget="sites-`+id+`"]').textContent.trim() === 'STL'`, patience)
	if sites := stored().Sites; !slices.Equal(sites, []string{"STL"}) {
		t.Errorf("the stored sites of the Host are %v, want [STL]", sites)
	}
	// The button's accessible name says which sites it shows, and follows
	// them.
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

	// The response to a POST is applied in place. The page is not
	// reloaded, keeps its scroll position, keeps the focus on the button and
	// the text typed into another form, and shows the new theme.
	dark := `document.querySelector('button[name=mode][value=dark]')`
	b.Open(server.URL + "/admin/appearance")
	b.Wait("the Appearance page with the dark mode button", loaded+` && !!`+dark, patience)
	// The two samples of the custom theme show the light and the dark
	// palette side by side, whatever the page's own mode is.
	if schemes := b.Do(`['.look-light', '.look-dark'].map((s) => getComputedStyle(document.querySelector('fieldset' + s)).colorScheme).join(' ')`); schemes != "light dark" {
		t.Errorf("the two samples of the custom theme have the color schemes %q, want \"light dark\"", schemes)
	}
	b.Do(typed("input[name=color]", "#123456"))
	b.Do(`(() => { window.kept = true; scrollTo(0, 300); window.place = scrollY; ` + dark + `.focus(); })()`)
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
	// The notice stays the element it was, which a screen reader watches, and
	// the same message a second time is shown again for its full duration.
	if seen := b.Do(`(() => { window.note = document.querySelector('body > .ok'); document.getAnimations().find((run) => run.animationName === 'said').finish(); return getComputedStyle(window.note).visibility; })()`); seen != "hidden" {
		t.Errorf("the notice has the visibility %v once its 15 seconds have passed, want hidden", seen)
	}
	b.Click(`button[name=mode][value=dark]`)
	b.Wait("the notice shown again by the element that showed it before", `document.querySelector('body > .ok') === window.note && getComputedStyle(window.note).visibility === 'visible'`, patience)
	// Every theme and mode button says whether it is the selected one.
	if modes := b.Do(`[...document.querySelectorAll('button[name=mode]')].map((b) => b.value + ' ' + b.getAttribute('aria-pressed')).join(', ')`); modes != "light false, dark true, auto false" {
		t.Errorf("the mode buttons say %q about which one is pressed, want \"light false, dark true, auto false\"", modes)
	}
	if b.Do(`document.querySelectorAll('button[name=preset]').length > 0 && !document.querySelector('button[name=preset]:not([aria-pressed])')`) != true {
		t.Error("a theme button has no aria-pressed attribute, so it is not announced as a button that is pressed or not")
	}
	// A form marked for it is submitted as soon as one of its fields
	// changes. Its button is hidden, and remains for a browser without
	// JavaScript.
	b.Do(`(() => { const field = document.querySelector('select[name=corners]'); field.value = 'square'; field.dispatchEvent(new Event('change', { bubbles: true })); })()`)
	b.Wait("the square corners applied without a page reload", `getComputedStyle(document.documentElement).getPropertyValue('--corner').trim() === '2px' && window.kept === true`, patience)
	if shown := b.Do(`getComputedStyle(document.querySelector('form[data-now] > button')).display`); shown != "none" || f.settings.Get().Theme.Corners != "square" {
		t.Errorf("the saved corners are %q, want \"square\"; the button of the auto-submitting form has the display value %v, want none", f.settings.Get().Theme.Corners, shown)
	}
	// The script does not send a POST that would discard a guarded form's
	// changes. The browser sends it, and asks for confirmation first. The
	// guarded form's own POST saves the changes.
	b.Do(typed("input[name=welcome]", "Good morning"))
	if taken := b.Do(`(() => { const event = new Event('submit', { bubbles: true, cancelable: true }); ` + dark + `.form.dispatchEvent(event); return event.defaultPrevented; })()`); taken != false {
		t.Error("the script sent another form's POST although a guarded form has unsaved changes")
	}
	b.Do(`document.querySelector('input[name=welcome]').form.requestSubmit()`)
	b.Wait("the notice Successfully saved the welcome message.", `document.querySelector('body > .ok').textContent.startsWith('Successfully saved the welcome message.') && window.kept === true`, patience)
	if asks := b.Do(leaving); asks != false || f.settings.Get().Welcome != "Good morning" {
		t.Errorf("the saved welcome message is %q, want \"Good morning\"; leaving the page asks for confirmation: %v, want false", f.settings.Get().Welcome, asks)
	}
	// An answer that is not a page of this service, such as the web server's
	// own error while the service restarts, is not applied in place: that
	// would leave an empty page. The browser loads the page again.
	down.Store(true)
	b.Click(`button[name=mode][value=light]`)
	b.Wait("the page loaded again after an answer that is no page", loaded+` && window.kept !== true && !!document.querySelector('button[name=mode][value=light]')`, patience)
	if mode := f.settings.Get().Mode; mode != "dark" {
		t.Errorf("a POST that the service did not get changed the mode to %q, want \"dark\"", mode)
	}
	b.Do(`window.kept = true`)
	// A response from another URL, such as the sign-in page after the
	// session ended, is shown at that URL.
	if err := f.store.DeleteSession(t.Context(), session["__Host-admin"]); err != nil {
		t.Fatal(err)
	}
	b.Click(`button[name=mode][value=light]`)
	b.Wait("the sign-in page at /admin/login", `location.pathname === '/admin/login' && document.body.className === 'door' && window.kept === true`, patience)
	if mode := f.settings.Get().Mode; mode != "dark" {
		t.Errorf("a POST without a session changed the mode to %q, want \"dark\"", mode)
	}
}

// Two buttons side by side are the same distance apart on every page,
// whether they are a form's own buttons, a card's actions or a Save bar.
// Each page has five seconds to load, which is enough beside the package's
// other tests, so it runs beside them.
func TestButtonsSideBySideHaveOneGapInABrowser(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	server := httptest.NewTLSServer(f.handler)
	t.Cleanup(server.Close)
	b := browsertest.Start(t)
	b.Cookie("__Host-admin", session["__Host-admin"], server.URL)
	// gaps lists the distance, in rem, between each button and the next
	// one on the same line of the same card or Save bar. The buttons of a
	// table row and of a row of labeled fields are laid out by their own
	// rules.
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

// The staff pages in a window of 1366 by 768 pixels, the size DESIGN names
// as the one that counts. No field cuts what it holds: its value or
// placeholder, or a drop-down list's longest option. An explanation that is
// one line by the page's rule is one line, and a Copy button stands beside
// its value. Fields side by side stand on one line with their labels. Sign
// out is inside the window, and a field that takes the focus is not behind
// the Save bar.
// Each page has five seconds to load, which is enough beside the package's
// other tests, so it runs beside them.
func TestStaffPagesFitTheirWindowInABrowser(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.local("jo.host", store.RoleHost, "NYC")
	f.checkIn(1, "Ada Guest", "Example Works", f.now.Add(-time.Hour))
	session := f.signIn()
	server := httptest.NewTLSServer(f.handler)
	t.Cleanup(server.Close)
	b := browsertest.Start(t)
	b.Cookie("__Host-admin", session["__Host-admin"], server.URL)
	if err := b.Call("Emulation.setDeviceMetricsOverride", map[string]any{"width": 1366, "height": 768, "deviceScaleFactor": 1, "mobile": false}, nil); err != nil {
		t.Fatal(err)
	}
	// defects lists what does not fit, each with the name or the first
	// words of its element.
	defects := `(() => {
		const found = [];
		const say = (what, el) => found.push(what + ' ' + (el.name || el.textContent.trim().slice(0, 50)));
		const shown = (el) => el.getClientRects().length > 0;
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
		for (const el of document.querySelectorAll('main dd:not(:has(code)), main p.note')) {
			const line = parseFloat(getComputedStyle(el).lineHeight);
			if (shown(el) && el.getBoundingClientRect().height > 1.6 * line) say('the explanation is longer than one line:', el);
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
		const bar = document.querySelector('.save');
		for (const el of bar ? document.querySelectorAll('main :is(input, select, textarea):enabled') : []) {
			if (!shown(el)) continue;
			el.focus();
			if (el.getBoundingClientRect().bottom > bar.getBoundingClientRect().top + 0.5) say('the field is behind the Save bar when it has the focus:', el);
		}
		return found.join('; ');
	})()`
	for _, page := range strings.Fields("home visits expected sites kiosks nda verify backup users sources m365 notifications auditing settings appearance web certificate updates database account") {
		path := "/admin/" + strings.TrimSuffix(page, "home")
		b.Open(server.URL + path)
		b.Wait("the page "+path, `document.readyState === 'complete' && location.pathname === '`+path+`' && document.documentElement.classList.contains('scripted') && !!document.querySelector('main')`, 5*time.Second)
		if found := b.Do(defects); found != "" {
			t.Errorf("%s at 1366 by 768 pixels: %v", path, found)
		}
	}
}

// On a full Users page, each row's form sends that row's own fields and no
// other row's: in the full list, in a search, after a save that did not
// reach the service, and once the page is loaded again. A box ticked in one
// row changes only that row's sites, and it keeps the focus while the page
// is updated in place. The page has five seconds for each step, which is
// enough beside the package's other tests, so it runs beside them.
func TestUsersRowsSendTheirOwnFieldsInABrowser(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	_, hosts := crowd(f)
	// down makes the next POST get the answer that the web server gives
	// while the service is not running.
	var down atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && down.CompareAndSwap(true, false) {
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
			return
		}
		f.handler.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	b := browsertest.Start(t)
	b.Cookie("__Host-admin", session["__Host-admin"], server.URL)
	const patience = 5 * time.Second
	loaded := `document.readyState === 'complete' && document.documentElement.classList.contains('scripted')`
	// sent lists what each row's form would send, one row per line, its
	// fields sorted.
	sent := `[...document.querySelectorAll('form[data-now]')].map((form) =>
		[...new FormData(form)].map(([name, value]) => name + '=' + value).sort().join('&')).join('\n')`
	// stored is what sent must be for the Hosts whose rows the page shows:
	// a directory account's role is the directory's, so its Role box sends
	// nothing.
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

	// tick ticks the first box of a row that is not ticked, or unticks the
	// first that is, with the focus on it, and waits for the notice.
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

	// A search lists one row, whose form posts to the search's URL.
	b.Open(server.URL + "/admin/users?q=Number007")
	b.Wait("the search for one Host", loaded+` && document.querySelectorAll('form[data-now]').length === 1`, patience)
	b.Do(`window.kept = true`)
	tick(hosts[7], true)
	if where := b.Do(`location.search`); where != "?q=Number007" {
		t.Errorf("after a save in a search, the page is at %v, want ?q=Number007", where)
	}
	check("after a box was unticked in a search", hosts[7:8])

	// A save that does not reach the service reloads the page, which shows
	// the stored sites.
	b.Open(server.URL + "/admin/users?q=host")
	b.Wait("the Users page again", loaded+` && document.querySelectorAll('form[data-now]').length === 100`, patience)
	b.Do(`window.kept = true`)
	down.Store(true)
	id := strconv.FormatInt(hosts[20].ID, 10)
	b.Click(`[popovertarget="sites-` + id + `"]`)
	b.Click(`#sites-` + id + ` input:not(:checked)`)
	b.Wait("the page loaded again after a save that did not reach the service", loaded+` && window.kept !== true && document.querySelectorAll('form[data-now]').length === 100`, patience)
	check("after a save that did not reach the service", hosts)
}

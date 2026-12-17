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

// Not parallel: the page's timers are shortened, and a busy machine would
// leave the test too little time to act within them.
func TestTheStaffPagesInABrowser(t *testing.T) {
	f := setup(t)
	session := f.signIn()
	// looks counts the requests that the browser marks as script requests.
	// These requests do not extend the session.
	var looks atomic.Int64
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Sec-Fetch-Dest") == "empty" {
			looks.Add(1)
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
	b.Wait("the page of a run that was asked for", loaded+` && document.querySelector('#output')?.textContent === 'Update requested. Starting.'`, patience)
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
	b.Wait("the run's first lines", ends("line 200"), patience)
	if top := b.Do(`document.querySelector('.output').scrollTop`); top != float64(0) {
		t.Errorf("the console is %v away from its newest line", top)
	}
	// A reader who scrolled back keeps their place while lines arrive.
	b.Do(`(() => { const box = document.querySelector('.output'); box.scrollTop = -600; window.place = box.scrollHeight + box.scrollTop; })()`)
	output(260, "")
	b.Wait("the lines after those", ends("line 260"), patience)
	if moved := b.Do(`(() => { const box = document.querySelector('.output'); return Math.abs(box.scrollHeight + box.scrollTop - window.place); })()`); moved.(float64) > 1 {
		t.Errorf("the reader's place in the console moved by %v", moved)
	}
	if kept := b.Do(`window.kept === true`); kept != true {
		t.Error("the page was loaded again while the run went")
	}
	if looks.Load() == 0 {
		t.Error("the browser did not mark the script's requests as a script's")
	}
	// When the run ends, the whole page is refreshed in place and stops
	// polling.
	output(260, "12:03:10 Update completed\n")
	b.Wait("the page of a run that ended", loaded+` && window.kept === true && !document.querySelector('[data-live]') && !document.querySelector('button[disabled]') && `+ends("Update completed"), patience)
	asked := looks.Load()
	time.Sleep(500 * time.Millisecond)
	if looks.Load() != asked {
		t.Error("a page with nothing to follow still asks the server")
	}

	// Copy puts the console text on the clipboard, and the button shows
	// Copied for a moment.
	if shown := b.Do(`getComputedStyle(document.querySelector('[data-copy=output]')).display`); shown == "none" {
		t.Error("the Copy button is not shown where the script runs")
	}
	b.Do(`Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText: async (text) => { window.copied = text; } } })`)
	b.Click(`[data-copy=output]`)
	b.Wait("the text copied", `window.copied === document.querySelector('#output').textContent && document.querySelector('[data-copy=output] span').textContent === 'Copied'`, patience)
	b.Wait("the button as it was", `document.querySelector('[data-copy=output] span').textContent === 'Copy'`, patience)

	// An irreversible button asks for confirmation first, and Cancel has
	// the keyboard focus.
	revoked := func() bool {
		t.Helper()
		list, err := f.store.Kiosks(t.Context())
		if err != nil || len(list) == 0 {
			t.Fatalf("the kiosks: %v", err)
		}
		return !list[len(list)-1].RevokedAt.IsZero()
	}
	b.Open(server.URL + "/admin/kiosks")
	b.Wait("the kiosks", loaded+` && !!document.querySelector('form[action$="/revoke"] button')`, patience)
	b.Do(`window.kept = true`)
	question := `document.querySelector('dialog').open && document.querySelector('dialog p').textContent.startsWith('Revoke kiosk')`
	b.Click(`form[action$="/revoke"] button`)
	b.Wait("the question", question, patience)
	if focused := b.Do(`document.activeElement.textContent`); focused != "Cancel" {
		t.Errorf("the question puts the cursor on %v", focused)
	}
	b.Click(`dialog button[value=""]`)
	b.Wait("the question gone", `!document.querySelector('dialog').open`, patience)
	time.Sleep(200 * time.Millisecond)
	if revoked() {
		t.Fatal("Cancel revoked the kiosk")
	}
	b.Click(`form[action$="/revoke"] button`)
	b.Wait("the question again", question, patience)
	if said := b.Text(`dialog button[value=yes]`); said != "Revoke" {
		t.Errorf("the question's own button says %q", said)
	}
	b.Click(`dialog button[value=yes]`)
	b.Wait("the kiosk revoked", loaded+` && document.querySelector('#kiosks').innerText.includes('Revoked')`, patience)
	if !revoked() {
		t.Error("the page says revoked, and the kiosk is not")
	}

	// The kiosk list refreshes itself until the tablet enters its one-time
	// code. Then the full page is shown again, without the code.
	b.Do(`(() => { const form = document.querySelector('form[action="/admin/kiosks"]'); form.elements.label.value = 'Side door'; form.requestSubmit(); })()`)
	b.Wait("the one-time code", loaded+` && !!document.querySelector('code.big') && document.querySelector('#kiosks').dataset.live === '5'`, patience)
	if _, err := f.store.Enroll(t.Context(), b.Text("code.big"), f.now); err != nil {
		t.Fatal(err)
	}
	b.Wait("the tablet enrolled", loaded+` && !document.querySelector('code.big') && !document.querySelector('[data-live]') && document.querySelector('#kiosks').innerText.includes('Enrolled')`, patience)
	if kept := b.Do(`window.kept === true`); kept != true {
		t.Error("the page was loaded again for a post or for a look")
	}

	// Leaving a changed form asks for confirmation. Leaving a saved form
	// does not.
	leaving := `(() => { const event = new Event('beforeunload', { cancelable: true }); dispatchEvent(event); return event.defaultPrevented; })()`
	b.Open(server.URL + "/admin/settings")
	b.Wait("the settings", loaded+` && !!document.querySelector('form[data-guard]')`, patience)
	if asks := b.Do(leaving); asks != false {
		t.Error("a form nobody touched asks before it is left")
	}
	b.Do(`(() => { const field = document.querySelector('input[name=organization]'); field.value = 'Example Works'; field.dispatchEvent(new Event('input', { bubbles: true })); })()`)
	if asks := b.Do(leaving); asks != true {
		t.Error("a changed form is left behind unasked")
	}
	b.Do(`document.querySelector('form[data-guard]').requestSubmit()`)
	b.Wait("the settings saved", loaded+` && document.body.innerText.includes('Settings saved.')`, patience)
	// The layout shows the result as a notice fixed over the corner of the
	// window, for 15 seconds.
	if said := b.Do(`(() => { const s = getComputedStyle(document.querySelector('body > .ok')); return s.position + ' ' + s.animationName + ' ' + s.animationDelay; })()`); said != "fixed said 15s" {
		t.Errorf("the notice of a saved form is %v", said)
	}
	if asks := b.Do(leaving); asks != false {
		t.Error("a saved form asks before it is left")
	}
	if f.settings.Get().Organization != "Example Works" {
		t.Errorf("the organization is %q", f.settings.Get().Organization)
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
	b.Wait("the users", loaded+` && !!document.querySelector('#edit-`+id+`')`, patience)
	b.Do(`window.kept = true`)
	if fits := b.Do(`(() => { const box = document.querySelector('.scroll'); return box.scrollWidth <= box.clientWidth; })()`); fits != true {
		t.Error("the Users table is wider than the window")
	}
	if shown := b.Do(`getComputedStyle(document.querySelector('#edit-` + id + ` > button')).display`); shown != "none" {
		t.Errorf("the row's Save button is shown as %v where the script runs", shown)
	}
	b.Click(`[popovertarget="sites-` + id + `"]`)
	b.Click(`#sites-` + id + ` input[value=STL]`)
	b.Wait("the site saved", said("Sites saved for The jo.")+` && document.querySelector('#sites-`+id+`').matches(':popover-open') &&
		document.querySelector('#sites-`+id+` input[value=STL]').checked && document.querySelector('[popovertarget="sites-`+id+`"]').textContent.trim() === 'STL'`, patience)
	if sites := stored().Sites; !slices.Equal(sites, []string{"STL"}) {
		t.Errorf("the Host's sites are %v", sites)
	}
	b.Click(`[popovertarget="account-` + id + `"]`)
	b.Do(typed("#account-"+id+" input[name=mail]", "jo@example.com"))
	b.Click(`#account-` + id + ` button[value=edit]`)
	b.Wait("the address saved", said("Email saved for The jo.")+` && document.querySelector('#account-`+id+`').matches(':popover-open') &&
		document.querySelector('#account-`+id+` input[name=mail]').value === 'jo@example.com'`, patience)
	if mail := stored().Mail; mail != "jo@example.com" {
		t.Errorf("the address is %q", mail)
	}
	b.Do(`(() => { const field = document.querySelector('select[form="edit-` + id + `"]'); field.value = 'administrator'; field.dispatchEvent(new Event('change', { bubbles: true })); })()`)
	b.Wait("the role saved", said("The jo is now an Administrator.")+` && !document.querySelector('#sites-`+id+`') &&
		document.querySelector('select[form="edit-`+id+`"]').value === 'administrator'`, patience)
	if role := stored().Role; role != store.RoleAdministrator {
		t.Errorf("the role is %q", role)
	}

	// The response to a POST is applied in place. The page is not
	// reloaded, keeps its scroll position, keeps the focus on the button and
	// the text typed into another form, and shows the new theme.
	dark := `document.querySelector('button[name=mode][value=dark]')`
	b.Open(server.URL + "/admin/appearance")
	b.Wait("the appearance", loaded+` && !!`+dark, patience)
	b.Do(typed("input[name=color]", "#123456"))
	b.Do(`(() => { window.kept = true; scrollTo(0, 300); window.place = scrollY; ` + dark + `.focus(); })()`)
	b.Click(`button[name=mode][value=dark]`)
	b.Wait("the dark mode", dark+`.classList.contains('on') && document.querySelector('body > .ok').textContent.startsWith('Mode saved.') &&
		getComputedStyle(document.documentElement).colorScheme === 'dark' && document.querySelectorAll('link[rel=stylesheet]').length === 1`, patience)
	for what, holds := range map[string]string{
		"the page was loaded again":                `window.kept === true`,
		"the page moved":                           `window.place > 0 && scrollY === window.place`,
		"the cursor left the button":               `document.activeElement === ` + dark,
		"what was typed into another form is gone": `document.querySelector('input[name=color]').value === '#123456'`,
	} {
		if b.Do(holds) != true {
			t.Errorf("after a post, %s", what)
		}
	}
	if mode := f.settings.Get().Mode; mode != "dark" {
		t.Errorf("the mode is %q", mode)
	}
	// A form marked for it is submitted as soon as one of its fields
	// changes. Its button is hidden, and remains for a browser without
	// JavaScript.
	b.Do(`(() => { const field = document.querySelector('select[name=corners]'); field.value = 'square'; field.dispatchEvent(new Event('change', { bubbles: true })); })()`)
	b.Wait("the corners saved", `getComputedStyle(document.documentElement).getPropertyValue('--corner').trim() === '2px' && window.kept === true`, patience)
	if shown := b.Do(`getComputedStyle(document.querySelector('form[data-now] > button')).display`); shown != "none" || f.settings.Get().Theme.Corners != "square" {
		t.Errorf("the corners are %q, and the form's button is shown as %v", f.settings.Get().Theme.Corners, shown)
	}
	// The script does not send a POST that would discard a guarded form's
	// changes. The browser sends it, and asks for confirmation first. The
	// guarded form's own POST saves the changes.
	b.Do(typed("input[name=welcome]", "Good morning"))
	if taken := b.Do(`(() => { const event = new Event('submit', { bubbles: true, cancelable: true }); ` + dark + `.form.dispatchEvent(event); return event.defaultPrevented; })()`); taken != false {
		t.Error("another form's post is sent from the script over a guarded form's changes")
	}
	b.Do(`document.querySelector('input[name=welcome]').form.requestSubmit()`)
	b.Wait("the welcome message saved", `document.querySelector('body > .ok').textContent.startsWith('Welcome message saved.') && window.kept === true`, patience)
	if asks := b.Do(leaving); asks != false || f.settings.Get().Welcome != "Good morning" {
		t.Errorf("the welcome message is %q, and leaving asks: %v", f.settings.Get().Welcome, asks)
	}
	// A response from another URL, such as the sign-in page after the
	// session ended, is shown at that URL.
	if err := f.store.DeleteSession(t.Context(), session["__Host-admin"]); err != nil {
		t.Fatal(err)
	}
	b.Click(`button[name=mode][value=light]`)
	b.Wait("the sign-in", `location.pathname === '/admin/login' && document.body.className === 'door' && window.kept === true`, patience)
	if mode := f.settings.Get().Mode; mode != "dark" {
		t.Errorf("a post without a session changed the mode to %q", mode)
	}
}

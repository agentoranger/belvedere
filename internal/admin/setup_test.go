package admin

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/auth"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/system"
	"github.com/agentoranger/belvedere/internal/web"
)

// issue puts a new setup code in force, as root's command does.
func (f *fixture) issue() string {
	f.t.Helper()
	code, file, err := system.NewSetup(f.now)
	if err == nil {
		err = os.WriteFile(filepath.Join(f.answers, system.SetupFile), file, 0o644)
	}
	if err != nil {
		f.t.Fatal(err)
	}
	return code
}

// claim sends the setup page's form.
func (f *fixture) claim(code, password string) *httptest.ResponseRecorder {
	f.t.Helper()
	return f.request("POST", "/admin/setup", nil, url.Values{"code": {code}, "new": {password}, "again": {password}})
}

// first returns the first account.
func (f *fixture) first() store.User {
	f.t.Helper()
	user, err := f.store.UserBySubject(f.t.Context(), store.SourceLocal, auth.DefaultUser)
	if err != nil {
		f.t.Fatal(err)
	}
	return user
}

const notTaken = `role="alert">The setup code is incorrect, expired, or already used.`

// overtaken is a store at which another request arrives at one moment of the
// one that a test sends: once its session has been checked, or before it reads
// an account.
type overtaken struct {
	Store
	checked, reading func()
}

func once(act *func()) {
	if f := *act; f != nil {
		*act = nil
		f()
	}
}

func (o *overtaken) Session(ctx context.Context, id string, now time.Time) (store.User, error) {
	user, err := o.Store.Session(ctx, id, now)
	once(&o.checked)
	return user, err
}

func (o *overtaken) UserBySubject(ctx context.Context, source, subject string) (store.User, error) {
	once(&o.reading)
	return o.Store.UserBySubject(ctx, source, subject)
}

// First setup, the time after a reset and the recovery of an account that
// nobody can use are the same page.
func TestSetupCodeSetsThePasswordOfTheFirstAccount(t *testing.T) {
	t.Parallel()
	for what, before := range map[string]func(ctx context.Context, f *fixture) error{
		"no account": func(context.Context, *fixture) error { return nil },
		"an account that waits for its password": func(ctx context.Context, f *fixture) error {
			_, err := f.store.EnsureFirstUser(ctx, auth.DefaultUser, "nobody knows it", f.now)
			return err
		},
		"a disabled Host with a second factor": func(ctx context.Context, f *fixture) error {
			f.local("boss", store.RoleAdministrator)
			id := f.local(auth.DefaultUser, store.RoleAdministrator).ID
			return errors.Join(f.store.SetUserTOTP(ctx, id, []byte("12345678901234567890"), 0, ""), f.store.SetUserRole(ctx, id, store.RoleHost), f.store.SetUserDisabled(ctx, id, true))
		},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			f := setup(t)
			if err := before(t.Context(), f); err != nil {
				t.Fatal(err)
			}
			f.alerts.Set(web.DefaultPassword, true)
			code := f.issue()
			w := f.claim(strings.ToLower(code), chosen)
			session := cookie(w, "__Host-admin")
			if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/admin/" || session == nil {
				t.Fatalf("a password set with a setup code: status %d, Location %q, session %v; want 303 to /admin/ and a session; body %s", w.Code, w.Header().Get("Location"), session, w.Body)
			}
			if now := f.first(); !now.Administrator() || now.Disabled || now.MustChange || len(now.TOTPKey) != 0 || !passwords.Check(now.Password, chosen) {
				t.Errorf("the first account: %+v, want an enabled Administrator with the password chosen and no second factor", now)
			}
			if w := f.request("GET", "/admin/users", map[string]string{"__Host-admin": session.Value}, nil); w.Code != http.StatusOK {
				t.Errorf("GET /admin/users in the new session: status %d, want 200", w.Code)
			}
			if len(f.alerts.List()) != 0 {
				t.Errorf("alerts once the password is set: %v, want none", f.alerts.List())
			}
			// The code is used up, and the account signs in as usual.
			if w := f.claim(code, chosen+"!"); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), notTaken) {
				t.Errorf("the same setup code again: status %d, want 401 and the reason; body %s", w.Code, w.Body)
			}
			if w := f.post(auth.DefaultUser, chosen, ""); w.Code != http.StatusSeeOther {
				t.Errorf("sign-in with the password that the setup code set: status %d, want 303", w.Code)
			}
			named := fmt.Sprintf(`"admin":%q,"user":%d,"account":"setup code used"`, f.first().Name, f.first().ID)
			if logs := f.logs.String(); strings.Contains(strings.ToUpper(logs), code) || strings.Contains(logs, chosen) || !strings.Contains(logs, named) {
				t.Errorf("the log must have %s and hold neither the code nor the password: %s", named, logs)
			}
		})
	}
}

// Recovery is also for a password that someone else knows: whoever was signed
// in with it is no longer.
func TestSetupCodeEndsTheSessionsOfTheFirstAccount(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.local(auth.DefaultUser, store.RoleAdministrator)
	session := f.as(auth.DefaultUser)
	other := f.signIn()
	if w := f.claim(f.issue(), chosen+" and new"); w.Code != http.StatusSeeOther {
		t.Fatalf("a password set with a setup code: status %d, want 303; body %s", w.Code, w.Body)
	}
	if w := f.request("GET", "/admin/users", session, nil); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/admin/login" {
		t.Errorf("GET /admin/users in a session from before: status %d, want 303 to /admin/login", w.Code)
	}
	if w := f.request("GET", "/admin/users", other, nil); w.Code != http.StatusOK {
		t.Errorf("GET /admin/users in another Administrator's session: status %d, want 200", w.Code)
	}
}

// A mistake costs no code, and no number of wrong codes keeps the
// Administrator with the right one out.
func TestSetupRefusals(t *testing.T) {
	t.Parallel()
	f := setup(t)
	if page := f.request("GET", "/admin/login", nil, nil).Body.String(); !strings.Contains(page, `<a href="/admin/setup">First setup or lost Administrator access</a>`) {
		t.Errorf("the sign-in page does not lead to the setup page: %s", page)
	}
	if w := f.request("GET", "/admin/setup", nil, nil); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "<code>visitor system setup</code>") || !strings.Contains(w.Body.String(), "Works once, for 10 minutes.") ||
		!strings.Contains(w.Body.String(), `name="code" value=""`) {
		t.Errorf("GET /admin/setup: status %d, body %s; want 200, the command and how long a code works", w.Code, w.Body)
	}
	f.local(auth.DefaultUser, store.RoleAdministrator)
	account := f.first()
	code := f.issue()
	for problem, form := range map[string]url.Values{
		"The new passwords do not match.":              {"code": {code}, "new": {chosen}, "again": {chosen + "!"}},
		"The password must be at least 12 characters.": {"code": {code}, "new": {"short"}, "again": {"short"}},
	} {
		if w := f.request("POST", "/admin/setup", nil, form); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `role="alert">`+problem) || !strings.Contains(w.Body.String(), `name="code" value="`+code+`"`) {
			t.Errorf("a password that is refused: status %d, body %s; want 400, %q and the code still in the form", w.Code, w.Body, problem)
		}
	}
	reads := 0
	f.ticks = func() { reads++ }
	for range 50 {
		if w := f.claim("AAAA-BBBB-CCCC-DDDD", chosen); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), notTaken) || cookie(w, "__Host-admin") != nil ||
			!strings.Contains(w.Body.String(), `name="code" value="AAAA-BBBB-CCCC-DDDD"`) {
			t.Fatalf("a wrong setup code: status %d, body %s; want 401, the reason, the code still in the form and no session", w.Code, w.Body)
		}
	}
	// The clock is read once more before a password is stored. As nothing
	// limits the attempts, a wrong code must not get as far as the slow hash.
	if f.ticks = nil; reads != 50 {
		t.Errorf("50 wrong setup codes read the clock %d times, want 50: each stops at the first check", reads)
	}
	if now := f.first(); now.Password != account.Password {
		t.Error("a refused setup code changed the account's password")
	}
	if w := f.claim(code, chosen); w.Code != http.StatusSeeOther {
		t.Errorf("the right setup code after 50 wrong ones: status %d, want 303; body %s", w.Code, w.Body)
	}
	late := f.issue()
	f.now = f.now.Add(system.SetupLife)
	if w := f.claim(late, chosen); w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), notTaken) {
		t.Errorf("a setup code after its ten minutes: status %d, body %s; want 401 and the same reason", w.Code, w.Body)
	}
}

// Recovery ends whatever began before it. While one request is still setting a
// password, root issues another code and it is used: that password and session
// stay, at whichever step the first request was.
func TestNewerSetupCodeWinsOverARequestThatStillRuns(t *testing.T) {
	t.Parallel()
	const second = "the password of the second"
	for what, at := range map[string]func(f *fixture, act func(), after func(string, func())){
		// The clock is read when the code is checked, and again when the
		// password is hashed and about to be stored.
		"before it stores the password": func(f *fixture, act func(), _ func(string, func())) {
			reads := 0
			f.ticks = func() {
				if reads++; reads == 2 {
					f.ticks = nil
					act()
				}
			}
		},
		"before it reads the account": func(f *fixture, act func(), _ func(string, func())) {
			f.admin.store = &overtaken{Store: f.store, reading: act}
		},
		"before it begins the session": func(_ *fixture, act func(), after func(string, func())) { after("u.subject = ?", act) },
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			f, faults := failing(t)
			f.local(auth.DefaultUser, store.RoleAdministrator)
			first := f.issue()
			var newer *httptest.ResponseRecorder
			at(f, func() { newer = f.claim(f.issue(), second) }, faults.After)
			w := f.claim(first, chosen)
			if newer == nil || newer.Code != http.StatusSeeOther {
				t.Fatalf("the newer setup code: %+v, want 303", newer)
			}
			if w.Code != http.StatusUnauthorized || cookie(w, "__Host-admin") != nil {
				t.Errorf("the request with the earlier code: status %d, session %v; want 401 and none; body %s", w.Code, cookie(w, "__Host-admin"), w.Body)
			}
			if now := f.first(); !passwords.Check(now.Password, second) {
				t.Error("the account has the password of the request with the earlier code")
			}
			if w := f.request("GET", "/admin/users", map[string]string{"__Host-admin": cookie(newer, "__Host-admin").Value}, nil); w.Code != http.StatusOK {
				t.Errorf("GET /admin/users in the session of the newer code: status %d, want 200", w.Code)
			}
		})
	}
}

// Nothing is half done: the account stays as it was, and the code still works.
func TestSetupThatCannotBeStoredChangesNothing(t *testing.T) {
	t.Parallel()
	f, faults := failing(t)
	f.local(auth.DefaultUser, store.RoleAdministrator)
	code, before := f.issue(), f.first()
	faults.Fail("ON CONFLICT (source, subject) DO UPDATE SET role = 'administrator'", 0, errors.New("disk I/O error"))
	if w := f.claim(code, "another password"); w.Code != http.StatusInternalServerError || cookie(w, "__Host-admin") != nil {
		t.Errorf("a setup that cannot be stored: status %d, session %v; want 500 and none", w.Code, cookie(w, "__Host-admin"))
	}
	if now := f.first(); now.Password != before.Password {
		t.Error("the password changed although the setup failed")
	}
	f.now = f.now.Add(time.Minute)
	if w := f.claim(code, "another password"); w.Code != http.StatusSeeOther {
		t.Errorf("the same code once the database works: status %d, want 303; body %s", w.Code, w.Body)
	}
}

// A request lasts a while, a restore for minutes, in which a setup code may
// have ended its session: whoever knew the earlier password must not undo what
// the recovery set.
func TestChangeInASessionThatRecoveryEnded(t *testing.T) {
	t.Parallel()
	const recovered, late = "the recovered password", "an intruder's password"
	assigned := func(to store.User) (string, url.Values) {
		return fmt.Sprintf("/admin/users/%d", to.ID), url.Values{"action": {"password"}, "password": {late}}
	}
	for what, change := range map[string]func(f *fixture, own, other store.User) (string, url.Values){
		"the user's own password": func(*fixture, store.User, store.User) (string, url.Values) {
			return "/admin/account", url.Values{"action": {"password"}, "current": {chosen}, "new": {late}, "again": {late}}
		},
		"a password assigned to the same account": func(_ *fixture, own, _ store.User) (string, url.Values) { return assigned(own) },
		"a password assigned to another account":  func(_ *fixture, _, other store.User) (string, url.Values) { return assigned(other) },
		"a second factor": func(f *fixture, _, _ store.User) (string, url.Values) {
			key := auth.NewKey()
			return "/admin/account", url.Values{"action": {"factor-on"}, "key": {auth.KeyText(key)}, "code": {auth.Code(key, f.now)}, "current": {chosen}}
		},
		"a reset": func(*fixture, store.User, store.User) (string, url.Values) {
			return "/admin/backup/reset", url.Values{"confirm": {host}, "new": {late}, "again": {late}}
		},
		"a restore": func(*fixture, store.User, store.User) (string, url.Values) { return restorePath, nil },
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			f := setup(t)
			own, other := f.local(auth.DefaultUser, store.RoleAdministrator), f.local("boss", store.RoleAdministrator)
			session := f.as(auth.DefaultUser)
			snapshot := f.download(session)
			f.admin.store = &overtaken{Store: f.store, checked: func() {
				if w := f.claim(f.issue(), recovered); w.Code != http.StatusSeeOther {
					t.Errorf("the setup code: status %d, want 303; body %s", w.Code, w.Body)
				}
			}}
			var w *httptest.ResponseRecorder
			if path, form := change(f, own, other); path == restorePath {
				w = f.upload(session, host, snapshot)
			} else {
				w = f.request("POST", path, session, form)
			}
			if !sessionEnded(w) || f.restarts != 0 {
				t.Errorf("the late request: status %d, %d restarts, body %s; want 401 with the reason and no restart", w.Code, f.restarts, w.Body)
			}
			if now := f.first(); !passwords.Check(now.Password, recovered) || now.MustChange || now.TOTPKey != nil {
				t.Errorf("the account after the late request: %+v, want the recovered password and no second factor", now)
			}
			if now, err := f.store.User(t.Context(), other.ID); err != nil || now.Password != other.Password {
				t.Errorf("the other Administrator after the late request: %+v, error %v, want the password unchanged", now, err)
			}
		})
	}
}

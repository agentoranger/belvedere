package store

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestFirstUserCreatedOnceAndReset(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	if some, err := s.HasUsers(ctx); err != nil || some {
		t.Errorf("HasUsers in an empty database: %v, error %v, want false", some, err)
	}
	made, err := s.EnsureFirstUser(ctx, "admin", "hash-1", t0)
	if err != nil || !made {
		t.Fatalf("EnsureFirstUser in an empty database: created %v, error %v, want true", made, err)
	}
	if some, err := s.HasUsers(ctx); err != nil || !some {
		t.Errorf("HasUsers after the first account was created: %v, error %v, want true", some, err)
	}
	if made, err = s.EnsureFirstUser(ctx, "admin", "hash-2", t0); err != nil || made {
		t.Fatalf("second EnsureFirstUser: created %v, error %v, want false", made, err)
	}
	first, err := s.UserBySubject(ctx, SourceLocal, "admin")
	if err != nil || !first.Administrator() || !first.MustChange || first.Password != "hash-1" || first.Disabled {
		t.Fatalf("first user read back: %+v, error %v, want an enabled Administrator with password hash-1 that must be changed", first, err)
	}
	if given, err := s.GivenPasswords(ctx); err != nil || !given {
		t.Errorf("GivenPasswords while the first user has an assigned password: %v, error %v, want true", given, err)
	}

	// The account chooses a password and a second factor, and signs in.
	if err := s.SetUserPassword(ctx, first.ID, "hash-own", false, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.SetUserTOTP(ctx, first.ID, []byte("a key"), 10); err != nil {
		t.Fatal(err)
	}
	if given, _ := s.GivenPasswords(ctx); given {
		t.Error("GivenPasswords is true after the first user chose a password")
	}
	session, err := s.CreateSession(ctx, through(first), t0)
	if err != nil {
		t.Fatal(err)
	}

	// The operator's recovery path: the account is reset to its state after
	// a fresh install, and its sessions are signed out.
	if err := s.ResetFirstUser(ctx, "admin", "hash-default", t0); err != nil {
		t.Fatal(err)
	}
	back, err := s.UserBySubject(ctx, SourceLocal, "admin")
	if err != nil || back.ID != first.ID || back.Password != "hash-default" || !back.MustChange || back.TOTPKey != nil || back.TOTPStep != 0 {
		t.Errorf("first user after ResetFirstUser: %+v, error %v, want the same id, password hash-default that must be changed and no second factor", back, err)
	}
	if _, err := s.Session(ctx, session, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("session created before ResetFirstUser: error %v, want ErrNotFound", err)
	}
}

func TestLocalUsers(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	if _, err := s.EnsureFirstUser(ctx, "admin", "hash", t0); err != nil {
		t.Fatal(err)
	}
	admin, err := s.UserBySubject(ctx, SourceLocal, "admin")
	if err != nil {
		t.Fatalf("UserBySubject for the first user: %v", err)
	}
	id, err := s.CreateLocalUser(ctx, "Jo.Host", "Jo Host", RoleHost, "jo@example.com", "hash-jo", t0)
	if err != nil {
		t.Fatalf("CreateLocalUser for Jo.Host: %v", err)
	}
	host, err := s.User(ctx, id)
	if err != nil || host.Subject != "jo.host" || host.Role != RoleHost || host.Mail != "jo@example.com" || host.Password != "hash-jo" || !host.MustChange || host.Sites != nil {
		t.Fatalf("the account that CreateLocalUser made for Jo.Host: %+v, error %v, want subject jo.host, role Host, the address, a password that must be changed and no sites", host, err)
	}
	if _, err := s.CreateLocalUser(ctx, "jo.host", "Another Jo", RoleHost, "", "hash", t0); !errors.Is(err, ErrTaken) {
		t.Errorf("CreateLocalUser with a username that is taken: error %v, want ErrTaken", err)
	}

	// A Host has access to the assigned sites, an Administrator to every
	// site.
	if host.Allows("NYC") || !admin.Allows("NYC") {
		t.Error("before any site is assigned, the Host is allowed at NYC or the Administrator is not")
	}
	if err := s.SetUserSites(ctx, host.ID, []string{"STL", "NYC", "NYC"}); err != nil {
		t.Fatal(err)
	}
	host, err = s.User(ctx, host.ID)
	if err != nil {
		t.Fatalf("User for the Host after SetUserSites: %v", err)
	}
	if !slices.Equal(host.Sites, []string{"NYC", "STL"}) || !host.Allows("STL") || host.Allows("PIT") {
		t.Errorf("sites of the Host after SetUserSites with STL, NYC, NYC: %v, want [NYC STL], with STL allowed and PIT not allowed", host.Sites)
	}
	if err := s.SetUserSites(ctx, host.ID, nil); err != nil {
		t.Fatal(err)
	}
	if host, _ = s.User(ctx, host.ID); host.Sites != nil {
		t.Errorf("sites of the Host after SetUserSites with no sites: %v, want nil", host.Sites)
	}
	if err := s.SetUserSites(ctx, 999, []string{"NYC"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("SetUserSites for a user id that does not exist: error %v, want ErrNotFound", err)
	}

	list, err := s.Users(ctx, "", 0)
	if err != nil || len(list) != 2 {
		t.Fatalf("Users: %d users, error %v, want 2", len(list), err)
	}
}

// A user search ignores case beyond ASCII and finds accounts by sign-in
// name and identity names, not by the directory's identifier; the limit
// keeps the order (local accounts first, then by name).
func TestUsersSearchAndLimit(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	if _, err := s.CreateLocalUser(ctx, "zed", "Zed Local", RoleHost, "", "hash", t0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateLocalUser(ctx, "emile", "Émile Zola", RoleHost, "ZOLA@example.com", "hash", t0); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.SeeSourceUser(ctx, SourceLDAP, "0a1b2c3d", Listed{Name: "Ada Quill", SignIn: "aquill", Role: RoleHost, UPN: "Ada.Q@example.com"}, t0); err != nil {
		t.Fatal(err)
	}
	names := func(find string, most int) string {
		t.Helper()
		list, err := s.Users(ctx, find, most)
		if err != nil {
			t.Fatal(err)
		}
		var found []string
		for _, u := range list {
			found = append(found, u.Name)
		}
		return strings.Join(found, ", ")
	}
	for _, c := range []struct {
		find string
		most int
		want string
	}{
		{"", 0, "Zed Local, Émile Zola, Ada Quill"},
		{"", 2, "Zed Local, Émile Zola"},
		{"ÉMILE", 0, "Émile Zola"},
		{"zola@", 0, "Émile Zola"},
		{"zed", 0, "Zed Local"},
		{"z", 1, "Zed Local"},
		{"AQUILL", 0, "Ada Quill"},
		{"ada.q@", 0, "Ada Quill"},
		{"0a1b", 0, ""},
		{"%", 0, ""},
	} {
		if got := names(c.find, c.most); got != c.want {
			t.Errorf("Users(%q, %d): %q, want %q", c.find, c.most, got, c.want)
		}
	}
}

func TestLastLocalAdministratorIsProtected(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	if _, err := s.EnsureFirstUser(ctx, "admin", "hash", t0); err != nil {
		t.Fatal(err)
	}
	admin, err := s.UserBySubject(ctx, SourceLocal, "admin")
	if err != nil {
		t.Fatalf("UserBySubject for the first user: %v", err)
	}
	// An Administrator from Entra ID does not count, because that account
	// cannot sign in when Entra ID is unavailable.
	if _, _, err := s.SeeSourceUser(ctx, SourceOIDC, "subject", Listed{Name: "someone@example.com", Role: RoleAdministrator}, t0); err != nil {
		t.Fatal(err)
	}
	if err := s.SetUserDisabled(ctx, admin.ID, true); !errors.Is(err, ErrLastAdministrator) {
		t.Errorf("disabling the last local Administrator: error %v, want ErrLastAdministrator", err)
	}
	if err := s.SetUserRole(ctx, admin.ID, RoleHost); !errors.Is(err, ErrLastAdministrator) {
		t.Errorf("changing the last local Administrator to a Host: error %v, want ErrLastAdministrator", err)
	}
	if still, _ := s.User(ctx, admin.ID); still.Disabled || !still.Administrator() {
		t.Errorf("the Administrator after the rejected changes: %+v, want enabled and still an Administrator", still)
	}

	second, err := s.CreateLocalUser(ctx, "second", "Second Admin", RoleAdministrator, "", "hash", t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetUserDisabled(ctx, admin.ID, true); err != nil {
		t.Errorf("disabling one of two local Administrators: %v", err)
	}
	if err := s.SetUserRole(ctx, second, RoleHost); !errors.Is(err, ErrLastAdministrator) {
		t.Errorf("changing the only enabled local Administrator to a Host: error %v, want ErrLastAdministrator", err)
	}
}

func TestPasswordChangeAndDisableEndSessions(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	if _, err := s.EnsureFirstUser(ctx, "admin", "hash", t0); err != nil {
		t.Fatal(err)
	}
	id, err := s.CreateLocalUser(ctx, "host", "A Host", RoleHost, "", "hash", t0)
	if err != nil {
		t.Fatal(err)
	}
	host, err := s.User(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	here, err := s.CreateSession(ctx, through(host), t0)
	if err != nil {
		t.Fatalf("CreateSession for the Host, first session: %v", err)
	}
	there, err := s.CreateSession(ctx, through(host), t0)
	if err != nil {
		t.Fatalf("CreateSession for the Host, second session: %v", err)
	}
	if seen, err := s.User(ctx, host.ID); err != nil {
		t.Fatalf("User for the Host after two sign-ins: %v", err)
	} else if !seen.SeenAt.Equal(t0) {
		t.Errorf("SeenAt of the user after two sign-ins: %v, want the time of the sign-ins", seen.SeenAt)
	}

	if err := s.SetUserPassword(ctx, host.ID, "hash-new", false, here); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Session(ctx, here, t0); err != nil {
		t.Errorf("reading the session that changed the password: error %v, want the session kept", err)
	}
	if _, err := s.Session(ctx, there, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("reading the user's other session after the password change: error %v, want ErrNotFound", err)
	}
	if changed, _ := s.User(ctx, host.ID); changed.MustChange || changed.Password != "hash-new" {
		t.Errorf("the user after the password change: %+v, want password hash-new and MustChange false", changed)
	}

	// A change made by an Administrator takes effect from the next request.
	if err := s.SetUserSites(ctx, host.ID, []string{"NYC"}); err != nil {
		t.Fatal(err)
	}
	if now, err := s.Session(ctx, here, t0); err != nil || !now.Allows("NYC") {
		t.Errorf("the session after NYC was assigned to its user: %+v, error %v, want NYC allowed", now, err)
	}
	if err := s.SetUserDisabled(ctx, host.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Session(ctx, here, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("reading the session of a disabled user: error %v, want ErrNotFound", err)
	}
}

func TestUseTOTPStepAcceptsOnlyLaterSteps(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	if _, err := s.EnsureFirstUser(ctx, "admin", "hash", t0); err != nil {
		t.Fatal(err)
	}
	admin, err := s.UserBySubject(ctx, SourceLocal, "admin")
	if err != nil {
		t.Fatalf("UserBySubject for the first user: %v", err)
	}
	if err := s.SetUserTOTP(ctx, admin.ID, []byte("key"), 100); err != nil {
		t.Fatal(err)
	}
	for step, want := range map[int64]bool{100: false, 99: false, 101: true} {
		if used, err := s.UseTOTPStep(ctx, admin.ID, step); err != nil || used != want {
			t.Errorf("UseTOTPStep with step %d after step 100 was stored: accepted %v, error %v, want only step 101 accepted", step, used, err)
		}
	}
	if used, _ := s.UseTOTPStep(ctx, admin.ID, 101); used {
		t.Error("UseTOTPStep accepted step 101 a second time")
	}
	if err := s.SetUserTOTP(ctx, admin.ID+1, []byte("key"), 100); !errors.Is(err, ErrNotFound) {
		t.Errorf("SetUserTOTP for a user id that does not exist: error %v, want ErrNotFound", err)
	}
}

// A session's last use is stored to the minute, so that loading a staff page
// does not write to the database.
func TestSessionStoresLastUseOncePerMinute(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	id, err := s.CreateLocalUser(ctx, "host", "A Host", RoleHost, "", "hash", t0)
	if err != nil {
		t.Fatal(err)
	}
	host, err := s.User(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	session, err := s.CreateSession(ctx, through(host), t0)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct{ after, stored time.Duration }{
		{seenEvery - time.Second, 0},
		{seenEvery, seenEvery},
	} {
		if _, err := s.Session(ctx, session, t0.Add(step.after)); err != nil {
			t.Fatalf("Session %s after sign-in: %v", step.after, err)
		}
		var seen string
		err := s.read.QueryRowContext(ctx, "SELECT last_seen_at FROM admin_session").Scan(&seen)
		if want := formatTime(t0.Add(step.stored)); err != nil || seen != want {
			t.Errorf("stored last use of the session after a request %s after sign-in: %s, error %v, want %s", step.after, seen, err, want)
		}
	}
}

// A session made while the clock was three hours ahead would last three
// hours longer than a session may once the clock is right: it is none, and
// the expiry removes it. A minute ahead is a clock being corrected.
func TestSessionFromAheadOfTheClockIsNone(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	id, err := s.CreateLocalUser(ctx, "host", "A Host", RoleHost, "", "hash", t0)
	if err != nil {
		t.Fatal(err)
	}
	host, err := s.User(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	count := func() (n int) {
		t.Helper()
		if err := s.read.QueryRowContext(ctx, "SELECT COUNT(*) FROM admin_session").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	near, err := s.CreateSession(ctx, through(host), t0.Add(sessionAhead))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Session(ctx, near, t0); err != nil {
		t.Errorf("Session for one made a minute ahead of the clock: %v", err)
	}
	far, err := s.CreateSession(ctx, through(host), t0.Add(3*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Session(ctx, far, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("Session for one made three hours ahead of the clock: error %v, want ErrNotFound", err)
	}
	if err := s.ExpireSessions(ctx, t0); err != nil || count() != 1 {
		t.Errorf("ExpireSessions: error %v, %d sessions left; want only the one made a minute ahead", err, count())
	}
}

func TestSeeSourceUserUpdatesNamesAndRole(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	first, _, err := s.SeeSourceUser(ctx, SourceLDAP, "guid-1", Listed{Name: "Pat Host", SignIn: "pat", Role: RoleHost}, t0)
	if err != nil || first.Role != RoleHost || first.SignIn != "pat" || first.Password != "" || first.MustChange {
		t.Fatalf("the user after the first directory sign-in: %+v, error %v, want role Host, sign-in name pat and no password", first, err)
	}
	if err := s.SetUserSites(ctx, first.ID, []string{"NYC"}); err != nil {
		t.Fatal(err)
	}
	// The names and the role come from the source; the sites are managed in
	// the app.
	again, _, err := s.SeeSourceUser(ctx, SourceLDAP, "guid-1", Listed{Name: "Pat Host-Smith", SignIn: "pat.smith", Role: RoleAdministrator}, t0.Add(time.Hour))
	if err != nil || again.ID != first.ID || again.Name != "Pat Host-Smith" || again.SignIn != "pat.smith" || !again.Administrator() || !slices.Equal(again.Sites, []string{"NYC"}) {
		t.Errorf("the user after the second directory sign-in: %+v, error %v, want the same id with the new name, sign-in name and role, and sites [NYC]", again, err)
	}
	// Only a local account has a password.
	if err := s.SetUserPassword(ctx, first.ID, "hash", true, ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("SetUserPassword for a directory user: error %v, want ErrNotFound", err)
	}
	if err := s.SetUserRole(ctx, first.ID, RoleHost); !errors.Is(err, ErrNotFound) {
		t.Errorf("SetUserRole for a directory user: error %v, want ErrNotFound", err)
	}
}

func TestVisitsFilterLimitsHostToAssignedSites(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	f.checkIn(t, 1, "Ada Lovelace", t0)
	for name, tt := range map[string]struct {
		sites []string
		want  int
	}{
		"an Administrator":        {nil, 1},
		"a Host of NYC and STL":   {[]string{"NYC", "STL"}, 1},
		"a Host of STL only":      {[]string{"STL"}, 0},
		"a Host without any site": {[]string{}, 0},
	} {
		list, err := f.Visits(ctx, Filter{Sites: tt.sites})
		if err != nil || len(list) != tt.want {
			t.Errorf("visits listed for %s: %d visits, error %v (one visit exists, at NYC)", name, len(list), err)
		}
	}
}

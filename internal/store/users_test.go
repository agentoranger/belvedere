package store

import (
	"errors"
	"slices"
	"testing"
	"time"
)

func TestTheFirstUserIsMadeOnceAndPutBack(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	made, err := s.EnsureFirstUser(ctx, "admin", "hash-1", t0)
	if err != nil || !made {
		t.Fatalf("made %v, %v", made, err)
	}
	if made, err = s.EnsureFirstUser(ctx, "admin", "hash-2", t0); err != nil || made {
		t.Fatalf("a second first user: %v, %v", made, err)
	}
	first, err := s.UserBySubject(ctx, SourceLocal, "admin")
	if err != nil || !first.Administrator() || !first.MustChange || first.Password != "hash-1" || first.Disabled {
		t.Fatalf("the first user: %+v, %v", first, err)
	}
	if given, err := s.GivenPasswords(ctx); err != nil || !given {
		t.Errorf("a given password is not reported: %v, %v", given, err)
	}

	// The account chooses a password and a second factor, and signs in.
	if err := s.SetUserPassword(ctx, first.ID, "hash-own", false, ""); err != nil {
		t.Fatal(err)
	}
	if err := s.SetUserTOTP(ctx, first.ID, []byte("a key"), 10); err != nil {
		t.Fatal(err)
	}
	if given, _ := s.GivenPasswords(ctx); given {
		t.Error("a chosen password is reported as given")
	}
	session, err := s.CreateSession(ctx, first, t0)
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
		t.Errorf("the account put back: %+v, %v", back, err)
	}
	if _, err := s.Session(ctx, session, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("the session of before: %v", err)
	}
}

func TestLocalUsers(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	if _, err := s.EnsureFirstUser(ctx, "admin", "hash", t0); err != nil {
		t.Fatal(err)
	}
	admin, _ := s.UserBySubject(ctx, SourceLocal, "admin")
	host, err := s.CreateLocalUser(ctx, "Jo.Host", "Jo Host", RoleHost, "hash-jo", t0)
	if err != nil || host.Subject != "jo.host" || host.Role != RoleHost || !host.MustChange || host.Sites != nil {
		t.Fatalf("the new account: %+v, %v", host, err)
	}
	if _, err := s.CreateLocalUser(ctx, "jo.host", "Another Jo", RoleHost, "hash", t0); !errors.Is(err, ErrTaken) {
		t.Errorf("a second account of the name: %v", err)
	}

	// A Host has access to the assigned sites, an Administrator to every
	// site.
	if host.Allows("NYC") || !admin.Allows("NYC") {
		t.Error("who reaches NYC before any site is assigned")
	}
	if err := s.SetUserSites(ctx, host.ID, []string{"STL", "NYC", "NYC"}); err != nil {
		t.Fatal(err)
	}
	host, _ = s.User(ctx, host.ID)
	if !slices.Equal(host.Sites, []string{"NYC", "STL"}) || !host.Allows("STL") || host.Allows("PIT") {
		t.Errorf("the sites: %v", host.Sites)
	}
	if err := s.SetUserSites(ctx, host.ID, nil); err != nil {
		t.Fatal(err)
	}
	if host, _ = s.User(ctx, host.ID); host.Sites != nil {
		t.Errorf("the sites after none were chosen: %v", host.Sites)
	}
	if err := s.SetUserSites(ctx, 999, []string{"NYC"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("sites of nobody: %v", err)
	}

	list, err := s.Users(ctx)
	if err != nil || len(list) != 2 {
		t.Fatalf("%d users, %v", len(list), err)
	}
}

func TestTheLastLocalAdministratorStays(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	if _, err := s.EnsureFirstUser(ctx, "admin", "hash", t0); err != nil {
		t.Fatal(err)
	}
	admin, _ := s.UserBySubject(ctx, SourceLocal, "admin")
	// An Administrator from Entra ID does not count, because that account
	// cannot sign in when Entra ID is unavailable.
	if _, _, err := s.SeeSourceUser(ctx, SourceOIDC, "subject", Listed{Name: "someone@example.com", Role: RoleAdministrator}, t0); err != nil {
		t.Fatal(err)
	}
	if err := s.SetUserDisabled(ctx, admin.ID, true); !errors.Is(err, ErrLastAdministrator) {
		t.Errorf("disabling the last one: %v", err)
	}
	if err := s.SetUserRole(ctx, admin.ID, RoleHost); !errors.Is(err, ErrLastAdministrator) {
		t.Errorf("demoting the last one: %v", err)
	}
	if still, _ := s.User(ctx, admin.ID); still.Disabled || !still.Administrator() {
		t.Errorf("the refused changes changed something: %+v", still)
	}

	second, err := s.CreateLocalUser(ctx, "second", "Second Admin", RoleAdministrator, "hash", t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetUserDisabled(ctx, admin.ID, true); err != nil {
		t.Errorf("disabling one of two: %v", err)
	}
	if err := s.SetUserRole(ctx, second.ID, RoleHost); !errors.Is(err, ErrLastAdministrator) {
		t.Errorf("demoting the one that is left: %v", err)
	}
}

func TestADisabledUserIsSignedOutAndAChangedPasswordEndsTheOtherSessions(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	if _, err := s.EnsureFirstUser(ctx, "admin", "hash", t0); err != nil {
		t.Fatal(err)
	}
	host, err := s.CreateLocalUser(ctx, "host", "A Host", RoleHost, "hash", t0)
	if err != nil {
		t.Fatal(err)
	}
	here, _ := s.CreateSession(ctx, host, t0)
	there, _ := s.CreateSession(ctx, host, t0)
	if seen, _ := s.User(ctx, host.ID); !seen.SeenAt.Equal(t0) {
		t.Errorf("the last sign-in: %v", seen.SeenAt)
	}

	if err := s.SetUserPassword(ctx, host.ID, "hash-new", false, here); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Session(ctx, here, t0); err != nil {
		t.Errorf("the session that changed the password: %v", err)
	}
	if _, err := s.Session(ctx, there, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("the other session: %v", err)
	}
	if changed, _ := s.User(ctx, host.ID); changed.MustChange || changed.Password != "hash-new" {
		t.Errorf("after the change: %+v", changed)
	}

	// A change made by an Administrator takes effect from the next request.
	if err := s.SetUserSites(ctx, host.ID, []string{"NYC"}); err != nil {
		t.Fatal(err)
	}
	if now, err := s.Session(ctx, here, t0); err != nil || !now.Allows("NYC") {
		t.Errorf("the session after a site was assigned: %+v, %v", now, err)
	}
	if err := s.SetUserDisabled(ctx, host.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Session(ctx, here, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("a disabled user's session: %v", err)
	}
}

func TestASecondFactorsCodeCountsOnce(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	if _, err := s.EnsureFirstUser(ctx, "admin", "hash", t0); err != nil {
		t.Fatal(err)
	}
	admin, _ := s.UserBySubject(ctx, SourceLocal, "admin")
	if err := s.SetUserTOTP(ctx, admin.ID, []byte("key"), 100); err != nil {
		t.Fatal(err)
	}
	for step, want := range map[int64]bool{100: false, 99: false, 101: true} {
		if used, err := s.UseTOTPStep(ctx, admin.ID, step); err != nil || used != want {
			t.Errorf("step %d: %v, %v", step, used, err)
		}
	}
	if used, _ := s.UseTOTPStep(ctx, admin.ID, 101); used {
		t.Error("a step counted twice")
	}
}

func TestASourcesUserFollowsTheSource(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	first, _, err := s.SeeSourceUser(ctx, SourceLDAP, "guid-1", Listed{Name: "Pat Host", SignIn: "pat", Role: RoleHost}, t0)
	if err != nil || first.Role != RoleHost || first.SignIn != "pat" || first.Password != "" || first.MustChange {
		t.Fatalf("the first sign-in: %+v, %v", first, err)
	}
	if err := s.SetUserSites(ctx, first.ID, []string{"NYC"}); err != nil {
		t.Fatal(err)
	}
	// The names and the role come from the source; the sites are managed in
	// the app.
	again, _, err := s.SeeSourceUser(ctx, SourceLDAP, "guid-1", Listed{Name: "Pat Host-Smith", SignIn: "pat.smith", Role: RoleAdministrator}, t0.Add(time.Hour))
	if err != nil || again.ID != first.ID || again.Name != "Pat Host-Smith" || again.SignIn != "pat.smith" || !again.Administrator() || !slices.Equal(again.Sites, []string{"NYC"}) {
		t.Errorf("the second sign-in: %+v, %v", again, err)
	}
	// Only a local account has a password.
	if err := s.SetUserPassword(ctx, first.ID, "hash", true, ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("a password for a directory user: %v", err)
	}
	if err := s.SetUserRole(ctx, first.ID, RoleHost); !errors.Is(err, ErrNotFound) {
		t.Errorf("a role for a directory user: %v", err)
	}
}

func TestAHostsSearchStaysInItsSites(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	f.checkIn(t, 1, "Ada Lovelace", t0)
	for name, tt := range map[string]struct {
		sites []string
		want  int
	}{
		"an Administrator": {nil, 1},
		"a Host here":      {[]string{"NYC", "STL"}, 1},
		"a Host elsewhere": {[]string{"STL"}, 0},
		"a Host nowhere":   {[]string{}, 0},
	} {
		list, err := f.Visits(ctx, Filter{Sites: tt.sites})
		if err != nil || len(list) != tt.want {
			t.Errorf("%s: %d visits, %v", name, len(list), err)
		}
	}
}

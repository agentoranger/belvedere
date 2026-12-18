package store

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

// enrolled registers a tablet and enrolls it, with the key of its browser
// or with nil for a browser that has none. It returns the kiosk and its
// token.
func enrolled(t *testing.T, s *Store, site, label string, key []byte, at time.Time) (Kiosk, string) {
	t.Helper()
	_, code, err := s.CreateKiosk(t.Context(), site, label, at)
	if err != nil {
		t.Fatal(err)
	}
	token, err := s.Enroll(t.Context(), code, key, at)
	if err != nil {
		t.Fatal(err)
	}
	k, err := s.KioskByToken(t.Context(), token)
	if err != nil || !bytes.Equal(k.Key, key) {
		t.Fatalf("kiosk right after enrollment: %+v, error %v, want the key it enrolled with", k, err)
	}
	return k, token
}

// A tablet's browser holds a key. The key belongs to one browser only, it
// lets the tablet obtain a new token, and it stops working when the tablet
// is revoked.
func TestKioskKeyLookupAndReenroll(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	key := bytes.Repeat([]byte{7}, 32)
	// A browser without a key is enrolled without one.
	if k, _ := enrolled(t, s, "NYC", "Side door", nil, t0); k.Key != nil {
		t.Errorf("a kiosk enrolled without a key: %+v, want no key", k)
	}
	if _, err := s.KioskByKey(ctx, key); !errors.Is(err, ErrNotFound) {
		t.Errorf("KioskByKey with a key that no kiosk has: error %v, want ErrNotFound", err)
	}
	first, token := enrolled(t, s, "NYC", "Lobby", key, t0)
	if k, err := s.KioskByKey(ctx, key); err != nil || k.ID != first.ID || !bytes.Equal(k.Key, key) {
		t.Fatalf("KioskByKey after an enrollment with the key: %+v, error %v, want the first kiosk with its key", k, err)
	}

	// A new token for the kiosk invalidates its previous token.
	again, err := s.Reenroll(ctx, first.ID)
	if err != nil || len(again) != 52 || again == token {
		t.Fatalf("Reenroll: token %q, error %v, want a new token of 52 characters", again, err)
	}
	if _, err := s.KioskByToken(ctx, token); !errors.Is(err, ErrNotFound) {
		t.Errorf("KioskByToken with the token that Reenroll replaced: error %v, want ErrNotFound", err)
	}
	if k, err := s.KioskByToken(ctx, again); err != nil || k.ID != first.ID {
		t.Errorf("KioskByToken with the new token: %+v, error %v, want the first kiosk", k, err)
	}

	// A wrong code changes nothing: the kiosk that holds the key keeps it.
	if _, err := s.Enroll(ctx, "WRONGCOD", key, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("Enroll with a wrong code and a key: error %v, want ErrNotFound", err)
	}
	if k, err := s.KioskByKey(ctx, key); err != nil || k.ID != first.ID {
		t.Errorf("KioskByKey after an enrollment with a wrong code sent the key: %+v, error %v, want the first kiosk", k, err)
	}

	// When the same browser enrolls again, only the new row holds the key.
	second, _ := enrolled(t, s, "NYC", "Lobby, again", key, t0)
	if k, err := s.KioskByKey(ctx, key); err != nil || k.ID != second.ID {
		t.Errorf("KioskByKey after the same browser enrolled as a second kiosk: %+v, error %v, want the second kiosk", k, err)
	}
	if k, err := s.KioskByToken(ctx, again); err != nil || k.Key != nil {
		t.Errorf("the kiosk that had the key before: %+v, error %v, want no key", k, err)
	}

	// A revoked tablet has no key, and it cannot obtain a new token.
	if err := s.RevokeKiosk(ctx, second.ID, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.KioskByKey(ctx, key); !errors.Is(err, ErrNotFound) {
		t.Errorf("KioskByKey with the key of a revoked kiosk: error %v, want ErrNotFound", err)
	}
	if _, err := s.Reenroll(ctx, second.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("Reenroll for a revoked kiosk: error %v, want ErrNotFound", err)
	}
	if _, err := s.KioskByKey(ctx, nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("KioskByKey with a nil key: error %v, want ErrNotFound", err)
	}
	// A tablet that has not yet enrolled with its code cannot obtain a token
	// either.
	waiting, _, err := s.CreateKiosk(ctx, "NYC", "Spare", t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Reenroll(ctx, waiting.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("Reenroll for a kiosk that has not enrolled: error %v, want ErrNotFound", err)
	}
}

// An enrollment is all or nothing. When either of its statements fails, the
// tablet is not enrolled, the kiosk that held the browser's key keeps it,
// and the code still works for the next attempt.
func TestFailedEnrollmentChangesNothing(t *testing.T) {
	t.Parallel()
	s, faults := breakable(t)
	ctx := t.Context()
	key := bytes.Repeat([]byte{7}, 32)
	before, _ := enrolled(t, s, "NYC", "Lobby", key, t0)
	_, code, err := s.CreateKiosk(ctx, "NYC", "Lobby, again", t0)
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{"SET device_key = NULL WHERE device_key = ?", "SET token_hash = ?, enrolled_at = ?"} {
		faults.Fail(statement, 0, errBroken)
		if _, err := s.Enroll(ctx, code, key, t0); !errors.Is(err, errBroken) || errors.Is(err, ErrNotFound) {
			t.Errorf("Enroll while the statement with %q fails: error %v, want that error and not ErrNotFound", statement, err)
		}
		if k, err := s.KioskByKey(ctx, key); err != nil || k.ID != before.ID {
			t.Errorf("KioskByKey after the statement with %q failed: %+v, error %v, want the kiosk that held the key before", statement, k, err)
		}
	}
	token, err := s.Enroll(ctx, code, key, t0)
	if err != nil {
		t.Fatalf("Enroll with the same code after two failed attempts: %v", err)
	}
	if k, err := s.KioskByKey(ctx, key); err != nil || k.ID == before.ID || k.Label != "Lobby, again" {
		t.Errorf("KioskByKey after the enrollment that worked: %+v, error %v, want the kiosk \"Lobby, again\"", k, err)
	}
	if k, err := s.KioskByToken(ctx, token); err != nil || !bytes.Equal(k.Key, key) {
		t.Errorf("KioskByToken after the enrollment that worked: %+v, error %v, want the kiosk with its key", k, err)
	}
}

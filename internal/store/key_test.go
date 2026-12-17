package store

import (
	"bytes"
	"errors"
	"testing"
)

// A tablet's browser holds a key. The key belongs to one browser only, it
// lets the tablet obtain a new token, and it stops working when the tablet
// is revoked.
func TestKioskKeyLookupAndReenroll(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	enroll := func(label string) (Kiosk, string) {
		t.Helper()
		_, code, err := s.CreateKiosk(ctx, "NYC", label, t0)
		if err != nil {
			t.Fatal(err)
		}
		token, err := s.Enroll(ctx, code, t0)
		if err != nil {
			t.Fatal(err)
		}
		k, err := s.KioskByToken(ctx, token)
		if err != nil || k.Key != nil {
			t.Fatalf("kiosk right after enrollment: %+v, error %v, want no key", k, err)
		}
		return k, token
	}
	key := bytes.Repeat([]byte{7}, 32)
	first, token := enroll("Lobby")
	if _, err := s.KioskByKey(ctx, key); !errors.Is(err, ErrNotFound) {
		t.Errorf("KioskByKey with a key that no kiosk has: error %v, want ErrNotFound", err)
	}
	if err := s.SetKioskKey(ctx, first.ID, key); err != nil {
		t.Fatal(err)
	}
	if k, err := s.KioskByKey(ctx, key); err != nil || k.ID != first.ID || !bytes.Equal(k.Key, key) {
		t.Fatalf("KioskByKey after SetKioskKey: %+v, error %v, want the first kiosk with its key", k, err)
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

	// When the same browser enrolls again, only the new row holds the key.
	second, _ := enroll("Lobby, again")
	if err := s.SetKioskKey(ctx, second.ID, key); err != nil {
		t.Fatal(err)
	}
	if k, err := s.KioskByKey(ctx, key); err != nil || k.ID != second.ID {
		t.Errorf("KioskByKey after the key was set on a second kiosk: %+v, error %v, want the second kiosk", k, err)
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
	// The same applies to a tablet that has not yet enrolled with its code.
	waiting, _, err := s.CreateKiosk(ctx, "NYC", "Spare", t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Reenroll(ctx, waiting.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("Reenroll for a kiosk that has not enrolled: error %v, want ErrNotFound", err)
	}
	if err := s.SetKioskKey(ctx, waiting.ID, key); err != nil {
		t.Fatal(err)
	}
	if _, err := s.KioskByKey(ctx, key); !errors.Is(err, ErrNotFound) {
		t.Errorf("KioskByKey with a key set on a kiosk that has not enrolled: error %v, want ErrNotFound", err)
	}
}

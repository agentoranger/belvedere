package store

import (
	"bytes"
	"errors"
	"testing"
)

// A tablet's browser holds a key. The key belongs to one browser only, it
// lets the tablet obtain a new token, and it stops working when the tablet
// is revoked.
func TestATabletsKey(t *testing.T) {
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
			t.Fatalf("a tablet that was just enrolled: %+v, %v", k, err)
		}
		return k, token
	}
	key := bytes.Repeat([]byte{7}, 32)
	first, token := enroll("Lobby")
	if _, err := s.KioskByKey(ctx, key); !errors.Is(err, ErrNotFound) {
		t.Errorf("a key nobody holds: %v", err)
	}
	if err := s.SetKioskKey(ctx, first.ID, key); err != nil {
		t.Fatal(err)
	}
	if k, err := s.KioskByKey(ctx, key); err != nil || k.ID != first.ID || !bytes.Equal(k.Key, key) {
		t.Fatalf("the kiosk of the key: %+v, %v", k, err)
	}

	// A new token for the kiosk invalidates its previous token.
	again, err := s.Reenroll(ctx, first.ID)
	if err != nil || len(again) != 52 || again == token {
		t.Fatalf("a new token: %q, %v", again, err)
	}
	if _, err := s.KioskByToken(ctx, token); !errors.Is(err, ErrNotFound) {
		t.Errorf("the token the kiosk had: %v", err)
	}
	if k, err := s.KioskByToken(ctx, again); err != nil || k.ID != first.ID {
		t.Errorf("the new token: %+v, %v", k, err)
	}

	// When the same browser enrolls again, only the new row holds the key.
	second, _ := enroll("Lobby, again")
	if err := s.SetKioskKey(ctx, second.ID, key); err != nil {
		t.Fatal(err)
	}
	if k, err := s.KioskByKey(ctx, key); err != nil || k.ID != second.ID {
		t.Errorf("the kiosk of a key that moved: %+v, %v", k, err)
	}
	if k, err := s.KioskByToken(ctx, again); err != nil || k.Key != nil {
		t.Errorf("the row that held the key before: %+v, %v", k, err)
	}

	// A revoked tablet has no key, and it cannot obtain a new token.
	if err := s.RevokeKiosk(ctx, second.ID, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.KioskByKey(ctx, key); !errors.Is(err, ErrNotFound) {
		t.Errorf("a revoked tablet's key: %v", err)
	}
	if _, err := s.Reenroll(ctx, second.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("a new token for a revoked tablet: %v", err)
	}
	if _, err := s.KioskByKey(ctx, nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("no key: %v", err)
	}
	// The same applies to a tablet that has not yet enrolled with its code.
	waiting, _, err := s.CreateKiosk(ctx, "NYC", "Spare", t0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Reenroll(ctx, waiting.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("a new token for a tablet that was never enrolled: %v", err)
	}
	if err := s.SetKioskKey(ctx, waiting.ID, key); err != nil {
		t.Fatal(err)
	}
	if _, err := s.KioskByKey(ctx, key); !errors.Is(err, ErrNotFound) {
		t.Errorf("a key on a tablet that was never enrolled: %v", err)
	}
}

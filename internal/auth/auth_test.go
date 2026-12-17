package auth

import (
	"strings"
	"testing"
	"time"
)

func TestAPasswordChecksAgainstItsHash(t *testing.T) {
	t.Parallel()
	p := Passwords{Rounds: 1000}
	stored, err := p.Hash("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(stored, "pbkdf2-sha256$1000$") {
		t.Errorf("the stored form: %s", stored)
	}
	if !p.Check(stored, "correct horse battery") {
		t.Error("the password does not check")
	}
	// Check uses the rounds stored in the hash, not its own setting.
	if !(Passwords{Rounds: 5}).Check(stored, "correct horse battery") {
		t.Error("a hash of other rounds does not check")
	}
	for _, wrong := range []string{"", "correct horse batterY", "correct horse battery "} {
		if p.Check(stored, wrong) {
			t.Errorf("%q checks", wrong)
		}
	}
	again, _ := p.Hash("correct horse battery")
	if again == stored {
		t.Error("two hashes of one password are the same: no salt")
	}
	for _, broken := range []string{"", "plain", "pbkdf2-sha256$0$AAAA$AAAA", "md5$1$AAAA$AAAA", "pbkdf2-sha256$1000$!!$AAAA", "pbkdf2-sha256$1000$AAAA$"} {
		if p.Check(broken, "") || p.Check(broken, "anything") {
			t.Errorf("the stored form %q checks", broken)
		}
	}
}

func TestAcceptable(t *testing.T) {
	t.Parallel()
	for password, ok := range map[string]bool{
		"twelve chars":            true,
		"short":                   false,
		DefaultPassword:           false,
		strings.Repeat("x", 128):  true,
		strings.Repeat("x", 129):  false,
		"élève de douze":          true,
		"bad \xff text, long one": false,
	} {
		if problem := Acceptable(password); (problem == "") != ok {
			t.Errorf("%q: %q", password, problem)
		}
	}
}

// The test vectors of RFC 6238, appendix B, for SHA-1, truncated to six
// digits.
func TestCodesAreRFC6238s(t *testing.T) {
	t.Parallel()
	key := []byte("12345678901234567890")
	for at, want := range map[int64]string{
		59:          "287082",
		1111111109:  "081804",
		1111111111:  "050471",
		1234567890:  "005924",
		2000000000:  "279037",
		20000000000: "353130",
	} {
		if got := Code(key, time.Unix(at, 0)); got != want {
			t.Errorf("at %d: %s, want %s", at, got, want)
		}
	}
}

func TestACodeWorksOnceAndNearItsTime(t *testing.T) {
	t.Parallel()
	key := NewKey()
	now := time.Unix(1_800_000_000, 0)
	present := now.Unix() / 30
	tests := []struct {
		name  string
		typed string
		last  int64
		step  int64
		ok    bool
	}{
		{"the present code", Code(key, now), 0, present, true},
		{"with a space, as apps show it", Code(key, now)[:3] + " " + Code(key, now)[3:], 0, present, true},
		{"the code of the step before", Code(key, now.Add(-30*time.Second)), 0, present - 1, true},
		{"the code of the step after", Code(key, now.Add(30*time.Second)), 0, present + 1, true},
		{"a code two steps old", Code(key, now.Add(-60*time.Second)), 0, 0, false},
		{"the present code a second time", Code(key, now), present, 0, false},
		{"an earlier code after a later one", Code(key, now.Add(-30*time.Second)), present, 0, false},
		{"no code", "", 0, 0, false},
		{"five digits", "12345", 0, 0, false},
	}
	for _, tt := range tests {
		step, ok := Verify(key, tt.typed, now, tt.last)
		if ok != tt.ok || step != tt.step {
			t.Errorf("%s: step %d, %v", tt.name, step, ok)
		}
	}
}

func TestAKeyAsTextAndAsAURI(t *testing.T) {
	t.Parallel()
	key := NewKey()
	text := KeyText(key)
	if len(text) != 32 || strings.Contains(text, "=") {
		t.Errorf("the key's text: %q", text)
	}
	back, err := ParseKey(" " + strings.ToLower(text[:16]) + " " + text[16:])
	if err != nil || string(back) != string(key) {
		t.Errorf("the key read back: %v", err)
	}
	if _, err := ParseKey("not a key"); err == nil {
		t.Error("anything parses as a key")
	}
	uri := KeyURI("Visitor kiosk", "admin", key)
	if uri != "otpauth://totp/Visitor%20kiosk:admin?issuer=Visitor+kiosk&secret="+text {
		t.Errorf("the URI: %s", uri)
	}
}

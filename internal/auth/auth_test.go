package auth

import (
	"strings"
	"testing"
	"time"
)

func TestPasswordHashAndCheck(t *testing.T) {
	t.Parallel()
	p := Passwords{Rounds: 1000}
	stored, err := p.Hash("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(stored, "pbkdf2-sha256$1000$") {
		t.Errorf("Hash returned %s, want the prefix pbkdf2-sha256$1000$", stored)
	}
	if !p.Check(stored, "correct horse battery") {
		t.Error("Check rejected the correct password")
	}
	// Check uses the rounds stored in the hash, not its own setting.
	if !(Passwords{Rounds: 5}).Check(stored, "correct horse battery") {
		t.Error("Check with a different Rounds setting rejected the correct password")
	}
	for _, wrong := range []string{"", "correct horse batterY", "correct horse battery "} {
		if p.Check(stored, wrong) {
			t.Errorf("Check accepted the wrong password %q", wrong)
		}
	}
	again, _ := p.Hash("correct horse battery")
	if again == stored {
		t.Error("two hashes of the same password are identical: the hash is not salted")
	}
	for _, broken := range []string{"", "plain", "pbkdf2-sha256$0$AAAA$AAAA", "md5$1$AAAA$AAAA", "pbkdf2-sha256$1000$!!$AAAA", "pbkdf2-sha256$1000$AAAA$"} {
		if p.Check(broken, "") || p.Check(broken, "anything") {
			t.Errorf("Check accepted a password for the malformed stored hash %q", broken)
		}
	}

	// One round is the weakest stored form that still verifies.
	weak, err := (Passwords{Rounds: 1}).Hash("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !p.Check(weak, "correct horse battery") {
		t.Errorf("Check rejected the correct password for the stored hash %s, which has one round", weak)
	}
	// An unparsable form never matches, even where its readable parts hash
	// the password. The cut hash keeps 40 characters (the key's first 30
	// bytes) and ends in a character outside base64.
	parts := strings.Split(stored, "$")
	for name, broken := range map[string]string{
		"a fifth part":     stored + "$more",
		"another scheme":   "pbkdf2-sha512$" + strings.Join(parts[1:], "$"),
		"zero rounds":      strings.Replace(weak, "$1$", "$0$", 1),
		"negative rounds":  strings.Replace(weak, "$1$", "$-1$", 1),
		"a hash cut short": stored[:len(stored)-3] + "!",
	} {
		if p.Check(broken, "correct horse battery") {
			t.Errorf("Check accepted the correct password for a stored hash with %s: %s", name, broken)
		}
	}
}

// A password that any earlier release stored still signs its user in: after an
// update that read another form, no local account could. The stored text was
// computed outside this program. Its salt and its key both contain + and /,
// the characters in which the alphabets of base64 differ.
func TestCheckAcceptsThePasswordsThatEveryReleaseStored(t *testing.T) {
	t.Parallel()
	const stored = "pbkdf2-sha256$1000$AG147/9Du5lwwgwR+vQonQ$pfkUjf4jUto/H/p5cR7SN+ki/WW5emjIlGQTaHa4GNI"
	for password, want := range map[string]bool{"correct horse battery": true, "correct horse batterY": false} {
		if got := (Passwords{}).Check(stored, password); got != want {
			t.Errorf("Check of %s with the password %q: %v, want %v", stored, password, got, want)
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
			t.Errorf("Acceptable(%q) returned the problem %q, so acceptable is %v; want acceptable %v", password, problem, problem == "", ok)
		}
	}
}

// RFC 6238 appendix B vectors for SHA-1, truncated to six digits.
func TestCodeMatchesRFC6238Vectors(t *testing.T) {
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
			t.Errorf("Code at Unix time %d: %s, want %s", at, got, want)
		}
	}
}

func TestVerifyAcceptsCodeOnceWithinOneStep(t *testing.T) {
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
		{"current code", Code(key, now), 0, present, true},
		{"current code with a space, as authenticator apps display it", Code(key, now)[:3] + " " + Code(key, now)[3:], 0, present, true},
		{"code of the previous step", Code(key, now.Add(-30*time.Second)), 0, present - 1, true},
		{"code of the next step", Code(key, now.Add(30*time.Second)), 0, present + 1, true},
		{"code two steps old", Code(key, now.Add(-60*time.Second)), 0, 0, false},
		{"current code used a second time", Code(key, now), present, 0, false},
		{"code of the previous step after the current code was used", Code(key, now.Add(-30*time.Second)), present, 0, false},
		{"empty code", "", 0, 0, false},
		{"five digits", "12345", 0, 0, false},
	}
	for _, tt := range tests {
		step, ok := Verify(key, tt.typed, now, tt.last)
		if ok != tt.ok || step != tt.step {
			t.Errorf("%s: Verify returned step %d, ok %v", tt.name, step, ok)
		}
	}
}

func TestKeyTextParseKeyAndKeyURI(t *testing.T) {
	t.Parallel()
	key := NewKey()
	text := KeyText(key)
	if len(text) != 32 || strings.Contains(text, "=") {
		t.Errorf("KeyText returned %q, want 32 characters without padding", text)
	}
	back, err := ParseKey(" " + strings.ToLower(text[:16]) + " " + text[16:])
	if err != nil || string(back) != string(key) {
		t.Errorf("ParseKey of the key's text, partly lowercase and with spaces, did not return the key: error %v", err)
	}
	if _, err := ParseKey("not a key"); err == nil {
		t.Error("ParseKey accepted \"not a key\"")
	}
	uri := KeyURI("Visitor kiosk", "admin", key)
	if uri != "otpauth://totp/Visitor%20kiosk:admin?issuer=Visitor+kiosk&secret="+text {
		t.Errorf("KeyURI returned an unexpected URI: %s", uri)
	}
}

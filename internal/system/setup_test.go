package system

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// desk returns the service's side of the hand-over and the folder of root's
// answers.
func desk(t *testing.T) (*Desk, string) {
	t.Helper()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	answers := t.TempDir()
	d, err := Open(root, answers, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d, answers
}

// issue puts a new setup code in force and returns it and the file.
func issue(t *testing.T, answers string, now time.Time) (code, file string) {
	t.Helper()
	code, body, err := NewSetup(now)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(answers, SetupFile), body, 0o644); err != nil {
		t.Fatal(err)
	}
	return code, string(body)
}

func TestSetupCodeWorksForItsTimeAsAPersonTypesIt(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)
	d, answers := desk(t)
	if _, works := d.Setup("", now); works {
		t.Error("an empty code works before root has issued any")
	}
	code, file := issue(t, answers, now)
	if !regexp.MustCompile(`^([A-Z2-7]{4}-){3}[A-Z2-7]{4}$`).MatchString(code) {
		t.Fatalf("the setup code is %q, want four groups of four characters", code)
	}
	plain := strings.ReplaceAll(code, "-", "")
	digest, works := d.Setup(code, now)
	if !works || !strings.Contains(file, digest) {
		t.Fatalf("the code just issued: digest %s, works %v; want it to work and its digest in the file %s", digest, works, file)
	}
	// Only the digest is stored.
	if stored := strings.ToUpper(file); strings.Contains(stored, plain) || strings.Contains(stored, plain[:4]+"-") {
		t.Errorf("the file that root writes holds the code %s: %s", code, file)
	}
	for how, typed := range map[string]string{
		"in lower case": strings.ToLower(code), "without hyphens": plain, "with spaces": " " + strings.ReplaceAll(code, "-", " ") + "\t",
	} {
		if same, works := d.Setup(typed, now); !works || same != digest {
			t.Errorf("the code typed %s: digest %s, works %v; want the digest %s and that it works", how, same, works, digest)
		}
	}
	for why, typed := range map[string]string{
		"a character short": code[:len(code)-1], "a character long": code + "A", "empty": "", "its own digest": digest,
	} {
		if _, works := d.Setup(typed, now); works {
			t.Errorf("a code that is %s works: %q", why, typed)
		}
	}
	for after, want := range map[time.Duration]bool{
		SetupLife - time.Nanosecond: true, SetupLife: false, time.Hour: false,
		// The clock was set back since.
		-time.Nanosecond: false, -24 * time.Hour: false,
	} {
		if _, works := d.Setup(code, now.Add(after)); works != want {
			t.Errorf("the code %v after it was issued: works %v, want %v", after, works, want)
		}
	}
}

func TestNewSetupCodeEndsTheOneBefore(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 27, 9, 0, 0, 0, time.UTC)
	d, answers := desk(t)
	first, _ := issue(t, answers, now)
	second, _ := issue(t, answers, now)
	if _, works := d.Setup(first, now); works {
		t.Error("the first setup code still works after a second was issued")
	}
	if _, works := d.Setup(second, now); !works {
		t.Error("the second setup code does not work")
	}
	// A file that no longer reads confirms no code.
	if err := os.WriteFile(filepath.Join(answers, SetupFile), []byte("{"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, works := d.Setup(second, now); works {
		t.Error("a setup code works while the file that confirms it does not read")
	}
}

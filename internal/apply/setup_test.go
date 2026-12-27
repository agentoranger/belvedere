package apply

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/agentoranger/belvedere/internal/system"
)

// The code on the console is the one that the service then takes, and it ends
// the one before. Neither the database nor another program is needed.
func TestSetupPrintsTheCodeThatTheServiceTakes(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	root, err := os.OpenRoot(b.paths.Data)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	desk, err := system.Open(root, b.paths.Answers, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	earlier := ""
	for range 2 {
		answer := b.ask("setup")
		found := regexp.MustCompile(`(?m)^Setup code: (\S+)$`).FindStringSubmatch(answer)
		if found == nil || !strings.Contains(answer, "within 10 minutes") || len(b.ran) != 0 {
			t.Fatalf("visitor system setup: %q, programs run %q; want a code on its own line, its time and no program", answer, b.ran)
		}
		if _, works := desk.Setup(found[1], noon); !works {
			t.Errorf("the service does not take the code %s", found[1])
		}
		if _, works := desk.Setup(earlier, noon); works {
			t.Errorf("the service still takes the code %s after the next was issued", earlier)
		}
		earlier = found[1]
	}
	file := filepath.Join(b.paths.Answers, system.SetupFile)
	if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0o644 {
		t.Errorf("the file with the code's digest: %v, error %v; want one that the service can read and only root can write", info, err)
	}

	// A code that is not in force is not shown.
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(file, 0o755); err != nil {
		t.Fatal(err)
	}
	if answer, err := question(t.Context(), b.paths, b.tools(), []string{"setup"}, noon); err == nil || answer != "" || !strings.HasPrefix(err.Error(), "no setup code was issued: ") {
		t.Errorf("visitor system setup that cannot write its file: %q, error %v; want no text and the reason", answer, err)
	}
}

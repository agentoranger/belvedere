package apply

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/system"
)

// What becomes of a change that an earlier run left depends on three things
// alone: whether that run proved it, which gives its journal a deadline;
// whether a browser confirmed it, which the request says by a serial that
// reaches the journal's; and the time against the deadline. A confirmation
// counts whenever the root job reads it, and the deadline itself is too late.
func TestChangeLeftByAnEarlierRunIsKeptWaitsOrIsUndone(t *testing.T) {
	t.Parallel()
	const (
		keeps       = "kept"
		waits       = "waits"
		unconfirmed = "Failed to keep the web server change: no browser confirmed it within 3 minutes. The previous settings were restored."
		interrupted = "Failed to apply the web server change: it was interrupted. The previous settings were restored."
		earlier     = "the earlier configuration\n"
		placed      = "the new configuration\n"
		serial      = 9
	)
	deadline := noon.Add(system.ConfirmWithin)
	for _, c := range []struct {
		what      string
		proven    bool
		confirmed int64
		at        time.Time
		want      string
	}{
		{"confirmed before the deadline", true, serial, deadline.Add(-time.Second), keeps},
		{"confirmed, and read an hour after the deadline", true, serial, deadline.Add(time.Hour), keeps},
		{"a later change confirmed", true, serial + 1, deadline.Add(-time.Second), keeps},
		{"only an earlier change confirmed, before the deadline", true, serial - 1, deadline.Add(-time.Second), waits},
		{"not confirmed, a second before the deadline", true, 0, deadline.Add(-time.Second), waits},
		{"not confirmed, at the deadline", true, 0, deadline, unconfirmed},
		{"only an earlier change confirmed, after the deadline", true, serial - 1, deadline.Add(time.Second), unconfirmed},
		{"never proven", false, 0, noon, interrupted},
		{"never proven, whatever was confirmed", false, serial, noon, interrupted},
	} {
		t.Run(c.what, func(t *testing.T) {
			t.Parallel()
			b := newBox(t)
			config := filepath.Join(b.paths.Web, configFile)
			b.write(config, earlier)
			before, after := system.Defaults().Web, system.Defaults().Web
			after.HTTP3 = true
			j, _, err := begin(b.paths, &state{Active: &before}, serial, after, []kept{{Path: config}})
			if err != nil {
				t.Fatal(err)
			}
			if c.proven {
				j.Deadline = deadline
				if err := j.write(b.paths); err != nil {
					t.Fatal(err)
				}
			}
			b.write(config, placed)

			st := &state{Active: &after}
			st.settle(t.Context(), b.paths, b.tools(), system.Request{Serial: serial + 1, Confirm: c.confirmed}, c.at)
			left, restarted := readJournal(b.paths), strings.Contains(strings.Join(b.ran, "\n"), "rc-service caddy restart")
			switch c.want {
			case keeps:
				if left != nil || b.config() != placed || st.Problem != "" || st.Pending != nil || restarted || !st.Active.HTTP3 {
					t.Errorf("journal %+v, configuration %q, problem %q, waiting %+v, restarted %t: want the change kept and nothing else", left, b.config(), st.Problem, st.Pending, restarted)
				}
			case waits:
				if left == nil || b.config() != placed || st.Problem != "" || restarted || !st.Active.HTTP3 ||
					st.Pending == nil || st.Pending.Serial != serial || !st.Pending.Deadline.Equal(deadline) {
					t.Errorf("journal %+v, configuration %q, problem %q, waiting %+v, restarted %t: want the change in force and waiting until its deadline", left, b.config(), st.Problem, st.Pending, restarted)
				}
			default:
				if left != nil || b.config() != earlier || st.Problem != c.want || st.Pending != nil || !restarted || st.Active.HTTP3 ||
					!st.Since.Equal(c.at) || st.Tried != digest(after) {
					t.Errorf("journal %+v, configuration %q, problem %q since %s, waiting %+v, restarted %t: want the earlier files and choices back, a restart, and the problem %q with this run's time and the choices marked as tried",
						left, b.config(), st.Problem, st.Since, st.Pending, restarted, c.want)
				}
			}
		})
	}
}

// A count of requests that started again, as after the request file was
// removed, forgets the retry that the earlier count recorded: choices that
// failed are tried again once they are saved again under the new count.
func TestRetryCountsAgainAfterTheRequestsStartedAgain(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.run(noon)
	web := system.Defaults().Web
	web.TLS12 = true
	b.refuse = true
	// Tried, and twice more because it was saved again: the last retry is
	// recorded under serial 3.
	for minute := 1; minute <= 3; minute++ {
		b.save(web)
		if ran := b.run(noon.Add(time.Duration(minute) * time.Minute)); !strings.Contains(ran, "caddy validate") {
			t.Fatalf("save %d of choices that the web server refuses ran %q, want them tried", minute, ran)
		}
	}
	if err := os.Remove(filepath.Join(b.paths.Data, system.Folder, system.RequestFile)); err != nil {
		t.Fatal(err)
	}
	// The same choices under a new count, before any run: a first save, which
	// asks for nothing that was not tried, and a second, which asks again.
	b.save(web)
	b.save(web)
	if request := b.desk.Request(); request.Serial != 2 || request.Retry != 2 {
		t.Fatalf("the request under the new count has serial %d and asks again at %d, want 2 and 2", request.Serial, request.Retry)
	}
	if ran := b.run(noon.Add(4 * time.Minute)); !strings.Contains(ran, "caddy validate") {
		t.Errorf("choices saved again under a count that started again ran %q, want them tried again", ran)
	}
	if ran := b.run(noon.Add(5 * time.Minute)); ran != "" {
		t.Errorf("the run after that ran %q, want no program: the retry was answered", ran)
	}
}

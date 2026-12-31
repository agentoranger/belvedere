package admin

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/storetest"
)

// A checkpoint a reader holds up is a problem; it succeeds once the reader
// is done.
func TestCheckpointHeldUpIsReportedAsProblem(t *testing.T) {
	t.Parallel()
	// The shortest lock wait, so the test waits one second.
	f := installOn(t, true, func(path string) *store.Store {
		tuning := `{"synchronous":"FULL","cache_mb":2,"busy_seconds":1,"checkpoint_pages":1000}`
		if err := os.WriteFile(filepath.Join(filepath.Dir(path), "database.json"), []byte(tuning), 0o600); err != nil {
			t.Fatal(err)
		}
		return storetest.Open(t, path, store.Open)
	})
	session := f.signIn()
	f.checkIn(1, "Jane Doe", "Acme", f.now)
	other, err := sql.Open("sqlite", "file:"+f.path+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	reader, err := other.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var events int
	if err := reader.QueryRow("SELECT COUNT(*) FROM event").Scan(&events); err != nil {
		t.Fatal(err)
	}
	// A write after the reader started: the checkpoint cannot empty the WAL
	// while the reader needs its earlier state.
	f.checkIn(2, "Joe Bloggs", "Acme", f.now)
	run := func() *httptest.ResponseRecorder {
		return f.request("POST", "/admin/database/run", session, url.Values{"action": {store.Checkpoint}})
	}
	const heldUp = `role="alert">Failed to complete the checkpoint: the write-ahead log was in use. Try again.`
	if w := run(); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), heldUp) {
		t.Errorf("a checkpoint while another connection reads: status %d, body %s; want 409 and the alert %q", w.Code, w.Body, heldUp)
	}
	if logs := f.logs.String(); !strings.Contains(logs, `"refused":"Failed to complete the checkpoint`) {
		t.Errorf("the log of a checkpoint that was held up lacks the refusal: %s", logs)
	}
	if err := reader.Rollback(); err != nil {
		t.Fatal(err)
	}
	const done = `role="status">Successfully completed the checkpoint.`
	if w := run(); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), done) {
		t.Errorf("a checkpoint after the reader finished: status %d, body %s; want 200 and the status %q", w.Code, w.Body, done)
	}
}

func TestDatabasePage(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	f.checkIn(1, "Jane Doe", "Acme", f.now)

	body := f.request("GET", "/admin/database", session, nil).Body.String()
	for _, want := range []string{"<dt>Journal</dt><dd>WAL</dd>", "<dt>Synchronous</dt><dd>FULL</dd>", "<dt>Secure delete</dt><dd>Enabled.", "<dt>Busy timeout</dt><dd>5,000 ms</dd>", `value="FULL" checked`, "THREADSAFE"} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if strings.Contains(body, "Restart service") {
		t.Error("the page offers \"Restart service\" although no saved setting waits for a restart")
	}

	for _, action := range []string{store.Check, store.Checkpoint, store.Optimize, store.Compact} {
		if w := f.request("POST", "/admin/database/run", session, url.Values{"action": {action}}); w.Code != http.StatusOK || strings.Contains(w.Body.String(), `role="status"></p>`) {
			t.Errorf("database maintenance action %s: status %d, want 200 with a status message; body %s", action, w.Code, w.Body)
		}
	}
	if w := f.request("POST", "/admin/database/run", session, url.Values{"action": {"drop"}}); w.Code != http.StatusBadRequest {
		t.Errorf("unknown database maintenance action: status %d, want 400", w.Code)
	}
	// The record is unchanged.
	if report, err := f.store.Verify(t.Context(), nil); err != nil || !report.OK() {
		t.Errorf("Verify after the maintenance actions: report %+v, error %v, want an OK report", report, err)
	}

	// Valid tuning is saved for the next start.
	tuning := url.Values{"synchronous": {"NORMAL"}, "cache": {"32"}, "busy": {"10"}, "checkpoint": {"4000"}}
	w := f.request("POST", "/admin/database", session, tuning)
	open, next := f.store.Tuning()
	if w.Code != http.StatusOK || open != store.DefaultTuning() || next != (store.Tuning{Synchronous: "NORMAL", CacheMB: 32, BusySeconds: 10, CheckpointPages: 4000}) ||
		!strings.Contains(w.Body.String(), "Restart service") {
		t.Errorf("saving the tuning: status %d, tuning for the next start %+v, want 200, NORMAL, a 32 MB cache, a busy timeout of 10 seconds and 4000 checkpoint pages, the open database unchanged, and \"Restart service\" on the page", w.Code, next)
	}
	for want, edit := range map[string][2]string{
		"must be FULL, EXTRA, or NORMAL": {"synchronous", "OFF"},
		"cache size":                     {"cache", "4096"},
		"between 1 and 60":               {"busy", "0"},
		"checkpoint size":                {"checkpoint", "1"},
	} {
		form := url.Values{"synchronous": {"FULL"}, "cache": {"2"}, "busy": {"5"}, "checkpoint": {"1000"}}
		form.Set(edit[0], edit[1])
		if w := f.request("POST", "/admin/database", session, form); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), want) {
			t.Errorf("expected the error %s: status %d, want 400", want, w.Code)
		}
	}
	// A rejected form comes back as sent. The longest busy timeout is 60 s.
	w = f.request("POST", "/admin/database", session, url.Values{"synchronous": {"EXTRA"}, "cache": {"2"}, "busy": {"61"}, "checkpoint": {"1000"}})
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "between 1 and 60") || !strings.Contains(w.Body.String(), `name="busy" value="61"`) || !strings.Contains(w.Body.String(), `value="EXTRA" checked`) {
		t.Errorf("saving a busy timeout of 61 seconds: status %d, want 400 with \"between 1 and 60\" and the form returned with 61 seconds and EXTRA; body %s", w.Code, w.Body)
	}
	if _, next := f.store.Tuning(); next.CacheMB != 32 {
		t.Errorf("a rejected tuning was saved: %+v", next)
	}
	if !strings.Contains(f.logs.String(), `"changed":"database tuning"`) {
		t.Errorf("the log lacks the saved tuning (\"changed\":\"database tuning\"): %s", f.logs)
	}

	// The tuning takes effect at the restart.
	if w := f.request("POST", "/admin/database/restart", session, url.Values{}); w.Code != http.StatusAccepted || f.restarts != 1 {
		t.Errorf("POST /admin/database/restart: status %d, %d restarts, want 202 and 1 restart", w.Code, f.restarts)
	}
	if !strings.Contains(f.logs.String(), `"changed":"restart"`) {
		t.Errorf("the log lacks the restart (\"changed\":\"restart\"): %s", f.logs)
	}
	f.store.Close()
	again, err := store.Open(t.Context(), f.path)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	facts, err := again.Database(t.Context())
	if err != nil || facts.Synchronous != "NORMAL" || facts.CacheKB != 32000 || facts.BusyTimeout != 10000 || facts.CheckpointPages != 4000 ||
		!facts.SecureDelete || !facts.ForeignKeys || facts.Journal != "WAL" {
		t.Errorf("the database after it was reopened: %+v, error %v, want the saved tuning in effect, with secure delete, foreign keys and WAL", facts, err)
	}
}

// maintained is a store whose maintenance tasks report what a test chose.
type maintained struct {
	Store
	did store.Maintained
}

func (m maintained) Maintain(context.Context, string) (store.Maintained, error) {
	return m.did, nil
}

// Damage the integrity check found is a failure with SQLite's findings on
// the page and in the log. A held-up checkpoint refuses the Checkpoint task
// but is only a remark on a compaction, which did its work.
func TestDatabasePageWordsWhatATaskDid(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	real := f.admin.store
	for _, test := range []struct {
		action string
		did    store.Maintained
		code   int
		want   string
	}{
		{store.Check, store.Maintained{}, 200, `role="status">Successfully completed the integrity check. No problems were found.</p>`},
		{store.Check, store.Maintained{Damage: []string{"Freelist: size is 3 but should be 2", "Page 9: never used"}}, 500,
			`<p class="problem">Integrity check failed: Freelist: size is 3 but should be 2; Page 9: never used. Restore the most recent backup that passes verification.</p>`},
		{store.Check, store.Maintained{Damage: []string{"Page 9: never used"}}, 500, `role="alert">The integrity check failed. Details are displayed on this page.</p>`},
		{store.Optimize, store.Maintained{}, 200, `role="status">Successfully optimized the database.</p>`},
		{store.Checkpoint, store.Maintained{}, 200, `role="status">Successfully completed the checkpoint.</p>`},
		{store.Checkpoint, store.Maintained{HeldUp: true}, 409, `role="alert">Failed to complete the checkpoint: the write-ahead log was in use. Try again.</p>`},
		{store.Compact, store.Maintained{HeldUp: true}, 200, `role="status">Successfully compacted the database. The write-ahead log was in use. Select Checkpoint to finish.</p>`},
		{store.Compact, store.Maintained{Before: 5 << 20, After: 3<<20 + 1023}, 200, `role="status">Successfully compacted the database from 5.0 MB to 3.0 MB.</p>`},
	} {
		f.admin.store = maintained{Store: real, did: test.did}
		f.logs.Reset()
		w := f.request("POST", "/admin/database/run", session, url.Values{"action": {test.action}})
		if w.Code != test.code || !strings.Contains(w.Body.String(), test.want) {
			t.Errorf("the task %s that did %+v: status %d, body %s; want %d and %q", test.action, test.did, w.Code, w.Body, test.code, test.want)
		}
		// A task that worked is logged by name, damage with its findings.
		logs := f.logs.String()
		if done := strings.Contains(logs, `"database":"`+test.action+`"`); done != (test.code != 409) {
			t.Errorf("the task %s that did %+v: named in the log as run: %t; log %s", test.action, test.did, done, logs)
		}
		if found := strings.Contains(logs, `"found":"Integrity check failed: `); found != (test.code == 500) {
			t.Errorf("the task %s that did %+v: damage in the log: %t; log %s", test.action, test.did, found, logs)
		}
		// Only what the service declined is logged as refused. Damage is a
		// failure, and counted as a refusal it would be missed by a search
		// of the log for failures.
		if refused := strings.Contains(logs, `"refused":`); refused != (test.code == 409) {
			t.Errorf("the task %s that did %+v, answered with %d: a \"refused\" field in the log: %t, want one only for 409; log %s", test.action, test.did, test.code, refused, logs)
		}
	}
}

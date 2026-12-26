package notify

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/storetest"
	"github.com/agentoranger/belvedere/internal/web"
)

// Otherwise the list would be replaced by one holding only the person
// rejected last.
func TestTeamsRejectionChangesNothingWhenTheListCannotBeRead(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	// The fixture's service over a database the test can make fail.
	db, faults := storetest.OpenFaulty(t, filepath.Join(t.TempDir(), "visitor.db"), store.OpenWith)
	options := f.options
	options.Store = db
	service, err := New(options)
	if err != nil {
		t.Fatal(err)
	}
	var teams *way
	for _, w := range service.ways {
		if w.name == store.ByTeams {
			teams = w
		}
	}
	teams.took(ctx, "bob@example.com", false)
	stored, err := db.Kept(ctx, missedKey)
	if err != nil || service.Missed(ctx) != 1 {
		t.Fatalf("after Teams rejected one person: Missed %d, error %v, want 1", service.Missed(ctx), err)
	}

	faults.Fail("SELECT value FROM setting WHERE key = ?", 0, errors.New("disk I/O error"))
	teams.took(ctx, "ada@example.com", false)
	if after, err := db.Kept(ctx, missedKey); err != nil || after != stored {
		t.Errorf("the stored list after a rejection during which it could not be read: %s, error %v, want it unchanged: %s", after, err, stored)
	}
	// The same rejection, once the database works, is counted.
	teams.took(ctx, "ada@example.com", false)
	if missed := service.Missed(ctx); missed != 2 {
		t.Errorf("Missed after the rejection was repeated with a database that works: %d, want 2", missed)
	}
}

// The scheduler logs a delivery's error, and a restore reports that of
// clearing the positions. A record that cannot be read is such an error:
// taken for one that holds nothing, the alert email would stay unsent, or a
// restored alert list would stand as the current one, and nobody would know.
func TestRecordThatCannotBeReadFailsTheSkipAndTheAlertEmail(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	db, faults := storetest.OpenFaulty(t, filepath.Join(t.TempDir(), "visitor.db"), store.OpenWith)
	options := f.options
	options.Store = db
	service, err := New(options)
	if err != nil {
		t.Fatal(err)
	}
	broken := errors.New("disk I/O error")
	for name, run := range map[string]func() error{
		"Skip":                         func() error { return service.Skip(ctx) },
		"the check for an alert email": func() error { return service.tell(ctx, service.byMail, true, it) },
	} {
		faults.Fail("SELECT value FROM setting WHERE key = ?", 0, broken)
		if err := run(); !errors.Is(err, broken) {
			t.Errorf("%s while the stored alert list cannot be read: error %v, want the error of the failed read", name, err)
		}
	}
}

// On a full disk, what was sent cannot be recorded as sent. The message goes
// out once all the same, and the next one that differs is sent, as is the same
// one to somebody else.
func TestMessageThatCannotBeRecordedAsSentIsNotRepeated(t *testing.T) {
	t.Parallel()
	for what, test := range map[string]struct {
		// recorded is the statement that records the message as sent.
		recorded string
		happen   func(f *fixture)
	}{
		"an alert":          {"INSERT INTO setting", func(f *fixture) { f.alerts.Set(web.BackupFailed, true) }},
		"an arrival":        {"INSERT INTO setting", func(f *fixture) { f.arrive("NYC", "Ada One", "Nobody Known", "") }},
		"a scheduled guest": {"UPDATE expected_guest", func(f *fixture) { f.expect("Jane Doe", store.Person{Name: "Pat Smith", Mail: pat}) }},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			db, faults := storetest.OpenFaulty(t, filepath.Join(t.TempDir(), "visitor.db"), store.OpenWith)
			f := setupOn(t, db)
			f.deliver()
			seen := len(f.server.Messages())
			test.happen(f)
			full := errors.New("database or disk is full")
			for minute := range 3 {
				faults.Fail(test.recorded, 0, full)
				if err := f.service.Deliver(t.Context(), f.now); !errors.Is(err, full) {
					t.Errorf("minute %d on a full disk: error %v, want that of the message that cannot be recorded", minute+1, err)
				}
				f.now = f.now.Add(time.Minute)
			}
			// There is room again.
			f.deliver()
			f.deliver()
			if got := f.took(&seen); len(got) != 1 {
				t.Errorf("messages sent in three minutes on a full disk and two after them: %+v, want one", got)
			}
			// One that differs from the last is sent, also if it went out before.
			for _, raised := range []bool{true, false, true} {
				f.alerts.Set(web.UpdateFailed, raised)
				f.deliver()
			}
			if got := f.took(&seen); len(got) != 3 {
				t.Errorf("messages after an alert was raised, cleared and raised again: %+v, want three", got)
			}
			for _, person := range []store.Person{{Name: "Pat Smith", Mail: pat}, {Name: "Sam Host", Mail: "sam@example.com"}} {
				f.expect("Ada One", person)
			}
			f.deliver()
			if got := f.took(&seen); len(got) != 2 {
				t.Errorf("messages about a guest whom two people will meet: %+v, want one to each", got)
			}
		})
	}
}

package notify

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/storetest"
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

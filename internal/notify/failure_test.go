package notify

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/storetest"
)

// The list of the people Teams rejected is read, changed and stored again.
// If it cannot be read, a rejection changes nothing: the people who are
// already counted stay counted, and the list is not replaced by one that
// holds only the person rejected last.
func TestTeamsRejectionChangesNothingWhenTheListCannotBeRead(t *testing.T) {
	t.Parallel()
	f := setup(t)
	ctx := t.Context()
	// The service as the fixture makes it, over a database whose statements
	// the test can make fail.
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
	service.reached(ctx, teams, "bob@example.com", false)
	stored, err := db.Kept(ctx, missedKey)
	if err != nil || service.Missed(ctx) != 1 {
		t.Fatalf("after Teams rejected one person: Missed %d, error %v, want 1", service.Missed(ctx), err)
	}

	faults.Fail("SELECT value FROM setting WHERE key = ?", 0, errors.New("disk I/O error"))
	service.reached(ctx, teams, "ada@example.com", false)
	if after, err := db.Kept(ctx, missedKey); err != nil || after != stored {
		t.Errorf("the stored list after a rejection during which it could not be read: %s, error %v, want it unchanged: %s", after, err, stored)
	}
	// The same rejection, once the database works, is counted.
	service.reached(ctx, teams, "ada@example.com", false)
	if missed := service.Missed(ctx); missed != 2 {
		t.Errorf("Missed after the rejection was repeated with a database that works: %d, want 2", missed)
	}
}

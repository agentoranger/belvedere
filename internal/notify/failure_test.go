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
	teams := service.way(store.ByTeams)
	missed := func() int { return len(service.Missed(ctx, store.ByTeams)) }
	service.reached(ctx, teams, "bob@example.com", false)
	stored, err := db.Kept(ctx, teamsKey+missedList)
	if err != nil || missed() != 1 {
		t.Fatalf("after Teams rejected one person: Missed %d, error %v, want 1", missed(), err)
	}

	faults.Fail("SELECT value FROM setting WHERE key = ?", 0, errors.New("disk I/O error"))
	service.reached(ctx, teams, "ada@example.com", false)
	if after, err := db.Kept(ctx, teamsKey+missedList); err != nil || after != stored {
		t.Errorf("the stored list after a rejection during which it could not be read: %s, error %v, want it unchanged: %s", after, err, stored)
	}
	// The same rejection, once the database works, is counted.
	service.reached(ctx, teams, "ada@example.com", false)
	if missed() != 2 {
		t.Errorf("Missed after the rejection was repeated with a database that works: %d, want 2", missed())
	}
}

// The scheduler logs a delivery's error, and a restore reports that of
// setting the positions. A record that cannot be read is such an error:
// taken for one that holds nothing, a message would stay unsent, or a
// restored alert list would stand as the current one, and nobody would know.
func TestRecordThatCannotBeReadFailsTheDeliveryAndTheSkip(t *testing.T) {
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
	const stored = "SELECT value FROM setting WHERE key = ?"
	deliver := func() error { return service.Deliver(ctx, f.now) }
	skip := func() error { return service.Skip(ctx) }
	broken := errors.New("disk I/O error")
	for name, read := range map[string]struct {
		statement string
		by        func() error
	}{
		"the end of the record, for a delivery":     {"SELECT seq, row_hash FROM event", deliver},
		"the expected guests, for a delivery":       {"FROM expected_guest", deliver},
		"the stored alert list, for an alert email": {stored, func() error { return service.tell(ctx, service.byMail, true, it) }},
		"the stored alert list, for Skip":           {stored, skip},
		"the end of the record, for Skip":           {"SELECT seq, row_hash FROM event", skip},
	} {
		faults.Fail(read.statement, 0, broken)
		if err := read.by(); !errors.Is(err, broken) {
			t.Errorf("while the database cannot read %s: error %v, want that of the failed read", name, err)
		}
	}
}

// On a full disk, what was sent cannot be recorded as sent, and nothing old
// can be deleted. A message goes out once all the same, also when the mail
// server does not confirm it, and the next one that differs is sent, as is the
// same one to somebody else.
func TestMessageOnAFullDiskIsSentOnce(t *testing.T) {
	t.Parallel()
	alert := func(f *fixture) { f.alerts.Set(web.BackupFailed, true) }
	arrival := func(f *fixture) { f.arrive("NYC", "Ada One", "Nobody Known", "") }
	scheduled := func(f *fixture) { f.expect("Jane Doe", store.Person{Name: "Pat Smith", Mail: pat}) }
	for what, test := range map[string]struct {
		// refused is the statement that fails: one that records the message
		// as sent, or the deletion of old entries.
		refused string
		happen  func(f *fixture)
		// waits says that two messages wait for a mailbox, which each of these
		// runs passes over.
		waits bool
	}{
		"an alert": {"INSERT INTO setting", alert, false},
		"an alert whose email is not confirmed": {"INSERT INTO setting", func(f *fixture) {
			f.server.Mute(true)
			alert(f)
		}, false},
		"an alert while an old entry stays":       {"DELETE FROM visit_person", alert, false},
		"an arrival":                              {"INSERT INTO setting", arrival, false},
		"a scheduled guest":                       {"UPDATE expected_guest", scheduled, false},
		"an alert while other messages wait":      {"INSERT INTO setting", alert, true},
		"an arrival while other messages wait":    {"INSERT INTO setting", arrival, true},
		"a scheduled guest while other ones wait": {"UPDATE expected_guest", scheduled, true},
	} {
		t.Run(what, func(t *testing.T) {
			t.Parallel()
			db, faults := storetest.OpenFaulty(t, filepath.Join(t.TempDir(), "visitor.db"), store.OpenWith)
			f := setupOn(t, db).hosts()
			f.deliver()
			if test.waits {
				f.server.Refuse(gone, "452 4.2.2 Mailbox full")
				f.arrive("NYC", "Bob Two", "Gone Away", "")
				f.expect("Cy Three", store.Person{Name: "Gone Away", Mail: gone})
				f.deliver()
			}
			seen := len(f.server.Messages())
			test.happen(f)
			full := errors.New("database or disk is full")
			for minute := range 3 {
				faults.Fail(test.refused, 0, full)
				if err := f.service.Deliver(t.Context(), f.now); !errors.Is(err, full) {
					t.Errorf("minute %d on a full disk: error %v, want that of the statement %q", minute+1, err, test.refused)
				}
				f.now = f.now.Add(time.Minute)
			}
			if got := f.took(&seen); len(got) != 1 {
				t.Errorf("messages sent in three minutes on a full disk: %+v, want one", got)
			}
			// There is room again.
			f.server.Mute(false)
			f.deliver()
			f.deliver()
			if got := f.took(&seen); len(got) != 0 {
				t.Errorf("messages sent in the two minutes after them: %+v, want none", got)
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

// Only a message that could not be recorded as sent is held back: of an equal
// one about something else, everyone is told. An alert is raised again after
// the email about its end was refused, after one that could not be recorded
// and ended, and a second guest has the name of the first.
func TestEqualMessageAboutSomethingElseIsSent(t *testing.T) {
	t.Parallel()
	db, faults := storetest.OpenFaulty(t, filepath.Join(t.TempDir(), "visitor.db"), store.OpenWith)
	f := setupOn(t, db)
	f.deliver()
	seen := len(f.server.Messages())
	full := errors.New("database or disk is full")
	for _, step := range []struct {
		raised  bool
		refusal string
		fault   error
		want    int
	}{
		{true, "", nil, 1},
		{false, "552 5.2.2 Mailbox full", nil, 0},
		{true, "", nil, 1},
		{false, "", nil, 1},
		{true, "", full, 1},
		{false, "", nil, 0},
		{true, "", nil, 1},
	} {
		f.server.Refuse(it, step.refusal)
		f.alerts.Set(web.BackupFailed, step.raised)
		if step.fault != nil {
			faults.Fail("INSERT INTO setting", 0, step.fault)
		}
		if err := f.service.Deliver(t.Context(), f.now); !errors.Is(err, step.fault) {
			t.Errorf("step %+v: error %v", step, err)
		}
		if got := f.took(&seen); len(got) != step.want {
			t.Errorf("step %+v: emails %+v, want %d", step, got, step.want)
		}
	}
	for range 2 {
		f.expect("Technician", store.Person{Name: "Pat Smith", Mail: pat})
		f.arrive("NYC", "Technician", "Nobody Known", "")
	}
	f.deliver()
	if got := f.took(&seen); len(got) != 4 {
		t.Errorf("messages about two expected guests and two arrivals, all of one name: %+v, want four", got)
	}
}

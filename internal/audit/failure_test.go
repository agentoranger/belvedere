package audit

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/storetest"
)

// The position stays before the unreadable visit, and the database's
// failure raises no SharePoint alert.
func TestFollowStopsAtAVisitThatCannotBeRead(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db, faults := storetest.OpenFaulty(t, filepath.Join(t.TempDir(), "visitor.db"), store.OpenWith)
	f := listedOn(t, true, db)
	f.on()
	f.checkIn(1, "Grace Hopper")
	f.checkIn(2, "Ada Lovelace")
	broken := errors.New("disk I/O error")
	faults.Fail("WHERE c.type = 'check_in' AND c.visit_id = ?", 0, broken)
	f.now = f.now.Add(time.Minute)
	if err := f.audit.Follow(ctx, f.now); !errors.Is(err, broken) {
		t.Errorf("Follow while the first visit cannot be read: error %v, want the error of the failed read", err)
	}
	if items := f.provider.Items(f.site, "Visitor Log"); len(items) != 0 || f.failing {
		t.Errorf("after the failed run: items %+v, alert %v; want no item, because no visit is written ahead of one that was not, and no alert", items, f.failing)
	}
	f.follow()
	items := f.provider.Items(f.site, "Visitor Log")
	if len(items) != 2 || items[0]["VisitorName"] != "Grace Hopper" || items[1]["VisitorName"] != "Ada Lovelace" {
		t.Errorf("items in the list after the next run: %+v, want Grace Hopper, then Ada Lovelace", items)
	}
}

// The browser disconnects while the visitor log is turned on, and it starts at
// the end of the record all the same: left to the next run, the start would
// miss the guests who check in before that.
func TestSaveWhoseBrowserDisconnectsStartsTheList(t *testing.T) {
	t.Parallel()
	f := listed(t, true)
	ctx, leave := context.WithCancel(t.Context())
	defer leave()
	// The save clears the alert once the settings are stored.
	f.audit.alert = func(bool) { leave() }
	if err := f.audit.Save(ctx, Settings{SharePoint: SharePoint{On: true, Site: desk, List: "Visitor Log"}}); err != nil || ctx.Err() == nil {
		t.Fatalf("a save during which the browser disconnects: error %v, its context %v; want no error and an ended context", err, ctx.Err())
	}
	f.checkIn(1, "Grace Hopper")
	f.follow()
	if f.item(1) == nil {
		t.Error("the guest who checked in after the save has no item in the list")
	}
}

// A restore reports it: otherwise the list would start at its first run, and
// a visit from before that would have no item until it ends.
func TestSkipFailsWhenTheEndOfTheRecordCannotBeRead(t *testing.T) {
	t.Parallel()
	db, faults := storetest.OpenFaulty(t, filepath.Join(t.TempDir(), "visitor.db"), store.OpenWith)
	f := listedOn(t, true, db)
	f.on()
	broken := errors.New("disk I/O error")
	faults.Fail("SELECT seq, row_hash FROM event", 0, broken)
	if err := f.audit.Skip(t.Context()); !errors.Is(err, broken) {
		t.Errorf("Skip while the end of the record cannot be read: error %v, want the error of the failed read", err)
	}
}

// A failed write of the alert's state, raised or cleared, is repeated by the
// next run without a second log line.
func TestListAlertStateThatWasNotStoredIsStoredByTheNextRun(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db, faults := storetest.OpenFaulty(t, filepath.Join(t.TempDir(), "visitor.db"), store.OpenWith)
	f := listedOn(t, true, db)
	f.on()
	f.checkIn(1, "Grace Hopper")
	f.site.Grant = "read"
	broken := errors.New("disk I/O error")
	faults.Fail("INSERT INTO setting", 0, broken)
	f.now = f.now.Add(time.Minute)
	since := f.now
	if err := f.audit.Follow(ctx, f.now); !errors.Is(err, broken) {
		t.Errorf("Follow while the alert's state cannot be stored: error %v, want the error of the failed write", err)
	}
	if !f.failing || f.lines() != 1 || !f.stored().IsZero() {
		t.Fatalf("after the run that could not store the alert: failing %v, stored failure %v, log %s; want the alert, one log line and nothing stored", f.failing, f.stored(), f.logs)
	}
	f.follow()
	if !f.failing || f.lines() != 1 || !f.stored().Equal(since) {
		t.Errorf("after the next run: failing %v, stored failure %v, log %s; want the alert, stored since %v, and no second log line", f.failing, f.stored(), f.logs, since)
	}
	f.failing = false
	f.audit = f.open()
	f.follow()
	if standing := f.audit.Listing(); !f.failing || !standing.Since.Equal(since) || f.lines() != 1 {
		t.Errorf("after a restart during the outage: failing %v, status %+v, log %s; want the alert raised again, the outage since %v and no second log line", f.failing, standing, f.logs, since)
	}

	f.site.Grant = "write"
	faults.Fail("DELETE FROM setting WHERE key = ?", 0, broken)
	f.now = f.now.Add(time.Minute)
	if err := f.audit.Follow(ctx, f.now); !errors.Is(err, broken) {
		t.Errorf("Follow while the cleared alert cannot be stored: error %v, want the error of the failed write", err)
	}
	if f.failing || f.item(1) == nil || f.lines() != 2 || f.stored().IsZero() {
		t.Fatalf("after the run that could not store the cleared alert: failing %v, items %+v, stored failure %v, log %s; want no alert, the visit's item, a second log line, for the recovery, and the failure still stored", f.failing, f.provider.Items(f.site, "Visitor Log"), f.stored(), f.logs)
	}
	f.follow()
	if f.failing || f.lines() != 2 || !f.stored().IsZero() {
		t.Errorf("after the next run: failing %v, stored failure %v, log %s; want no alert, nothing stored and no third log line", f.failing, f.stored(), f.logs)
	}
	f.failing = true
	f.audit = f.open()
	f.follow()
	if f.failing || f.lines() != 2 {
		t.Errorf("after a restart with a working list: failing %v, log %s; want the alert cleared and no new log line", f.failing, f.logs)
	}
}

func TestSyslogAlertStateThatWasNotStoredIsStoredByTheNextRun(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db, faults := storetest.OpenFaulty(t, filepath.Join(t.TempDir(), "visitor.db"), store.OpenWith)
	collector := listen(t)
	w := watchingOn(t, "", db)
	w.save(collector.to)
	collector.next().Close()
	w.sender.backoff()
	began := w.sender.clock.Now()
	w.sender.clock.add(Patience)
	broken := errors.New("disk I/O error")
	faults.Fail("INSERT INTO setting", 0, broken)
	if err := w.audit.Watch(ctx, w.sender.clock.Now()); !errors.Is(err, broken) {
		t.Errorf("Watch while the outage cannot be stored: error %v, want the error of the failed write", err)
	}
	if !w.away || w.lines() != 1 || !w.stored().IsZero() {
		t.Fatalf("after the run that could not store the outage: alert %v, stored outage %v, log %s; want the alert, one log line and nothing stored", w.away, w.stored(), w.logs)
	}
	w.run()
	if !w.away || w.lines() != 1 || !w.stored().Equal(began) {
		t.Errorf("after the next run: alert %v, stored outage %v, log %s; want the alert, the outage stored with its start, %v, and no second log line", w.away, w.stored(), w.logs, began)
	}

	// The outage ends once the new connection has lasted five seconds.
	w.open()
	eventually(t, "the forwarder is connected after the restart", func() bool { return w.audit.Forwarding().Connected })
	w.run()
	if !w.away || w.lines() != 1 {
		t.Fatalf("after a restart during the outage: alert %v, log %s; want the alert raised again and no second log line", w.away, w.logs)
	}
	w.sender.clock.add(brief)
	faults.Fail("DELETE FROM setting WHERE key = ?", 0, broken)
	if err := w.audit.Watch(ctx, w.sender.clock.Now()); !errors.Is(err, broken) {
		t.Errorf("Watch while the end of the outage cannot be stored: error %v, want the error of the failed write", err)
	}
	if w.away || w.lines() != 2 || w.stored().IsZero() {
		t.Fatalf("after the run that could not store the end of the outage: alert %v, stored outage %v, log %s; want no alert, a second log line, for the recovery, and the outage still stored", w.away, w.stored(), w.logs)
	}
	w.run()
	if w.away || w.lines() != 2 || !w.stored().IsZero() {
		t.Errorf("after the next run: alert %v, stored outage %v, log %s; want no alert, nothing stored and no third log line", w.away, w.stored(), w.logs)
	}
}

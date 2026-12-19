package store

import (
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/storetest"
	"github.com/agentoranger/belvedere/internal/visit"
)

// These tests send the same request several times at once, as a tablet that
// retries over a bad connection, two tablets, or a tablet and a member of
// staff can. Each change is decided inside the write transaction, on the
// single write connection, so exactly one request makes the change and the
// others get the answer that a request after it gets.

// together runs every call at once, from goroutines that wait for one start,
// and returns their errors in the order of the calls.
func together(calls ...func() error) []error {
	start := make(chan struct{})
	errs := make([]error, len(calls))
	var wg sync.WaitGroup
	for i, call := range calls {
		wg.Go(func() {
			<-start
			errs[i] = call()
		})
	}
	close(start)
	wg.Wait()
	return errs
}

// The same check-in, sent eight times at once with different details, is
// stored once: one request stores its details, and the other seven are told
// that the visit is already stored.
func TestSameCheckInAtOnceIsStoredOnce(t *testing.T) {
	t.Parallel()
	f := setup(t)
	const requests = 8
	first := make([]bool, requests)
	calls := make([]func() error, requests)
	for i := range calls {
		calls[i] = func() error {
			repeat, err := f.CheckIn(t.Context(), f.kiosk, detail(1, fmt.Sprintf("Guest %d", i)), f.nda.ID, "", true, t0)
			first[i] = err == nil && !repeat
			return err
		}
	}
	stored := -1
	for i, err := range together(calls...) {
		if err != nil {
			t.Errorf("check-in %d: %v, want no error", i, err)
		}
		if first[i] && stored >= 0 {
			t.Errorf("check-ins %d and %d were both stored as the first request", stored, i)
		}
		if first[i] {
			stored = i
		}
	}
	if stored < 0 {
		t.Fatal("no check-in was stored as the first request")
	}
	v, err := f.Visit(t.Context(), storetest.VisitID(1))
	if err != nil || v.Detail.Name != fmt.Sprintf("Guest %d", stored) {
		t.Errorf("the visit: %+v, error %v, want the details of check-in %d", v, err, stored)
	}
	if n := count(t, f.Store, "SELECT COUNT(*) FROM visitor_detail"); n != 1 {
		t.Errorf("detail rows: %d, want 1", n)
	}
	intact(t, f.Store, 2, "after the check-ins")
}

// A visit closed from several tablets and from the staff pages at once is
// closed once. Every other request gets ErrNotOpen, the answer for a visit
// that is not open.
func TestSameCheckOutAtOnceClosesOnce(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.checkIn(t, 1, "Ada Lovelace", t0)
	id, out := storetest.VisitID(1), t0.Add(time.Hour)
	var calls []func() error
	for range 4 {
		calls = append(calls,
			func() error { return f.CheckOut(t.Context(), f.kiosk, id, midnight, out) },
			func() error { return f.StaffCheckOut(t.Context(), id, User{Role: RoleAdministrator}, out) })
	}
	closed := -1
	for i, err := range together(calls...) {
		switch {
		case err == nil && closed >= 0:
			t.Errorf("requests %d and %d both closed the visit", closed, i)
		case err == nil:
			closed = i
		case !errors.Is(err, ErrNotOpen):
			t.Errorf("request %d: error %v, want ErrNotOpen", i, err)
		}
	}
	want := StateCheckedOut
	if closed%2 == 1 {
		want = StateClosedByStaff
	}
	if v, err := f.Visit(t.Context(), id); closed < 0 || err != nil || v.State != want {
		t.Errorf("the visit after request %d closed it: %+v, error %v, want state %q", closed, v, err, want)
	}
	intact(t, f.Store, 3, "after the check-outs")
}

// An undo sent several times at once reopens the visit once. The others get
// ErrUndo: the newest event is no longer the check-out.
func TestSameUndoAtOnceReopensOnce(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.checkIn(t, 1, "Ada Lovelace", t0)
	id, out := storetest.VisitID(1), t0.Add(time.Hour)
	if err := f.CheckOut(t.Context(), f.kiosk, id, midnight, out); err != nil {
		t.Fatal(err)
	}
	calls := make([]func() error, 8)
	for i := range calls {
		calls[i] = func() error { return f.UndoCheckOut(t.Context(), f.kiosk, id, out.Add(time.Second)) }
	}
	done := 0
	for i, err := range together(calls...) {
		switch {
		case err == nil:
			done++
		case !errors.Is(err, ErrUndo):
			t.Errorf("undo %d: error %v, want ErrUndo", i, err)
		}
	}
	if done != 1 {
		t.Errorf("undos that reopened the visit: %d, want 1", done)
	}
	intact(t, f.Store, 4, "after the undos")
}

// Undos and check-outs of one visit, sent at once, take effect in some
// order, one at a time. Whatever the order, the visit's events are a
// sequence that one request after another could have made: each check-out
// follows an open state, each undo follows a check-out from the same tablet,
// and every request that succeeded appended exactly one of them.
func TestUndoRacingCheckOutLeavesASequence(t *testing.T) {
	t.Parallel()
	f := setup(t)
	f.checkIn(t, 1, "Ada Lovelace", t0)
	id, out := storetest.VisitID(1), t0.Add(time.Hour)
	if err := f.CheckOut(t.Context(), f.kiosk, id, midnight, out); err != nil {
		t.Fatal(err)
	}
	const each = 4
	var calls []func() error
	for range each {
		calls = append(calls,
			func() error { return f.UndoCheckOut(t.Context(), f.kiosk, id, out.Add(time.Second)) },
			func() error { return f.CheckOut(t.Context(), f.kiosk, id, midnight, out.Add(time.Second)) })
	}
	undone, closed := 0, 0
	for i, err := range together(calls...) {
		undo := i%2 == 0
		switch {
		case err == nil && undo:
			undone++
		case err == nil:
			closed++
		case undo && !errors.Is(err, ErrUndo):
			t.Errorf("undo %d: error %v, want ErrUndo", i, err)
		case !undo && !errors.Is(err, ErrNotOpen):
			t.Errorf("check-out %d: error %v, want ErrNotOpen", i, err)
		}
	}
	record, err := f.Record(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	// The check-in and the first check-out, then one event per success.
	if len(record.Events) != 2+undone+closed {
		t.Errorf("events of the visit: %d, want 2 and one for each of %d undos and %d check-outs that succeeded", len(record.Events), undone, closed)
	}
	if undone != closed && undone != closed+1 {
		t.Errorf("%d undos and %d check-outs succeeded, want as many undos as check-outs or one more", undone, closed)
	}
	// The visit is open after its check-in, the first event.
	open := true
	for _, ev := range record.Events[1:] {
		switch {
		case ev.Type == visit.CheckOut && open, ev.Type == visit.CheckOutUndone && !open:
			open = !open
		default:
			t.Errorf("event %d of type %s with the visit open %v: no request one after another could have appended it", ev.Seq, ev.Type, open)
		}
	}
	intact(t, f.Store, int64(3+undone+closed), "after the race")
}

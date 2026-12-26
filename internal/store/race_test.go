package store

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/storetest"
	"github.com/agentoranger/belvedere/internal/visit"
)

// These tests send one request several times at once, as a retrying tablet,
// two tablets, or a tablet and staff can. Each change is decided inside the
// transaction on the single write connection, so exactly one request makes
// it and the others get the answer a later request would.

// Eight simultaneous check-ins with different details store one; the other
// seven are told the visit is already stored.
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
	for i, err := range together(len(calls), func(i int) error { return calls[i]() }) {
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

// A visit closed from tablets and staff pages at once is closed once; the
// others get ErrNotOpen.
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
	for i, err := range together(len(calls), func(i int) error { return calls[i]() }) {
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
	for i, err := range together(len(calls), func(i int) error { return calls[i]() }) {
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

// Simultaneous undos and check-outs of one visit leave a sequence serial
// requests could have made: each check-out follows an open state, each undo
// a check-out from the same tablet, and each success appended one event.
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
	for i, err := range together(len(calls), func(i int) error { return calls[i]() }) {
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

// What a check-in decides on still holds when it is stored: a request that
// comes in between waits for it. Otherwise a visit could follow in the record
// the text that replaced the one its guest accepted, and two guests could both
// get the one answer that a host gave for one of them.
func TestCheckInHoldsWhatItDecidesOnUntilItIsStored(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		read   string // the query after which the other request comes in
		other  func(ctx context.Context, f fixture, entry string) error
		want   error  // the other request's answer
		record string // the types of all events, in order
	}{
		"a new agreement is published": {
			"SELECT MAX(id) FROM nda_version",
			func(ctx context.Context, f fixture, _ string) error {
				_, err := f.PublishNDA(ctx, "A newer text.", "admin@example.com", t0)
				return err
			},
			nil, "[publish check_in publish]",
		},
		"a second check-in names the same entry": {
			"FROM expected_guest WHERE id = ? AND site = ? AND name = ?",
			func(ctx context.Context, f fixture, entry string) error {
				_, err := f.CheckIn(ctx, f.kiosk, detail(2, "Ada Lovelace"), f.nda.ID, entry, false, t0)
				return err
			},
			ErrUnanswered, "[publish check_in]",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s, faults := breakable(t)
			f := fit(t, s)
			ctx, yes := t.Context(), true
			entry, err := f.Expect(ctx, Expected{Site: f.kiosk.Site, Day: "2026-12-10", Name: "Ada Lovelace", Host: "Sam Host", Purpose: "Meeting", EnteredBy: "The here", USPerson: &yes}, t0)
			if err != nil {
				t.Fatal(err)
			}
			var answer chan error // the other request's, once it is sent
			faults.After(test.read, func() {
				answer = make(chan error, 1)
				waiting := s.write.Stats().WaitCount
				go func() { answer <- test.other(ctx, f, entry.ID) }()
				// Until it waits for the check-in or, if nothing holds it, is done.
				for s.write.Stats().WaitCount == waiting && len(answer) == 0 {
					runtime.Gosched()
				}
			})
			if repeat, err := f.CheckIn(ctx, f.kiosk, detail(1, "Ada Lovelace"), f.nda.ID, entry.ID, false, t0); err != nil || repeat {
				t.Fatalf("the check-in: repeat %v, error %v, want it stored as a first request", repeat, err)
			}
			if answer == nil {
				t.Fatalf("the check-in did not run the query %q", test.read)
			}
			if err := <-answer; !errors.Is(err, test.want) {
				t.Errorf("the other request: error %v, want %v", err, test.want)
			}
			types, err := queryIDs(ctx, s.read, "SELECT type FROM event ORDER BY seq")
			if got := fmt.Sprint(types); err != nil || got != test.record {
				t.Errorf("the events after both requests: %s, error %v, want %s", got, err, test.record)
			}
		})
	}
}

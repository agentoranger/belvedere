package pace

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

var t0 = time.Date(2026, 12, 10, 15, 0, 0, 0, time.UTC)

func TestRetryAfterReadsSecondsAndDates(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		header string
		wait   time.Duration
		stated bool
	}{
		{"120", 2 * time.Minute, true},
		{" 0 ", 0, true},
		{"Thu, 10 Dec 2026 15:03:00 GMT", 3 * time.Minute, true},
		{"Thu, 10 Dec 2026 14:00:00 GMT", 0, true},
		{"Thursday, 10-Dec-26 15:00:30 GMT", 30 * time.Second, true},
		{"18446744073709551615", Longest, true},
		{"", 0, false},
		{"-5", 0, false},
		{"1.5", 0, false},
		{"soon", 0, false},
		{"99999999999999999999999", 0, false},
	} {
		wait, stated := RetryAfter(tt.header, t0)
		if wait != tt.wait || stated != tt.stated {
			t.Errorf("Retry-After %q: wait %v, stated %v; want %v and %v", tt.header, wait, stated, tt.wait, tt.stated)
		}
	}
}

// The follower's own context can still end a delivery sooner.
func TestDeliveryEndsAtTheDeadline(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		gate := New(time.Now, Deadline)
		silent := func(ctx context.Context) error {
			<-ctx.Done()
			return ctx.Err()
		}
		begun := time.Now()
		if err := gate.Deliver(t.Context(), silent); !errors.Is(err, context.DeadlineExceeded) || time.Since(begun) != Deadline {
			t.Errorf("a delivery to a server that never answers ended after %v with %v, want %v and the deadline", time.Since(begun), err, Deadline)
		}
		if !gate.Open() {
			t.Error("the gate is closed after a delivery that ran out of time, want it open: the server asked for nothing")
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		begun = time.Now()
		if err := gate.Deliver(ctx, silent); err == nil || time.Since(begun) != time.Second {
			t.Errorf("a delivery whose caller gave it a second ended after %v with %v, want a second and an error", time.Since(begun), err)
		}
	})
}

// A reset opens the gate; a plain failure or a success leaves it open.
func TestGateHoldsAsLongAsTheServerAsks(t *testing.T) {
	t.Parallel()
	now := t0
	gate := New(func() time.Time { return now }, Deadline)
	answer := func(err error) func(context.Context) error {
		return func(ctx context.Context) error {
			if _, limited := ctx.Deadline(); !limited {
				t.Error("a delivery has no deadline")
			}
			return err
		}
	}
	failed := errors.New("no answer")
	for _, err := range []error{nil, failed} {
		if got := gate.Deliver(t.Context(), answer(err)); got != err || !gate.Open() {
			t.Errorf("a delivery that returned %v: error %v, open %v; want the same error and the gate open", err, got, gate.Open())
		}
	}
	for _, tt := range []struct {
		asked, held time.Duration
	}{
		{2 * time.Minute, 2 * time.Minute},
		{time.Hour, Longest},
		{-time.Minute, 0},
	} {
		asked := &Wait{For: tt.asked, Err: failed}
		if got := gate.Deliver(t.Context(), answer(asked)); got != asked || !errors.Is(got, failed) {
			t.Errorf("asked to wait %v: error %v, want the server's", tt.asked, got)
		}
		start := now
		now = start.Add(tt.held - time.Second)
		if tt.held > 0 && gate.Open() {
			t.Errorf("asked to wait %v: the gate is open %v later, want it closed", tt.asked, tt.held-time.Second)
		}
		now = start.Add(tt.held)
		if !gate.Open() {
			t.Errorf("asked to wait %v: the gate is closed %v later, want it open", tt.asked, tt.held)
		}
	}
	_ = gate.Deliver(t.Context(), answer(&Wait{For: time.Minute, Err: failed}))
	gate.Reset()
	if !gate.Open() {
		t.Error("the gate is closed after a reset, want it open")
	}
}

// A message that says nothing about the server neither extends the row nor
// ends it, and does not count as tried.
func TestRowCountsTheUnconfirmedMessages(t *testing.T) {
	t.Parallel()
	stays := t.Context()
	left, leave := context.WithCancel(stays)
	leave()
	late, end := context.WithDeadline(stays, t0)
	defer end()
	failed := errors.New("the server closed the connection")
	var row Row
	for i, step := range []struct {
		what               string
		ctx                context.Context
		err                error
		alone, unconfirmed bool
		length             int
		tried              bool
	}{
		{"rejected alone", stays, failed, true, false, 0, false},
		{"whose caller left", left, failed, false, true, 0, false},
		{"not confirmed", stays, failed, false, true, 1, true},
		{"not confirmed by its deadline", late, failed, false, true, 2, true},
		{"rejected alone", stays, failed, true, false, 2, true},
		{"whose caller left", left, failed, false, true, 2, true},
		{"that failed", stays, failed, false, false, 0, true},
		{"not confirmed", stays, failed, false, true, 1, true},
		{"delivered as its caller left", left, nil, false, false, 0, true},
	} {
		row.Note(step.ctx, step.err, step.alone, step.unconfirmed)
		if row.Unconfirmed() != step.length || row.Tried() != step.tried {
			t.Errorf("after message %d, one %s: Unconfirmed %d, Tried %v; want %d and %v", i, step.what, row.Unconfirmed(), row.Tried(), step.length, step.tried)
		}
	}
}

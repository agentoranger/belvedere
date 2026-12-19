package store

import (
	"context"
	"strconv"
	"testing"
	"time"
)

// A follower with no stored position, or one beyond the head (as a reset
// leaves it), starts at the head; otherwise it continues from its position.
func TestFollowerStartsAtTheHeadAndContinuesFromItsPosition(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	follower := s.Follower("notify_mail")
	place, err := follower.Place(ctx, 7)
	if err != nil || place.Seq != 7 {
		t.Fatalf("the position of a follower that stored none, with the head at event 7: %+v, error %v; want event 7", place, err)
	}
	if kept, err := s.Kept(ctx, "notify_mail"); err != nil || kept != "" {
		t.Errorf("reading a position stored %q, error %v; want nothing stored", kept, err)
	}
	if err := place.Keep(ctx, 7); err != nil || place.Seq != 7 {
		t.Fatalf("keeping the position at event 7: position %d, error %v; want event 7 and no error", place.Seq, err)
	}
	if kept, err := s.Kept(ctx, "notify_mail"); err != nil || kept != "7" {
		t.Errorf("the stored position after the first run: %q, error %v; want \"7\"", kept, err)
	}

	for head, want := range map[int64]int64{7: 7, 9: 7, 3: 3} {
		place, err := follower.Place(ctx, head)
		if err != nil || place.Seq != want {
			t.Errorf("the position with event 7 stored and the head at event %d: %+v, error %v; want event %d", head, place, err, want)
		}
	}
	if err := s.Keep(ctx, "notify_mail", "not a number"); err != nil {
		t.Fatal(err)
	}
	if place, err := follower.Place(ctx, 5); err != nil || place.Seq != 5 {
		t.Errorf("the position with a stored value that is not a number, and the head at event 5: %+v, error %v; want event 5", place, err)
	}

	// A failed read is reported, not taken for an empty one.
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := follower.Place(gone, 5); err == nil {
		t.Error("reading the position with a cancelled context returned no error")
	}
}

func TestPlaceIsStoredOnlyWhenItMoves(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	if err := s.Keep(ctx, "audit_sharepoint", "4"); err != nil {
		t.Fatal(err)
	}
	place, err := s.Follower("audit_sharepoint").Place(ctx, 10)
	if err != nil || place.Seq != 4 {
		t.Fatalf("the position with event 4 stored: %+v, error %v; want event 4", place, err)
	}
	// A value stored meanwhile shows that an unmoved position writes nothing.
	if err := s.Keep(ctx, "audit_sharepoint", "elsewhere"); err != nil {
		t.Fatal(err)
	}
	if err := place.Keep(ctx, 4); err != nil {
		t.Fatal(err)
	}
	if kept, err := s.Kept(ctx, "audit_sharepoint"); err != nil || kept != "elsewhere" {
		t.Errorf("the stored value after keeping an unchanged position: %q, error %v; want it left as \"elsewhere\"", kept, err)
	}
	for _, seq := range []int64{6, 6, 10} {
		if err := place.Keep(ctx, seq); err != nil || place.Seq != seq {
			t.Fatalf("keeping the position at event %d: position %d, error %v; want that event and no error", seq, place.Seq, err)
		}
		if kept, err := s.Kept(ctx, "audit_sharepoint"); err != nil || kept != strconv.FormatInt(seq, 10) {
			t.Errorf("the stored position after moving to event %d: %q, error %v", seq, kept, err)
		}
	}
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if err := place.Keep(gone, 11); err == nil {
		t.Error("storing a moved position with a cancelled context returned no error")
	}
}

// When a follower's destination began failing is stored beside its
// position, read back at the next start, and cleared with the position.
func TestFollowerStoresSinceWhenItsDestinationFailed(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	// stored returns what the follower of a new start reads for a key.
	stored := func(key string) (time.Time, error) { return s.Follower(key).Resume(ctx) }
	follower, other := s.Follower("notify_teams"), s.Follower("notify_mail")
	if since, err := follower.Resume(ctx); err != nil || !since.IsZero() {
		t.Errorf("Resume before anything is stored: %v, error %v; want the zero time", since, err)
	}
	if err := follower.Forget(ctx); err != nil {
		t.Errorf("Forget with nothing stored: error %v, want none", err)
	}
	since := time.Date(2026, 12, 10, 15, 4, 5, 0, time.UTC)
	if err := follower.Fail(ctx, true, since); err != nil {
		t.Fatal(err)
	}
	if got, err := stored("notify_teams"); err != nil || !got.Equal(since) {
		t.Errorf("Resume at the next start after Fail with %v: %v, error %v; want the same time", since, got, err)
	}
	if got, err := other.Resume(ctx); err != nil || !got.IsZero() {
		t.Errorf("Resume of another follower: %v, error %v; want the zero time", got, err)
	}
	place, err := follower.Place(ctx, 12)
	if err != nil {
		t.Fatal(err)
	}
	if err := place.Keep(ctx, 12); err != nil {
		t.Fatal(err)
	}
	if all, err := s.Settings(ctx); err != nil || len(all) != 2 || all["notify_teams"] != "12" || all["notify_teams_failed"] != "2026-12-10T15:04:05Z" {
		t.Errorf("the stored state of a failing follower at event 12: %v, error %v; want notify_teams 12 and notify_teams_failed 2026-12-10T15:04:05Z", all, err)
	}
	if err := follower.Fail(ctx, false, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if got, err := stored("notify_teams"); err != nil || !got.IsZero() {
		t.Errorf("Resume at the next start after Fail for a destination that works: %v, error %v; want the zero time", got, err)
	}
	if all, err := s.Settings(ctx); err != nil || len(all) != 1 {
		t.Errorf("the stored state after the destination works again: %v, error %v; want the position alone", all, err)
	}

	// Forget clears both and leaves every other setting.
	if err := follower.Fail(ctx, true, since); err != nil {
		t.Fatal(err)
	}
	if err := other.Fail(ctx, true, since); err != nil {
		t.Fatal(err)
	}
	if err := follower.Forget(ctx); err != nil {
		t.Fatal(err)
	}
	if all, err := s.Settings(ctx); err != nil || len(all) != 1 || all["notify_mail_failed"] == "" {
		t.Errorf("the settings after one follower forgot its state: %v, error %v; want only the other follower's failure", all, err)
	}
	// A failure alone is state too.
	if err := other.Forget(ctx); err != nil {
		t.Fatal(err)
	}
	if all, err := s.Settings(ctx); err != nil || len(all) != 0 {
		t.Errorf("the settings after both followers forgot their state: %v, error %v; want none", all, err)
	}

	// A value that Fail did not store counts as no failure.
	if err := s.Keep(ctx, "notify_teams_failed", "yes"); err != nil {
		t.Fatal(err)
	}
	if got, err := stored("notify_teams"); err != nil || !got.IsZero() {
		t.Errorf("Resume with a stored value that is not a time: %v, error %v; want the zero time and no error", got, err)
	}
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.Follower("notify_teams").Resume(gone); err == nil {
		t.Error("Resume with a cancelled context returned no error")
	}
	if err := follower.Forget(gone); err == nil {
		t.Error("Forget with a cancelled context returned no error")
	}
}

// Once a follower has read or written its failure it writes only a change,
// repeats a failed write, and has nothing more to resume.
func TestFollowerWritesItsFailureOnlyWhenItChanges(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	const key = "audit_sharepoint_failed"
	first := time.Date(2026, 12, 10, 15, 4, 5, 0, time.UTC)
	kept := func(when, want string) {
		t.Helper()
		if got, err := s.Kept(ctx, key); err != nil || got != want {
			t.Errorf("the stored failure %s: %q, error %v; want %q", when, got, err, want)
		}
	}
	// Over a failure the follower has not read, what it is told first is
	// written.
	if err := s.Keep(ctx, key, "2026-12-01T08:00:00Z"); err != nil {
		t.Fatal(err)
	}
	follower := s.Follower("audit_sharepoint")
	if err := follower.Fail(ctx, false, time.Time{}); err != nil {
		t.Fatal(err)
	}
	kept("after a first Fail for a destination that works", "")
	if since, err := follower.Resume(ctx); err != nil || !since.IsZero() {
		t.Errorf("Resume after the follower wrote: %v, error %v; want the zero time", since, err)
	}

	gone, cancel := context.WithCancel(ctx)
	cancel()
	if err := follower.Fail(gone, true, first); err == nil {
		t.Error("Fail with a cancelled context returned no error")
	}
	kept("after a Fail whose write failed", "")
	if err := follower.Fail(ctx, true, first); err != nil {
		t.Fatal(err)
	}
	kept("after the next Fail", "2026-12-10T15:04:05Z")

	// A still-failing destination keeps the first time; a value stored
	// meanwhile shows nothing is written.
	if err := follower.Fail(ctx, true, first.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	kept("after a second Fail for a failing destination", "2026-12-10T15:04:05Z")
	if err := s.Keep(ctx, key, "elsewhere"); err != nil {
		t.Fatal(err)
	}
	if err := follower.Fail(ctx, true, first.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	kept("after a third Fail for a failing destination", "elsewhere")

	if err := follower.Forget(ctx); err != nil {
		t.Fatal(err)
	}
	kept("after Forget", "")
	if err := follower.Fail(ctx, true, first); err != nil {
		t.Fatal(err)
	}
	kept("after a Fail that follows Forget", "2026-12-10T15:04:05Z")

	// After a Resume, a second has nothing to say and the stored failure is
	// not written again.
	again := s.Follower("audit_sharepoint")
	if since, err := again.Resume(ctx); err != nil || !since.Equal(first) {
		t.Errorf("Resume of a new follower: %v, error %v; want %v", since, err, first)
	}
	if since, err := again.Resume(ctx); err != nil || !since.IsZero() {
		t.Errorf("a second Resume: %v, error %v; want the zero time", since, err)
	}
	if err := s.Keep(ctx, key, "elsewhere"); err != nil {
		t.Fatal(err)
	}
	if err := again.Fail(ctx, true, first.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	kept("after a Fail for the failure that the follower read", "elsewhere")
}

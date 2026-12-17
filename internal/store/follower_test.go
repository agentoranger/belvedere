package store

import (
	"context"
	"strconv"
	"testing"
	"time"
)

// A follower with no stored position starts at the chain head, and so does
// one whose stored position is beyond the head, as a reset leaves it. A
// stored position at or before the head is where the run continues.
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

	// The record that cannot be read is reported, and not taken for an
	// empty one.
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := follower.Place(gone, 5); err == nil {
		t.Error("reading the position with a cancelled context returned no error")
	}
}

// A position is written when it moves, and not again while it stays where
// it is stored.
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
	// Something else changes the stored value. A run that keeps its
	// position where it read it does not write, so that value stays.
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

// Since when a follower's destination has failed is stored beside its
// position, read back as it was stored, and cleared with the position.
func TestFollowerStoresSinceWhenItsDestinationFailed(t *testing.T) {
	t.Parallel()
	s := open(t)
	ctx := t.Context()
	follower, other := s.Follower("notify_teams"), s.Follower("notify_mail")
	if since, err := follower.Failing(ctx); err != nil || !since.IsZero() {
		t.Errorf("Failing before anything is stored: %v, error %v; want the zero time", since, err)
	}
	if err := follower.Forget(ctx); err != nil {
		t.Errorf("Forget with nothing stored: error %v, want none", err)
	}
	since := time.Date(2026, 12, 10, 15, 4, 5, 0, time.UTC)
	if err := follower.Fail(ctx, since); err != nil {
		t.Fatal(err)
	}
	if got, err := follower.Failing(ctx); err != nil || !got.Equal(since) {
		t.Errorf("Failing after Fail with %v: %v, error %v; want the same time", since, got, err)
	}
	if got, err := other.Failing(ctx); err != nil || !got.IsZero() {
		t.Errorf("Failing of another follower: %v, error %v; want the zero time", got, err)
	}
	// The position is stored under the follower's own key, and the failure
	// under a second one.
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
	if err := follower.Fail(ctx, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if got, err := follower.Failing(ctx); err != nil || !got.IsZero() {
		t.Errorf("Failing after Fail with the zero time: %v, error %v; want the zero time", got, err)
	}
	if all, err := s.Settings(ctx); err != nil || len(all) != 1 {
		t.Errorf("the stored state after the destination works again: %v, error %v; want the position alone", all, err)
	}

	// Forget clears both and leaves every other setting.
	if err := follower.Fail(ctx, since); err != nil {
		t.Fatal(err)
	}
	if err := other.Fail(ctx, since); err != nil {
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
	if got, err := follower.Failing(ctx); err != nil || !got.IsZero() {
		t.Errorf("Failing with a stored value that is not a time: %v, error %v; want the zero time and no error", got, err)
	}
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := follower.Failing(gone); err == nil {
		t.Error("Failing with a cancelled context returned no error")
	}
	if err := follower.Forget(gone); err == nil {
		t.Error("Forget with a cancelled context returned no error")
	}
}

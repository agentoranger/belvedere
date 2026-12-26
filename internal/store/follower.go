package store

import (
	"context"
	"strconv"
	"time"
)

// Follower is a record follower's state between runs, in the setting table:
// under its key the last event handled, under key+"_failed" the time its
// destination began failing. Nothing is stored while there is nothing to
// say, so a follower turned on starts at the end of the record. Its owner
// calls one method at a time.
type Follower struct {
	store *Store
	key   string
	// known is true once failing matches the record: after the first read
	// or any write.
	known, failing bool
}

// Follower returns the follower that stores its state under a key.
func (s *Store) Follower(key string) *Follower {
	return &Follower{store: s, key: key}
}

const failed = "_failed"

// Place is a follower's position in the record during one run.
type Place struct {
	// Seq is the sequence number of the last event the follower handled.
	Seq int64

	// store and key locate the stored position; kept is its stored text.
	store *Store
	key   string
	kept  string
}

// Place returns the position a run continues from. With none stored, or one
// beyond head (as a reset leaves it), it starts at head.
func (f *Follower) Place(ctx context.Context, head int64) (*Place, error) {
	kept, err := f.store.Kept(ctx, f.key)
	if err != nil {
		return nil, err
	}
	seq, err := strconv.ParseInt(kept, 10, 64)
	if err != nil || seq > head {
		seq = head
	}
	return &Place{Seq: seq, store: f.store, key: f.key, kept: kept}, nil
}

// Keep moves the position to an event, writing only if it changed.
func (p *Place) Keep(ctx context.Context, seq int64) error {
	p.Seq = seq
	now := strconv.FormatInt(seq, 10)
	if now == p.kept {
		return nil
	}
	if err := p.store.Keep(ctx, p.key, now); err != nil {
		return err
	}
	p.kept = now
	return nil
}

// Start stores the end of the record as it is now as the position, so that
// an event which comes before the next run is handled, too.
func (f *Follower) Start(ctx context.Context) error {
	head, err := f.store.Head(ctx)
	if err != nil {
		return err
	}
	return f.store.Keep(ctx, f.key, strconv.FormatInt(head.Seq, 10))
}

// Resume returns when the destination began failing, as Fail stored it, or
// zero, so a restart can raise the alert again. Once the follower has read
// or written the failure, it returns zero.
func (f *Follower) Resume(ctx context.Context) (time.Time, error) {
	if f.known {
		return time.Time{}, nil
	}
	kept, err := f.store.Kept(ctx, f.key+failed)
	if err != nil {
		return time.Time{}, err
	}
	// A value that is not a time counts as none.
	since, _ := parseTime(kept)
	f.known, f.failing = true, !since.IsZero()
	return since, nil
}

// Fail stores whether the destination is failing and since when, writing
// only on a change, so a lasting failure keeps its first time. A failed
// write is retried by the next call.
func (f *Follower) Fail(ctx context.Context, failing bool, since time.Time) error {
	if f.known && failing == f.failing {
		return nil
	}
	value := ""
	if failing {
		value = formatTime(since)
	}
	if err := f.store.Keep(ctx, f.key+failed, value); err != nil {
		return err
	}
	f.known, f.failing = true, failing
	return nil
}

// Forget clears the follower's state, writing nothing if there is none. The
// next run starts at the end of the record with a working destination.
func (f *Follower) Forget(ctx context.Context) error {
	var stored bool
	err := f.store.read.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM setting WHERE key IN (?, ?))", f.key, f.key+failed).Scan(&stored)
	if err != nil {
		return err
	}
	if stored {
		if err := f.store.PutSettings(ctx, map[string]string{f.key: "", f.key + failed: ""}); err != nil {
			return err
		}
	}
	f.known, f.failing = true, false
	return nil
}

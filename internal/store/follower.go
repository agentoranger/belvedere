package store

import (
	"context"
	"strconv"
	"time"
)

// Follower is the state that one follower of the record keeps between its
// runs, in the setting table. Under its key it stores the sequence number
// of the last event it handled, and under a second key the time since which
// its destination has failed. Nothing is stored while there is nothing to
// say, so a follower that is off leaves no state behind, and one that is
// turned on starts at the end of the record. A follower's owner calls one
// method at a time.
type Follower struct {
	store *Store
	key   string
	// known is true once failing says whether the record holds a failure:
	// after the first read and after every write.
	known, failing bool
}

// Follower returns the follower that stores its state under a key.
func (s *Store) Follower(key string) *Follower {
	return &Follower{store: s, key: key}
}

// failed is what the key of a follower's failure adds to the follower's
// own key.
const failed = "_failed"

// Place is a follower's position in the record during one run.
type Place struct {
	// Seq is the sequence number of the last event the follower handled.
	Seq int64

	// store and key are where the position is stored, and kept is the
	// position as it is stored.
	store *Store
	key   string
	kept  string
}

// Place returns the position a run continues from, given the sequence
// number of the chain head. With no stored position, or one beyond the
// head (as a reset leaves it), the follower starts at the head.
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

// Keep moves the position to an event, and stores it if it differs from
// the stored one.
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

// Resume returns the time since which the destination had failed when the
// service stopped, as Fail stored it, or the zero time if it worked. After
// a restart, the alert for a failing destination is raised again from this
// value. Only a follower that knows nothing of the record yet asks it: once
// it has read or written the failure, Resume returns the zero time.
func (f *Follower) Resume(ctx context.Context) (time.Time, error) {
	if f.known {
		return time.Time{}, nil
	}
	kept, err := f.store.Kept(ctx, f.key+failed)
	if err != nil {
		return time.Time{}, err
	}
	// A value that is not a time was not stored by Fail, and counts as
	// none.
	since, _ := parseTime(kept)
	f.known, f.failing = true, !since.IsZero()
	return since, nil
}

// Fail stores whether the destination is failing, and since when if it is.
// It writes only when that changes what the record holds, so a destination
// that stays failing keeps the time stored first. A write that fails is
// repeated by the next call.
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

// Forget clears the follower's state, and writes nothing if there is none.
// The next run starts at the end of the record, with a destination that
// counts as working.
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

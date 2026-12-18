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
}

// Follower returns the follower that stores its state under a key.
func (s *Store) Follower(key string) Follower {
	return Follower{store: s, key: key}
}

// failing is what the key of a follower's failure adds to the follower's
// own key.
const failing = "_failed"

// Place is a follower's position in the record during one run.
type Place struct {
	// Seq is the sequence number of the last event the follower handled.
	Seq int64

	follower Follower
	// kept is the position as it is stored.
	kept string
}

// Place returns the position a run continues from, given the sequence
// number of the chain head. With no stored position, or one beyond the
// head (as a reset leaves it), the follower starts at the head.
func (f Follower) Place(ctx context.Context, head int64) (*Place, error) {
	kept, err := f.store.Kept(ctx, f.key)
	if err != nil {
		return nil, err
	}
	seq, err := strconv.ParseInt(kept, 10, 64)
	if err != nil || seq > head {
		seq = head
	}
	return &Place{Seq: seq, follower: f, kept: kept}, nil
}

// Keep moves the position to an event, and stores it if it differs from
// the stored one.
func (p *Place) Keep(ctx context.Context, seq int64) error {
	p.Seq = seq
	now := strconv.FormatInt(seq, 10)
	if now == p.kept {
		return nil
	}
	if err := p.follower.store.Keep(ctx, p.follower.key, now); err != nil {
		return err
	}
	p.kept = now
	return nil
}

// Failing returns the time since which the follower's destination has
// failed, as Fail stored it, or the zero time if it works. After a restart,
// the alert for a failing destination is raised again from this value.
func (f Follower) Failing(ctx context.Context) (time.Time, error) {
	kept, err := f.store.Kept(ctx, f.key+failing)
	if err != nil || kept == "" {
		return time.Time{}, err
	}
	// A value that is not a time was not stored by Fail, and counts as
	// none.
	since, err := parseTime(kept)
	if err != nil {
		return time.Time{}, nil
	}
	return since, nil
}

// Fail stores the time since which the destination has failed. The zero
// time stores that it works.
func (f Follower) Fail(ctx context.Context, since time.Time) error {
	value := ""
	if !since.IsZero() {
		value = formatTime(since)
	}
	return f.store.Keep(ctx, f.key+failing, value)
}

// Forget clears the follower's state, and writes nothing if there is none.
// The next run starts at the end of the record, with a destination that
// counts as working.
func (f Follower) Forget(ctx context.Context) error {
	var stored bool
	err := f.store.read.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM setting WHERE key IN (?, ?))", f.key, f.key+failing).Scan(&stored)
	if err != nil || !stored {
		return err
	}
	return f.store.PutSettings(ctx, map[string]string{f.key: "", f.key + failing: ""})
}

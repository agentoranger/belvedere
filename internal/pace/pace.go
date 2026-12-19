// Package pace sets the pace of the followers that deliver to another
// server (email, Teams, the SharePoint visitor log): each delivery has a
// deadline, and a server that asks to be called later is not called by that
// follower before then, while the other followers go on.
package pace

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Deadline is how long one delivery may take, token and every call or SMTP
// command included. The per-minute jobs write to SharePoint and then notify,
// so when Microsoft never answers both give up within 40 seconds and still
// fit the minute.
const Deadline = 20 * time.Second

// Longest is the longest a server can hold a follower back; held for an
// hour, it would have nothing left to send, as older notifications are
// dropped.
const Longest = 15 * time.Minute

// Unstated is the wait for a server that asks without saying how long: a
// mail server's 4xx reply, or a 429 from Microsoft without Retry-After.
const Unstated = 5 * time.Minute

// Wait is the error of a server that asked to be called again after For.
type Wait struct {
	For time.Duration
	// Err is the failure itself, as the caller reports it.
	Err error
}

// Error returns Err's text alone.
func (w *Wait) Error() string { return w.Err.Error() }

func (w *Wait) Unwrap() error { return w.Err }

// RetryAfter reads a Retry-After header (seconds or an HTTP date) as a wait
// from now, false if missing or unreadable. A past date is no wait.
func RetryAfter(header string, now time.Time) (time.Duration, bool) {
	header = strings.TrimSpace(header)
	if header == "" {
		return 0, false
	}
	if seconds, err := strconv.ParseUint(header, 10, 64); err == nil {
		// Cut at Longest before multiplying, so that nothing overflows.
		return time.Duration(min(seconds, uint64(Longest/time.Second))) * time.Second, true
	}
	at, err := http.ParseTime(header)
	if err != nil {
		return 0, false
	}
	return max(at.Sub(now), 0), true
}

// Gate keeps the pace of one follower, which asks Open before a run and
// delivers through Deliver.
type Gate struct {
	now   func() time.Time
	limit time.Duration

	// A page's save resets the gate while a run may be delivering.
	mu    sync.Mutex
	until time.Time
}

// New returns an open gate that gives each delivery limit (Deadline outside
// tests).
func New(now func() time.Time, limit time.Duration) *Gate {
	return &Gate{now: now, limit: limit}
}

// Open reports whether no server has asked the follower to wait longer.
func (g *Gate) Open() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return !g.now().Before(g.until)
}

// Deliver makes one delivery within the gate's deadline. A Wait error closes
// the gate for as long as asked, at most Longest.
func (g *Gate) Deliver(ctx context.Context, send func(context.Context) error) error {
	limited, cancel := context.WithTimeout(ctx, g.limit)
	defer cancel()
	err := send(limited)
	if wait, asked := errors.AsType[*Wait](err); asked {
		g.mu.Lock()
		// The wait counts from the answer.
		g.until = g.now().Add(min(max(wait.For, 0), Longest))
		g.mu.Unlock()
	}
	return err
}

// Reset opens the gate, as a save of the follower's settings may have named
// another server.
func (g *Gate) Reset() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.until = time.Time{}
}

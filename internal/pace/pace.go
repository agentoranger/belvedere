// Package pace sets the pace of the followers that deliver to another
// server: the email and Teams channels of the notifications, and the
// SharePoint visitor log. Each delivery has a deadline, so a server that
// accepts a connection and never answers holds a follower for that long
// and no longer. A server that asks to be called again later is not called
// by that follower before then, while the other followers go on.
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

// Deadline is how long one delivery may take: one email, one Teams
// notification or one visit written to SharePoint, with the token it needs
// and every call or SMTP command in it. The per-minute job writes to
// SharePoint and then sends the notifications, so when Microsoft does not
// answer at all, both are given up within 40 seconds and the job still
// fits its minute.
const Deadline = 20 * time.Second

// Longest is the longest a server can hold a follower back. A follower that
// was held for an hour would have nothing left to send: a notification
// older than that is not sent at all.
const Longest = 15 * time.Minute

// Unstated is how long a follower waits for a server that asks it to wait
// without saying how long: a mail server's temporary (4xx) reply, or a 429
// from Microsoft without Retry-After.
const Unstated = 5 * time.Minute

// Wait is the error of a server that asked to be called again later. A
// follower that receives it calls that server again only once For has
// passed.
type Wait struct {
	// For is how long the server asked the caller to wait.
	For time.Duration
	// Err is the failure itself, as the caller reports it.
	Err error
}

// Error returns the failure's own text: how long the server asked for does
// not change what failed.
func (w *Wait) Error() string { return w.Err.Error() }

func (w *Wait) Unwrap() error { return w.Err }

// RetryAfter reads a Retry-After header, which gives a number of seconds or
// an HTTP date, as a wait from now. It reports false for a header that is
// missing or that it cannot read. A date in the past is no wait.
func RetryAfter(header string, now time.Time) (time.Duration, bool) {
	header = strings.TrimSpace(header)
	if header == "" {
		return 0, false
	}
	if seconds, err := strconv.ParseUint(header, 10, 64); err == nil {
		// A count past Longest is cut there before it is multiplied, so
		// that no count overflows.
		return time.Duration(min(seconds, uint64(Longest/time.Second))) * time.Second, true
	}
	at, err := http.ParseTime(header)
	if err != nil {
		return 0, false
	}
	return max(at.Sub(now), 0), true
}

// Gate keeps the pace of one follower. The follower asks Open before a run
// and makes each delivery through Deliver. New returns one.
type Gate struct {
	now   func() time.Time
	limit time.Duration

	// A page's save resets the gate while a run may be delivering.
	mu    sync.Mutex
	until time.Time
}

// New returns an open gate that gives each delivery limit, which is
// Deadline but in a test, and reads the time from now.
func New(now func() time.Time, limit time.Duration) *Gate {
	return &Gate{now: now, limit: limit}
}

// Open reports whether the follower may deliver: no server it delivers to
// has asked it to wait until a later time.
func (g *Gate) Open() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return !g.now().Before(g.until)
}

// Deliver makes one delivery with the gate's deadline and returns its
// error. If the server asked to be called again later, the gate stays
// closed for as long as it asked, at most Longest.
func (g *Gate) Deliver(ctx context.Context, send func(context.Context) error) error {
	limited, cancel := context.WithTimeout(ctx, g.limit)
	defer cancel()
	err := send(limited)
	if wait, asked := errors.AsType[*Wait](err); asked {
		g.mu.Lock()
		// The wait counts from the answer, which the deadline keeps close
		// to the start of the delivery.
		g.until = g.now().Add(min(max(wait.For, 0), Longest))
		g.mu.Unlock()
	}
	return err
}

// Reset opens the gate. An Administrator who saved the follower's settings
// may have given it another server, which asked for nothing.
func (g *Gate) Reset() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.until = time.Time{}
}

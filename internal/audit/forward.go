package audit

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/agentoranger/belvedere/internal/certs"
)

// Limits that apply while the collector is unreachable.
const (
	// Waiting is the number of lines the queue holds.
	Waiting = 1000
	// Patience is how long the collector may be unreachable before an
	// alert is raised.
	Patience = 5 * time.Minute
	// hurry is the timeout for a connection and for writing a line.
	hurry = 10 * time.Second
	// parting is how long queued lines have to be sent at shutdown.
	parting = 3 * time.Second
	// longest is the maximum retry interval; the first is one second.
	longest = 30 * time.Second
	// brief is how long a connection must last to count as stable. One
	// closed sooner counts as refused; only a stable one ends an outage.
	brief = 5 * time.Second
	// datagram is the maximum UDP message; a longer line is truncated.
	datagram = 8192
)

// errEnded is for a collector that closes a connection at once, such as one
// requiring a client certificate, or a load balancer with no backend.
var errEnded = errors.New("connection closed by the syslog server immediately after connecting")

// facility is the syslog facility of every line: local0.
const facility = 16

// line is one queued log line, numbered in the order written.
type line struct {
	n        int64
	severity int
	at       time.Time
	text     []byte
}

// Forwarder sends every line of the service log to a syslog collector. It
// never blocks the log's writer: a single sender goroutine sends the queue,
// and a full queue drops and counts its oldest line. It never writes to the
// log itself.
type Forwarder struct {
	app string
	// now stamps lines and times connections and outages; timer starts the
	// wait before the next attempt. Connection deadlines use the real clock.
	now   func() time.Time
	timer func(time.Duration) *time.Timer
	wake  chan struct{}

	mu sync.Mutex
	// host returns the installation's name.
	host func() string
	// held is true until the first Set; startup lines queue until then.
	held bool
	to   Syslog
	// turn counts changes of destination, so the sender drops its
	// connection.
	turn  int
	queue []line
	// unsure holds the lines written to the open connection while it has
	// not lasted brief. A collector that closes it by then may have taken
	// none of them, so they are queued again; a stable one took them.
	unsure []line
	// written counts every line accepted.
	written int64
	// dropped counts lines dropped since the last line was sent, lost all
	// lines ever dropped.
	dropped, lost int64
	// away is when the collector became unreachable (or zero), fault why.
	// A connection ends the outage only once it has lasted brief (settle).
	away  time.Time
	fault error
	// live is the open connection, made at up.
	connected bool
	live      net.Conn
	up        time.Time
	// until is parting after the stop began, by when waiting lines must be
	// sent; zero before.
	until time.Time
}

// NewForwarder returns a forwarder that queues lines until Set gives it a
// destination. app is the application name in every line.
func NewForwarder(app string, now func() time.Time) *Forwarder {
	if now == nil {
		now = time.Now
	}
	return &Forwarder{app: word(app, 48), host: func() string { return "" }, now: now, timer: time.NewTimer, wake: make(chan struct{}, 1), held: true}
}

// Named sets the function giving the installation name every line carries,
// called for each line sent.
func (f *Forwarder) Named(host func() string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.host = host
}

// Write accepts one log line. It always succeeds and never blocks.
func (f *Forwarder) Write(p []byte) (int, error) {
	text := bytes.TrimRight(p, "\r\n")
	if len(text) == 0 {
		return len(p), nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.held && f.to.Way == Off {
		return len(p), nil
	}
	if len(f.queue) >= Waiting {
		f.queue = f.queue[1:]
		f.dropped++
		f.lost++
	}
	f.written++
	f.queue = append(f.queue, line{n: f.written, severity: severity(text), at: f.now(), text: bytes.Clone(text)})
	f.nudge()
	return len(p), nil
}

// nudge wakes the sender, which sleeps while it is idle.
func (f *Forwarder) nudge() {
	select {
	case f.wake <- struct{}{}:
	default:
	}
}

// Set changes the destination of later lines; Off discards the queue.
func (f *Forwarder) Set(to Syslog) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.held, f.to = false, to
	f.turn++
	f.away, f.fault, f.dropped, f.unsure = time.Time{}, nil, 0, nil
	if to.Way == Off {
		f.queue = nil
	}
	f.nudge()
}

// Status is the state of forwarding, for display on a page.
type Status struct {
	On, Connected bool
	// Away is when the collector became unreachable, or zero. Fault is the
	// reason for the page ("Last error:"), Cause the network's own words for
	// the log. They stay until a connection has lasted five seconds, so
	// Connected can be true meanwhile.
	Away         time.Time
	Fault, Cause string
	// Lost counts lines the full queue dropped since the service started.
	Waiting int
	Lost    int64
}

// Status returns the state of forwarding.
func (f *Forwarder) Status() Status {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.settle()
	status := Status{On: !f.held && f.to.Way != Off, Connected: f.connected, Away: f.away, Waiting: len(f.queue), Lost: f.lost}
	if f.fault != nil {
		status.Fault, status.Cause = why(f.fault), f.fault.Error()
	}
	return status
}

// lasted reports whether a connection made at up counts as stable.
func (f *Forwarder) lasted(up time.Time) bool {
	return f.now().Sub(up) >= brief
}

// settle ends the outage once the open connection is stable. No event marks
// that moment, so every read or change of the state calls settle first,
// holding the lock.
func (f *Forwarder) settle() {
	if f.connected && f.lasted(f.up) {
		f.away, f.fault, f.unsure = time.Time{}, nil, nil
	}
}

// resumed is the reason shown for an outage from before the start, until an
// attempt of this run gives its own.
const resumed = "the syslog server was unreachable when the service stopped"

// Resume continues an outage from before the start, so a restart neither
// ends nor restarts it. It does nothing while off or once a connection is
// stable.
func (f *Forwarder) Resume(began time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.held || f.to.Way == Off || f.connected && f.lasted(f.up) {
		return
	}
	if f.away.IsZero() || began.Before(f.away) {
		f.away = began
	}
	if f.fault == nil {
		f.fault = errors.New(resumed)
	}
}

// Failing reports whether the collector has been unreachable for at least
// Patience.
func (f *Forwarder) Failing() bool {
	status := f.Status()
	return status.On && !status.Away.IsZero() && f.now().Sub(status.Away) >= Patience
}

// failed records that sending to the collector failed, and why.
func (f *Forwarder) failed(turn int, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if turn != f.turn {
		return
	}
	// A failed stable connection starts a new outage; an unstable one
	// continues the outage it was made in.
	f.settle()
	f.connected = false
	if f.away.IsZero() {
		f.away = f.now()
	}
	f.fault = err
	// What the connection carried before it proved stable goes again, in
	// front of what waits: a duplicate is better than a lost line.
	f.queue, f.unsure = append(f.unsure, f.queue...), nil
	if over := len(f.queue) - Waiting; over > 0 {
		f.queue = f.queue[over:]
		f.dropped, f.lost = f.dropped+int64(over), f.lost+int64(over)
	}
}

// why words a failure for the page: the two an Administrator can act on are
// worded as for a failed SMTP server; any other keeps its own text.
func why(err error) string {
	dial, _ := errors.AsType[*net.OpError](err)
	switch {
	case certs.Untrusted(err):
		return "the certificate of the syslog server was rejected. It must match the hostname and be issued by the configured CA certificate or, if none is configured, by a CA the system trusts"
	case dial != nil && dial.Op == "dial", errors.Is(err, context.DeadlineExceeded):
		return "the syslog server did not respond"
	}
	return err.Error()
}

// Run is the single sender. It sends lines as written until the context ends,
// then sends the rest of the queue for up to parting.
func (f *Forwarder) Run(ctx context.Context) {
	var (
		conn  net.Conn
		turn  int
		pause time.Duration
		// shaky is true from a connection closed at once until one proves
		// stable.
		up    time.Time
		shaky bool
	)
	hang := func() {
		if conn != nil {
			conn.Close()
			conn = nil
		}
		f.mu.Lock()
		f.connected, f.live = false, nil
		f.mu.Unlock()
	}
	defer hang()
	// From the stop on, nothing waits for the collector past until: a write
	// under way gets that deadline here, later writes in write.
	stopped := make(chan struct{})
	defer context.AfterFunc(ctx, func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.until = time.Now().Add(parting)
		if f.live != nil {
			_ = f.live.SetWriteDeadline(f.until)
		}
		close(stopped)
	})()
	for {
		f.mu.Lock()
		to, now, held, until := f.to, f.turn, f.held, f.until
		gone := conn != nil && f.live != conn
		f.mu.Unlock()
		// The round after the stop is the last; it sends shutdown's lines.
		last := !until.IsZero()
		if now != turn {
			hang()
			turn, pause, shaky, gone = now, 0, false, false
		}
		// gone: the collector closed the connection. After a stable one,
		// reconnect at once. One closed sooner is a refused attempt, even if
		// lines were written: same backoff, and the outage keeps its start.
		refused := gone && !f.lasted(up)
		if gone {
			hang()
		}
		if refused {
			shaky = true
			f.failed(turn, errEnded)
		} else if gone || conn != nil && f.lasted(up) {
			shaky = false
		}
		// The stop ends an attempt under way; the last round makes its own
		// with what is left of parting.
		dial, within := ctx, hurry
		if last {
			dial, within = context.WithoutCancel(ctx), time.Until(until)
		}
		sent := false
		if !held && to.Way != Off {
			if conn == nil && !refused {
				var err error
				conn, err = connect(dial, to, f.now(), within)
				switch {
				case errors.Is(err, context.Canceled):
					// The stop ended it: nothing about the collector.
				case err != nil:
					f.failed(turn, err)
				default:
					up = f.now()
					f.mu.Lock()
					f.connected, f.live, f.up = true, conn, up
					f.mu.Unlock()
					// A collector never sends data, so the read ends only
					// when the connection closes. Wake the sender at once:
					// a line written to a closed connection is lost silently.
					go func(conn net.Conn) {
						_, _ = io.Copy(io.Discard, conn)
						conn.Close()
						f.mu.Lock()
						if f.live == conn {
							f.settle()
							f.connected, f.live = false, nil
						}
						f.nudge()
						f.mu.Unlock()
					}(conn)
				}
			}
			if conn != nil {
				if err := f.drain(conn, turn); err != nil {
					f.failed(turn, err)
					hang()
				} else {
					sent = true
				}
			}
		}
		if last {
			return
		}
		// After a failure, back off exponentially; else sleep until a line.
		var again <-chan time.Time
		var timer *time.Timer
		if !held && to.Way != Off && !sent {
			pause = min(max(2*pause, time.Second), longest)
			timer = f.timer(pause)
			again = timer.C
		} else if !shaky {
			pause = 0
		}
	wait:
		for {
			select {
			case <-stopped:
				break wait
			case <-again:
				break wait
			case <-f.wake:
				// A new line does not cut the backoff short; a new
				// destination does.
				f.mu.Lock()
				moved := f.turn != turn
				f.mu.Unlock()
				if again == nil || moved {
					break wait
				}
			}
		}
		if timer != nil {
			timer.Stop()
		}
	}
}

// drain sends the queue in order, at shutdown until until. A line leaves the
// queue only once written, and stays at hand until the connection has proved
// stable (unsure): a duplicate is better than a lost line.
func (f *Forwarder) drain(conn net.Conn, turn int) error {
	for {
		f.mu.Lock()
		if turn != f.turn || len(f.queue) == 0 || !f.until.IsZero() && time.Now().After(f.until) {
			f.mu.Unlock()
			return nil
		}
		next, dropped, named := f.queue[0], f.dropped, f.host
		f.mu.Unlock()
		host := named()
		// First tell the collector how many lines it missed.
		if dropped > 0 {
			gap := line{severity: 4, at: next.at, text: []byte(`{"time":"` + next.at.UTC().Format(time.RFC3339Nano) +
				`","level":"WARN","msg":"lines of the log were not forwarded: the collector was away","lines":` + strconv.FormatInt(dropped, 10) + `}`)}
			if err := f.write(conn, host, gap); err != nil {
				return err
			}
		}
		if err := f.write(conn, host, next); err != nil {
			return err
		}
		f.mu.Lock()
		if turn == f.turn {
			f.dropped -= min(dropped, f.dropped)
			// A full queue may have dropped this line meanwhile.
			if len(f.queue) > 0 && f.queue[0].n == next.n {
				f.queue = f.queue[1:]
				// settle forgets these once the connection is stable.
				if f.settle(); len(f.unsure) < Waiting {
					f.unsure = append(f.unsure, next)
				}
			}
		}
		f.mu.Unlock()
	}
}

// write sends one line as an RFC 5424 message, prefixed with its octet
// length over a stream (RFC 5425, RFC 6587) and alone in a datagram (RFC
// 5426). It must finish within hurry, or by until if sooner.
func (f *Forwarder) write(conn net.Conn, host string, l line) error {
	message := fmt.Appendf(nil, "<%d>1 %s %s %s %d - - ", facility*8+l.severity, l.at.UTC().Format("2006-01-02T15:04:05.000000Z"),
		word(host, 255), f.app, os.Getpid())
	message = append(message, l.text...)
	if _, packet := conn.(net.PacketConn); packet {
		message = message[:min(len(message), datagram)]
	} else {
		message = append(fmt.Appendf(nil, "%d ", len(message)), message...)
	}
	// The lock keeps this deadline from overriding the stop's shorter one.
	f.mu.Lock()
	deadline := time.Now().Add(hurry)
	if !f.until.IsZero() && f.until.Before(deadline) {
		deadline = f.until
	}
	err := conn.SetWriteDeadline(deadline)
	f.mu.Unlock()
	if err != nil {
		return err
	}
	_, err = conn.Write(message)
	return err
}

// connect connects to the collector. Over TLS its certificate must be valid
// for its host name and signed by the pasted CA, or else a system CA.
func connect(ctx context.Context, to Syslog, now time.Time, within time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, within)
	defer cancel()
	address := net.JoinHostPort(to.Host, strconv.Itoa(to.Port))
	dialer := &net.Dialer{}
	switch to.Way {
	case UDP:
		return dialer.DialContext(ctx, "udp", address)
	case TCP:
		return dialer.DialContext(ctx, "tcp", address)
	}
	secure, err := certs.ClientTLS(to.Host, to.CA, now)
	if err != nil {
		return nil, err
	}
	return (&tls.Dialer{NetDialer: dialer, Config: secure}).DialContext(ctx, "tcp", address)
}

// severity maps the level near the line's start to a syslog severity: error
// 3, warning 4, info 6, debug 7.
func severity(text []byte) int {
	const key = `"level":"`
	head := text[:min(len(text), 96)]
	_, level, ok := bytes.Cut(head, []byte(key))
	if !ok {
		return 6
	}
	switch {
	case bytes.HasPrefix(level, []byte("ERROR")):
		return 3
	case bytes.HasPrefix(level, []byte("WARN")):
		return 4
	case bytes.HasPrefix(level, []byte("DEBUG")):
		return 7
	}
	return 6
}

// word makes a name a valid syslog header field: printable ASCII without
// spaces, at most most bytes, "-" if empty.
func word(name string, most int) string {
	name = strings.Map(func(r rune) rune {
		if r <= ' ' || r > '~' {
			return -1
		}
		return r
	}, name)
	if len(name) > most {
		name = name[:most]
	}
	if name == "" {
		return "-"
	}
	return name
}

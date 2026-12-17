package audit

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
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
	// Waiting is the queue size. When the queue is full, the oldest line
	// is dropped and counted.
	Waiting = 1000
	// Patience is how long the collector may be unreachable before an
	// alert is raised.
	Patience = 5 * time.Minute
	// hurry is the timeout for making a connection and for writing a line.
	hurry = 10 * time.Second
	// parting is how long queued lines have to be sent at shutdown.
	parting = 3 * time.Second
	// longest is the maximum retry interval. The first retry is after one
	// second.
	longest = 30 * time.Second
	// brief is how long a connection must last to count as stable. A
	// connection the collector closes sooner counts as refused, and only a
	// stable connection ends an outage.
	brief = 5 * time.Second
	// datagram is the maximum size of a UDP message. A longer line is
	// truncated.
	datagram = 8192
)

// errEnded is the error for a collector that accepts a connection and
// closes it immediately, for example one that requires a client
// certificate, or a load balancer with no backend.
var errEnded = errors.New("connection closed by the syslog server immediately after connecting")

// facility is the syslog facility of every line: local0.
const facility = 16

// line is one log line queued for the collector, numbered in the order the
// lines were written.
type line struct {
	n        int64
	severity int
	at       time.Time
	text     []byte
}

// Forwarder sends every line of the service log to a syslog collector as it
// is written to the file. The log writes to it in addition to the file, and
// it never blocks that writer: each line is queued and sent by a single
// sender goroutine. When the queue is full, the oldest line is dropped and
// counted. The Forwarder never writes to the log itself.
type Forwarder struct {
	app string
	// now is the clock: it gives each line its time and measures how long
	// a connection and an outage have lasted. timer starts the wait before
	// the next attempt. The deadlines of a connection are the network's
	// own and follow the real clock.
	now   func() time.Time
	timer func(time.Duration) *time.Timer
	wake  chan struct{}

	mu sync.Mutex
	// host returns the name of this installation.
	host func() string
	// held is true until the first call to Set. Lines written during
	// startup are queued until then.
	held bool
	to   Syslog
	// turn is incremented on every change of destination, so that the
	// sender closes its current connection.
	turn  int
	queue []line
	// written counts every line ever accepted.
	written int64
	// dropped counts the lines dropped since the last line was sent, and
	// lost counts every line ever dropped.
	dropped, lost int64
	// away is when the collector became unreachable, or zero, and fault is
	// the reason. Making a connection changes neither: the outage ends
	// when a connection has lasted brief, which settle finds out.
	away  time.Time
	fault string
	// connected is true while a connection is open, live is that
	// connection, and up is when it was made.
	connected bool
	live      net.Conn
	up        time.Time
}

// NewForwarder returns a forwarder that queues lines until Set gives it a
// destination. app is the application name in every line.
func NewForwarder(app string, now func() time.Time) *Forwarder {
	if now == nil {
		now = time.Now
	}
	return &Forwarder{app: word(app, 48), host: func() string { return "" }, now: now, timer: time.NewTimer, wake: make(chan struct{}, 1), held: true}
}

// Named sets the function that returns this installation's name, which
// every line carries. It is called each time a line is sent.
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

// Set changes the destination for all later lines. Turning forwarding off
// discards the queue.
func (f *Forwarder) Set(to Syslog) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.held, f.to = false, to
	f.turn++
	f.away, f.fault, f.dropped = time.Time{}, "", 0
	if to.Way == Off {
		f.queue = nil
	}
	f.nudge()
}

// Status is the state of forwarding, for display on a page.
type Status struct {
	// On is true while forwarding is enabled, and Connected while a
	// connection to the collector is open.
	On, Connected bool
	// Away is when the collector became unreachable, or zero, and Fault is
	// the reason, worded for an Administrator. Both stay until a
	// connection has lasted five seconds, so Connected can be true
	// meanwhile.
	Away  time.Time
	Fault string
	// Waiting is the number of queued lines, and Lost the number dropped
	// since the service started because the queue was full.
	Waiting int
	Lost    int64
}

// Status returns the state of forwarding.
func (f *Forwarder) Status() Status {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.settle()
	return Status{On: !f.held && f.to.Way != Off, Connected: f.connected, Away: f.away, Fault: f.fault, Waiting: len(f.queue), Lost: f.lost}
}

// lasted reports whether a connection made at up has lasted long enough to
// count as stable.
func (f *Forwarder) lasted(up time.Time) bool {
	return f.now().Sub(up) >= brief
}

// settle ends the outage once the open connection is stable. Nothing calls
// the forwarder at that moment, so each reader and each change of the
// connection's state settles first. The caller holds the lock.
func (f *Forwarder) settle() {
	if f.connected && f.lasted(f.up) {
		f.away, f.fault = time.Time{}, ""
	}
}

// resumed is the reason shown for an outage that began before the service
// started, until an attempt of this run gives its own.
const resumed = "the syslog server was unreachable when the service stopped"

// Resume continues an outage that began before the service started, so
// that a restart neither ends it nor starts it again. It changes nothing
// while forwarding is off, or once a connection is stable.
func (f *Forwarder) Resume(began time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.held || f.to.Way == Off || f.connected && f.lasted(f.up) {
		return
	}
	if f.away.IsZero() || began.Before(f.away) {
		f.away = began
	}
	if f.fault == "" {
		f.fault = resumed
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
	// A stable connection that fails starts a new outage. One that fails
	// sooner continues the outage it was made in.
	f.settle()
	f.connected = false
	if f.away.IsZero() {
		f.away = f.now()
	}
	f.fault = err.Error()
}

// Run is the single sender. It sends lines as they are written until the
// context is cancelled, and then sends the remaining queue for a short time.
func (f *Forwarder) Run(ctx context.Context) {
	var (
		conn  net.Conn
		turn  int
		pause time.Duration
		// up is when the connection was made. shaky is true from a
		// connection that was closed immediately until one proves stable.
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
	for last := false; ; {
		f.mu.Lock()
		to, now, held := f.to, f.turn, f.held
		gone := conn != nil && f.live != conn
		f.mu.Unlock()
		if now != turn {
			hang()
			turn, pause, shaky, gone = now, 0, false, false
		}
		// The collector closed the connection. After a stable connection,
		// reconnect immediately. A connection closed right after it was made
		// counts as refused, even if lines were written to it: it is a
		// failed attempt like any other, with the same backoff, and the
		// outage keeps its earlier start time.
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
		// The lines logged during shutdown are sent after the context is
		// cancelled, within a short deadline.
		within, until := hurry, time.Time{}
		if last {
			within, until = parting, time.Now().Add(parting)
		}
		sent := false
		if !held && to.Way != Off {
			if conn == nil && !refused {
				var err error
				if conn, err = connect(context.WithoutCancel(ctx), to, f.now(), within); err != nil {
					f.failed(turn, err)
				} else {
					up = f.now()
					f.mu.Lock()
					f.connected, f.live, f.up = true, conn, up
					f.mu.Unlock()
					// A collector never sends data, so anything that ends
					// the read means the connection closed. Wake the sender
					// at once: a line written to a closed connection would
					// be lost silently.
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
				if err := f.drain(conn, turn, until); err != nil {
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
		// After a failure, retry with exponential backoff. Otherwise, sleep
		// until a line is written.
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
			case <-ctx.Done():
				// One more round, for the lines logged during shutdown.
				last = true
				break wait
			case <-again:
				break wait
			case <-f.wake:
				// A line written while the collector is unreachable does
				// not shorten the backoff. A change of destination does.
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

// drain sends the queued lines in order, until the deadline if one is
// given. A line is removed from the queue only after it was written, so a
// failed line is sent again: a duplicate is better than a lost line.
func (f *Forwarder) drain(conn net.Conn, turn int, until time.Time) error {
	for {
		f.mu.Lock()
		if turn != f.turn || len(f.queue) == 0 || !until.IsZero() && time.Now().After(until) {
			f.mu.Unlock()
			return nil
		}
		next, dropped, named := f.queue[0], f.dropped, f.host
		f.mu.Unlock()
		host := named()
		// First tell the collector how many lines were dropped.
		if dropped > 0 {
			gap := line{severity: 4, at: next.at, text: []byte(`{"time":"` + next.at.UTC().Format(time.RFC3339Nano) +
				`","level":"WARN","msg":"lines of the log were not forwarded: the collector was away","lines":` + strconv.FormatInt(dropped, 10) + `}`)}
			if err := f.write(conn, host, gap, until); err != nil {
				return err
			}
		}
		if err := f.write(conn, host, next, until); err != nil {
			return err
		}
		f.mu.Lock()
		if turn == f.turn {
			f.dropped -= min(dropped, f.dropped)
			// If the queue filled up meanwhile, Write has already dropped
			// this line.
			if len(f.queue) > 0 && f.queue[0].n == next.n {
				f.queue = f.queue[1:]
			}
		}
		f.mu.Unlock()
	}
}

// write sends one line as an RFC 5424 message. Over a stream connection
// the message is prefixed with its length in octets (RFC 5425, RFC 6587).
// A datagram holds the message alone (RFC 5426). The write must finish by
// the deadline, if one is given.
func (f *Forwarder) write(conn net.Conn, host string, l line, until time.Time) error {
	message := fmt.Appendf(nil, "<%d>1 %s %s %s %d - - ", facility*8+l.severity, l.at.UTC().Format("2006-01-02T15:04:05.000000Z"),
		word(host, 255), f.app, os.Getpid())
	message = append(message, l.text...)
	if _, packet := conn.(net.PacketConn); packet {
		message = message[:min(len(message), datagram)]
	} else {
		message = append(fmt.Appendf(nil, "%d ", len(message)), message...)
	}
	deadline := time.Now().Add(hurry)
	if !until.IsZero() && until.Before(deadline) {
		deadline = until
	}
	if err := conn.SetWriteDeadline(deadline); err != nil {
		return err
	}
	_, err := conn.Write(message)
	return err
}

// connect connects to the collector with the configured protocol. Over
// TLS, the collector's certificate must be valid for its host name and
// signed by the pasted CA, or else by a CA the system trusts.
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
	secure := &tls.Config{ServerName: to.Host, MinVersion: tls.VersionTLS12}
	if to.CA != "" {
		_, authorities, err := certs.Authorities([]byte(to.CA), now)
		if err != nil {
			return nil, err
		}
		secure.RootCAs = x509.NewCertPool()
		for _, authority := range authorities {
			secure.RootCAs.AddCert(authority)
		}
	}
	return (&tls.Dialer{NetDialer: dialer, Config: secure}).DialContext(ctx, "tcp", address)
}

// severity maps the line's level, which the log writes near the start of
// the line, to a syslog severity: error 3, warning 4, info 6, debug 7.
func severity(text []byte) int {
	const key = `"level":"`
	head := text[:min(len(text), 96)]
	at := bytes.Index(head, []byte(key))
	if at < 0 {
		return 6
	}
	level := head[at+len(key):]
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

// word makes a name valid for a syslog header field: printable ASCII with
// no spaces, at most most bytes, and "-" if nothing is left.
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

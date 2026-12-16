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

// How the forwarder holds on while the collector is away.
const (
	// Waiting is how many lines wait for the collector. When more are
	// written, the oldest goes and is counted.
	Waiting = 1000
	// Patience is how long the collector may be away before that is an alert.
	Patience = 5 * time.Minute
	// A connection is made, and a line written, within this or not at all.
	hurry = 10 * time.Second
	// At the stop, what still waits has this long to leave.
	parting = 3 * time.Second
	// The collector is asked again after a second, and then at most this far
	// apart.
	longest = 30 * time.Second
	// A connection the collector ends within this of taking it was refused.
	brief = 5 * time.Second
	// A datagram holds a line up to this many bytes. A longer line is cut.
	datagram = 8192
)

// errEnded is the fault of a collector that takes a connection and ends it:
// one that asks for a client certificate, or stands behind a balancer with
// nothing behind it.
var errEnded = errors.New("connection closed by the syslog server immediately after connecting")

// The facility every line is sent under: local use 0.
const facility = 16

// line is one line of the log on its way to the collector, numbered as
// they were written.
type line struct {
	n        int64
	severity int
	at       time.Time
	text     []byte
}

// Forwarder sends every line of the service's log to a syslog collector, as
// it is written to the file. It is a writer the log writes to beside the
// file, and it never keeps that writer waiting: a line is put in a queue
// and sent by one sender, and where the queue is full the oldest line goes
// and is counted. It never writes to the log itself.
type Forwarder struct {
	app  string
	now  func() time.Time
	wake chan struct{}

	mu sync.Mutex
	// host returns the name of this installation.
	host func() string
	// held is true until somebody said where lines go: the lines of a start
	// wait meanwhile.
	held bool
	to   Syslog
	// turn changes whenever where lines go does, so that the sender leaves
	// the connection it has.
	turn  int
	queue []line
	// written counts every line ever taken.
	written int64
	// dropped counts the lines that went unsent since the last that left,
	// and lost every line that ever did.
	dropped, lost int64
	// away is since when the collector does not take a line, or zero, and
	// fault why. was is what away was before a connection was made that has
	// yet to stand: a connection that is ended at once ends no absence.
	away, was time.Time
	fault     string
	// connected is true while a connection stands, and live is that
	// connection.
	connected bool
	live      net.Conn
}

// NewForwarder returns a forwarder that holds what it is given until Set
// says where it goes. app names the application in every line.
func NewForwarder(app string, now func() time.Time) *Forwarder {
	if now == nil {
		now = time.Now
	}
	return &Forwarder{app: word(app, 48), host: func() string { return "" }, now: now, wake: make(chan struct{}, 1), held: true}
}

// Named says how the name of this installation is found, which every line
// carries: it is asked when a line is sent.
func (f *Forwarder) Named(host func() string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.host = host
}

// Write takes one line of the log. It always takes it, and at once.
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

// nudge wakes the sender, which sleeps while it has nothing to do.
func (f *Forwarder) nudge() {
	select {
	case f.wake <- struct{}{}:
	default:
	}
}

// Set says where lines go from now on. Turned off, what waits is forgotten.
func (f *Forwarder) Set(to Syslog) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.held, f.to = false, to
	f.turn++
	f.away, f.was, f.fault, f.dropped = time.Time{}, time.Time{}, "", 0
	if to.Way == Off {
		f.queue = nil
	}
	f.nudge()
}

// Status is how forwarding stands, for a page.
type Status struct {
	// On is true while lines are sent somewhere, and Connected while the
	// collector is there to take them.
	On, Connected bool
	// Away is since when the collector takes no line, or zero, and Fault
	// why, in words for an Administrator.
	Away  time.Time
	Fault string
	// Waiting is how many lines wait, and Lost how many were dropped since
	// the service started because more than could wait were written.
	Waiting int
	Lost    int64
}

// Status returns how forwarding stands.
func (f *Forwarder) Status() Status {
	f.mu.Lock()
	defer f.mu.Unlock()
	return Status{On: !f.held && f.to.Way != Off, Connected: f.connected, Away: f.away, Fault: f.fault, Waiting: len(f.queue), Lost: f.lost}
}

// Failing reports whether the collector has been away for longer than an
// installation waits before it says so.
func (f *Forwarder) Failing() bool {
	status := f.Status()
	return status.On && !status.Away.IsZero() && f.now().Sub(status.Away) >= Patience
}

// failed notes that the collector did not take a line, and why.
func (f *Forwarder) failed(turn int, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if turn != f.turn {
		return
	}
	f.connected = false
	if f.away.IsZero() {
		f.away = f.now()
		if !f.was.IsZero() {
			f.away = f.was
		}
	}
	f.fault = err.Error()
}

// stood notes that the connection held: the absence before it is over.
func (f *Forwarder) stood(turn int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if turn == f.turn {
		f.was = time.Time{}
	}
}

// Run sends what is written until the context ends, and then what still
// waits, for a short while. It is the one sender.
func (f *Forwarder) Run(ctx context.Context) {
	var (
		conn  net.Conn
		turn  int
		pause time.Duration
		// up is when the connection was made, and shaky is true from a
		// connection that was ended as soon as it was made until one stood.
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
		// The collector ended the connection. One that stood a while is
		// asked for another at once. One that was ended as soon as it was
		// made was refused, whatever was written into it meanwhile: a failed
		// try like any other, with the pause of one, and the collector is
		// away since when it was before.
		refused := gone && time.Since(up) < brief
		if gone {
			hang()
		}
		if refused {
			shaky = true
			f.failed(turn, errEnded)
		} else if gone || conn != nil && time.Since(up) >= brief {
			shaky = false
			f.stood(turn)
		}
		// The lines of the stop itself are sent after the context ended,
		// and have a short while for it.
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
					up = time.Now()
					f.mu.Lock()
					if f.was.IsZero() {
						f.was = f.away
					}
					f.connected, f.live, f.away, f.fault = true, conn, time.Time{}, ""
					f.mu.Unlock()
					// A collector says nothing. Whatever ends the read ended
					// the connection, and the sender is told at once: a line
					// written into a connection that is gone would be lost
					// without a word.
					go func(conn net.Conn) {
						_, _ = io.Copy(io.Discard, conn)
						conn.Close()
						f.mu.Lock()
						if f.live == conn {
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
		// After a failure the collector is asked again, soon and then less
		// often. Otherwise the sender sleeps until a line is written.
		var again <-chan time.Time
		var timer *time.Timer
		if !held && to.Way != Off && !sent {
			pause = min(max(2*pause, time.Second), longest)
			timer = time.NewTimer(pause)
			again = timer.C
		} else if !shaky {
			pause = 0
		}
	wait:
		for {
			select {
			case <-ctx.Done():
				// One more round, for the lines of the stop itself.
				last = true
				break wait
			case <-again:
				break wait
			case <-f.wake:
				// A line that is written while the collector is away does
				// not hurry the next try. A change of where lines go does.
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

// drain sends what waits, in order, until a time where one is given. A line
// leaves the queue once it was written, so one that failed is sent again:
// twice is better than never.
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
		// The collector is told first what it did not get.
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
			// The queue moved on by itself where it was full meanwhile.
			if len(f.queue) > 0 && f.queue[0].n == next.n {
				f.queue = f.queue[1:]
			}
			f.away, f.fault = time.Time{}, ""
		}
		f.mu.Unlock()
	}
}

// write sends one line as a message of RFC 5424. Over a connection it is
// counted in octets ahead of itself (RFC 5425, RFC 6587), and a datagram is
// the message alone (RFC 5426). It has until the time given, where one is.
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

// connect reaches the collector the way that is set. Over TLS its
// certificate has to be good for its name, by the authority that was
// pasted or else by one the system trusts.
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

// severity reads a line's level, which the log writes near its start, as
// syslog counts it: an error 3, a warning 4, a notice of what happened 6.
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

// word makes a name one a message's header takes: printable ASCII without
// a space, of a length, and a hyphen where nothing is left.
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

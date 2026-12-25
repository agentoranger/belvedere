package audit

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/agentoranger/belvedere/internal/brand"
	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/logfile"
)

// The timings of log forwarding.
const (
	// Patience is how long the collector may be unreachable before an
	// alert is raised.
	Patience = 5 * time.Minute
	// look is how often the sender looks for new lines.
	look = time.Second
	// hurry is the timeout for a connection and for writing a line.
	hurry = 10 * time.Second
	// parting is how long sending may go on after the service was stopped.
	// writing is how long the service's last lines may take to reach the log,
	// which another process writes, and closing how long the collector may
	// take to close its side once the service's has ended or failed.
	parting = 3 * time.Second
	writing = 100 * time.Millisecond
	closing = time.Second
	// longest is the maximum retry interval; the first is one second.
	longest = 30 * time.Second
	// brief is how long a connection must stay open to count as accepted,
	// and after a line to count that line as delivered.
	brief = 5 * time.Second
	// unanswered is how long the network may leave a line unacknowledged
	// before the connection fails. It is shorter than brief, so that a line
	// lost on the way never counts as delivered.
	unanswered = 4 * time.Second
	// held is the most bytes of lines that the system may hold until the
	// network takes them. By default they are megabytes, for which a slow
	// network needs longer than brief.
	held = 64 << 10
	// trial is how long the connection of a test message must stay open. A
	// collector that refuses it closes it sooner.
	trial = 2 * time.Second
	// largest is the most bytes of a message, which RFC 5425 expects every
	// collector to accept. A longer line, such as a panic with its stack, is
	// truncated: a collector that closes the connection over it would get it
	// again and again, and never a line after it.
	largest = 8192
)

// errEnded is for a collector that closes a connection at once, such as a
// load balancer with no backend.
var errEnded = errors.New("connection closed by the syslog server immediately after connecting")

// facility is the syslog facility of every line: local0.
const facility = 16

// forwarder sends the service log to a syslog collector. The log's own files
// are the queue: a place in them says how far the collector has it, so a line
// waits through an outage, a restart or a power cut for as long as the log is
// kept. One goroutine sends (run). Nothing here writes to the log.
type forwarder struct {
	log logfile.Log
	// app and host are the names in every line, the application's and the
	// installation's.
	app  string
	host func() string
	// certificate returns the certificate to present to a collector that
	// asks for one, or nil.
	certificate func() (*tls.Certificate, error)
	// now times connections and outages; the deadlines of a connection use
	// the real clock. every is look, last is writing and within is hurry,
	// which a test changes.
	now                 func() time.Time
	every, last, within time.Duration
	wake                chan struct{}

	mu sync.Mutex
	to Syslog
	// halted is set while forwarding is off only because its settings could
	// not be read. The lines written meanwhile are sent later.
	halted bool
	// turn counts changes of destination, so that a connection being made
	// to the last one is given up.
	turn int
	// live is the open connection, made at up, or nil. closed is closed once
	// it has ended, and leaving is set before the service closes its side.
	live    net.Conn
	up      time.Time
	closed  chan struct{}
	leaving bool
	// sent is the place after the last line written. sure is the place up to
	// which lines count as delivered, and where a new connection starts: a
	// line sent twice is better than one lost. mark is where sent was at
	// marked, and becomes sure once the connection has stayed open for brief
	// since.
	sent, mark, sure logfile.Place
	marked           time.Time
	// away is when the collector became unreachable (or zero), fault why.
	away  time.Time
	fault error
	// pause is how long the last failed attempt made the sender wait, until
	// next.
	pause time.Duration
	next  time.Time
}

// newForwarder returns a forwarder that begins after a place in the log.
func newForwarder(log logfile.Log, to Syslog, after logfile.Place) *forwarder {
	f := &forwarder{log: log, app: strings.ToLower(brand.Name), every: look, last: writing, within: hurry, wake: make(chan struct{}, 1), to: to, sure: after}
	f.disconnected()
	return f
}

// set changes the destination. Turned on, forwarding begins with the next
// line; another destination goes on where the last one stopped.
func (f *forwarder) set(to Syslog) {
	f.anew(func() {
		if f.to.Way == Off && !f.halted {
			f.sure = logfile.Place{At: f.now()}
		}
		f.to, f.halted, f.away, f.fault = to, false, time.Time{}, nil
	})
}

// anew connects anew, after a change of what a connection is made with. An
// outage that the change does not end goes on.
func (f *forwarder) anew(change func()) {
	f.mu.Lock()
	change()
	f.turn++
	f.pause, f.next = 0, time.Time{}
	conn := f.live
	f.disconnected()
	f.mu.Unlock()
	if conn != nil {
		conn.Close()
	}
	f.nudge()
}

// disconnected records, holding the lock, that no connection is open.
func (f *forwarder) disconnected() {
	f.live, f.mark, f.sent = nil, f.sure, f.sure
}

// nudge wakes the sender before its next look.
func (f *forwarder) nudge() {
	select {
	case f.wake <- struct{}{}:
	default:
	}
}

// Status is the state of forwarding, for display on a page.
type Status struct {
	On, Connected bool
	// Halted is set while forwarding is off only because its settings could
	// not be read. A save sends the lines written meanwhile.
	Halted bool
	// Away is when the collector became unreachable, or zero. Fault is the
	// reason for the page ("Last error:"), Cause the network's own words for
	// the log. They stay until a connection has lasted five seconds, so
	// Connected can be true meanwhile.
	Away         time.Time
	Fault, Cause string
	// Last is the time of the last line sent, or zero before the first.
	Last time.Time
}

func (f *forwarder) status() Status {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.settle()
	status := Status{On: f.to.Way != Off, Connected: f.live != nil, Halted: f.halted, Away: f.away}
	if f.fault != nil {
		status.Fault, status.Cause = Why(f.fault), f.fault.Error()
	}
	if f.sent.File != "" {
		status.Last = f.sent.At
	}
	return status
}

// failing reports whether the collector has been unreachable for at least
// Patience.
func (f *forwarder) failing() bool {
	status := f.status()
	return status.On && !status.Away.IsZero() && f.now().Sub(status.Away) >= Patience
}

// waiting counts the lines that were not sent yet and returns the time of
// the first. It gives up once ctx ends.
func (f *forwarder) waiting(ctx context.Context) (lines int, since time.Time, err error) {
	f.mu.Lock()
	on, after := f.to.Way != Off, f.sent
	f.mu.Unlock()
	if !on {
		return 0, time.Time{}, nil
	}
	err = f.log.Read(after, func(line logfile.Line) error {
		if lines++; lines == 1 {
			since = line.At
		}
		return ctx.Err()
	})
	return lines, since, err
}

// place returns where the next start goes on, or a zero place while
// forwarding is off.
func (f *forwarder) place() logfile.Place {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.to.Way == Off && !f.halted {
		return logfile.Place{}
	}
	return f.sure
}

// settle ends the outage once the connection has stayed open for brief, and
// counts the lines up to mark as delivered once it has since marked. No event
// marks these moments, so the sender calls settle at every look and after
// every line, and what shows the state or ends the connection calls it first.
// The caller holds the lock.
func (f *forwarder) settle() {
	now := f.now()
	if f.live == nil || now.Sub(f.up) < brief {
		return
	}
	f.away, f.fault, f.pause = time.Time{}, nil, 0
	if now.Sub(f.marked) >= brief {
		f.sure, f.mark, f.marked = f.mark, f.sent, now
	}
}

// resumed is the reason shown for an outage from before the start, until an
// attempt of this run gives its own.
const resumed = "the syslog server was unreachable when the service stopped"

// resume continues an outage from before the start, so a restart neither
// ends nor restarts it. It does nothing while off or once a connection is
// stable.
func (f *forwarder) resume(began time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.to.Way == Off || f.live != nil && f.now().Sub(f.up) >= brief {
		return
	}
	if f.away.IsZero() || began.Before(f.away) {
		f.away = began
	}
	if f.fault == nil {
		f.fault = errors.New(resumed)
	}
}

// failed records, holding the lock, a failed attempt and when the next one
// is due.
func (f *forwarder) failed(err error) {
	if f.away.IsZero() {
		f.away = f.now()
	}
	f.fault = err
	f.pause = min(max(2*f.pause, time.Second), longest)
	f.next = f.now().Add(f.pause)
}

// ended closes a connection that failed with err or, without one, was closed
// by the collector. One that ended within brief was refused: the outage goes
// on, the wait gets longer, and what it carried is sent again. After a stable
// one the sender's next look connects again, and a collector that closes its
// side because the service leaves has read every line.
func (f *forwarder) ended(conn net.Conn, err error) {
	f.mu.Lock()
	if f.live == conn {
		f.settle()
		switch {
		case f.now().Sub(f.up) < brief:
			if err == nil {
				err = errEnded
			}
			f.failed(err)
		case err == nil && f.leaving:
			f.sure = f.sent
		}
		f.disconnected()
	}
	f.mu.Unlock()
	// Closed any sooner, watch would give the closing as the reason.
	conn.Close()
}

// Why words a failure of the connection for the page: those an Administrator
// can act on as for a failed SMTP server, any other in its own text.
func Why(err error) string {
	network, _ := errors.AsType[*net.OpError](err)
	slow, _ := errors.AsType[net.Error](err)
	switch {
	case certs.Untrusted(err):
		return "the certificate of the syslog server was rejected. It must match the hostname and be issued by the configured CA certificate or, if none is configured, by a CA the system trusts"
	case network != nil && network.Op == "remote error":
		// The collector's TLS alert, such as that of one that requires a
		// client certificate.
		return "the syslog server refused the TLS connection (" + strings.TrimPrefix(network.Err.Error(), "tls: ") + ")"
	case network != nil && network.Op == "dial", slow != nil && slow.Timeout(), errors.Is(err, syscall.ECONNREFUSED):
		return "the syslog server did not respond"
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE):
		return errEnded.Error()
	}
	return err.Error()
}

// run is the single sender. It sends each line within a second until ctx
// ends, then what the log holds by then.
func (f *forwarder) run(ctx context.Context) {
	sending, end := context.WithCancel(context.WithoutCancel(ctx))
	defer end()
	defer context.AfterFunc(ctx, func() { time.AfterFunc(parting, end) })()
	ticks := time.NewTicker(f.every)
	defer ticks.Stop()
	for ctx.Err() == nil {
		f.round(sending)
		select {
		case <-ctx.Done():
		case <-ticks.C:
		case <-f.wake:
		}
	}
	time.Sleep(f.last)
	f.round(sending)
	f.leave(sending)
}

// round sends every line that is new, over the open connection or over a new
// one if an attempt is due.
func (f *forwarder) round(ctx context.Context) {
	conn := f.connection(ctx)
	if conn == nil {
		return
	}
	f.mu.Lock()
	f.settle()
	after, closed := f.sent, f.closed
	f.mu.Unlock()
	var refused error
	err := f.log.Read(after, func(line logfile.Line) error {
		if line.Lost {
			refused = f.write(conn, gap(after.At, line.At))
		}
		if refused == nil {
			refused = f.write(conn, line)
		}
		if refused == nil {
			f.took(conn, line.Place())
		}
		return refused
	})
	switch delivered := f.rest(conn); {
	case refused != nil:
		// The collector's own reason, such as a TLS alert, is what watch
		// reads. The failed write says only that the connection has ended.
		select {
		case <-closed:
		case <-time.After(closing):
		}
		f.ended(conn, refused)
	case err != nil && delivered:
		// Ended any sooner, every attempt would send again what the log has
		// before the part that cannot be read.
		f.ended(conn, fmt.Errorf("the service log cannot be read: %w", err))
	}
}

// rest is the end of a round, after which the sender waits. The five seconds
// of the lines sent begin here unless they run for earlier ones: a collector
// that ends an idle connection after them would get the same lines again on
// each. It reports whether every line sent counts as delivered.
func (f *forwarder) rest(conn net.Conn) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.live == conn && f.mark == f.sure {
		f.mark, f.marked = f.sent, f.now()
	}
	return f.sure == f.sent
}

// took moves sent to a place, unless the connection has ended since.
func (f *forwarder) took(conn net.Conn, to logfile.Place) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.live == conn {
		f.sent = to
		f.settle()
	}
}

// gap is the line that tells the collector what it may have missed.
func gap(since, until time.Time) logfile.Line {
	return logfile.Line{At: until, Level: slog.LevelWarn, Text: compose(until, slog.LevelWarn,
		"lines may be missing here: the log no longer holds the last line that was forwarded", slog.Time("since", since))}
}

// compose returns a line as the service's logger writes it.
func compose(at time.Time, level slog.Level, text string, more ...slog.Attr) []byte {
	var line bytes.Buffer
	record := slog.NewRecord(at, level, text, 0)
	record.AddAttrs(more...)
	// Writing to a bytes.Buffer cannot fail.
	_ = slog.NewJSONHandler(&line, nil).Handle(context.Background(), record)
	return bytes.TrimSpace(line.Bytes())
}

// connection returns the open connection or, if an attempt is due, a new one.
// The result is nil if there is none.
func (f *forwarder) connection(ctx context.Context) net.Conn {
	f.mu.Lock()
	live, to, turn := f.live, f.to, f.turn
	due := to.Way != Off && !f.now().Before(f.next)
	f.mu.Unlock()
	if live != nil || !due {
		return live
	}
	conn, err := f.connect(ctx, to)
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case turn != f.turn:
		if err == nil {
			conn.Close()
		}
		return nil
	case err != nil:
		f.failed(err)
		return nil
	}
	f.live, f.up, f.marked, f.closed = conn, f.now(), f.now(), make(chan struct{})
	go f.watch(ctx, conn, f.closed)
	return conn
}

// watch waits for a connection to end, by the collector or with ctx. A
// collector never sends data, so a read returns only then. Without it, a line
// written to a closed connection would be lost silently.
func (f *forwarder) watch(ctx context.Context, conn net.Conn, closed chan struct{}) {
	defer close(closed)
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	_, err := io.Copy(io.Discard, conn)
	f.ended(conn, err)
}

// leave closes the connection when the service stops. A collector that closes
// its side in return has read every line, so the next start sends none of
// them again. UDP has no such answer, and its lines count as delivered.
func (f *forwarder) leave(ctx context.Context) {
	f.mu.Lock()
	conn, closed := f.live, f.closed
	f.leaving = true
	if _, packet := conn.(net.PacketConn); packet && f.away.IsZero() {
		f.sure = f.sent
	}
	f.mu.Unlock()
	if conn == nil {
		return
	}
	if half, ok := conn.(interface{ CloseWrite() error }); ok && half.CloseWrite() == nil {
		select {
		case <-closed:
		case <-ctx.Done():
		case <-time.After(closing):
		}
	}
	conn.Close()
	<-closed
}

// try sends a line over a connection of its own and returns why the collector
// did not accept it.
func (f *forwarder) try(ctx context.Context, text []byte) error {
	f.mu.Lock()
	to := f.to
	f.mu.Unlock()
	conn, err := f.connect(ctx, to)
	if err != nil {
		return err
	}
	defer conn.Close()
	if err := f.write(conn, logfile.Line{At: f.now(), Level: slog.LevelInfo, Text: text}); err != nil {
		return err
	}
	if err := conn.SetReadDeadline(time.Now().Add(trial)); err != nil {
		return err
	}
	switch _, err := io.Copy(io.Discard, conn); {
	case err == nil:
		return errEnded
	case !errors.Is(err, os.ErrDeadlineExceeded):
		return err
	}
	return nil
}

// write sends one line as an RFC 5424 message, prefixed with its octet
// length over a stream (RFC 5425, RFC 6587) and alone in a datagram (RFC
// 5426). It names no process, since the log holds the lines of many.
func (f *forwarder) write(conn net.Conn, line logfile.Line) error {
	message := fmt.Appendf(nil, "<%d>1 %s %s %s - - - ", facility*8+severity(line.Level), line.At.UTC().Format("2006-01-02T15:04:05.000000Z"),
		word(f.host(), 255), word(f.app, 48))
	message = append(message, line.Text...)
	if len(message) > largest {
		// The cut can go through a character, whose rest is left out too.
		message = bytes.ToValidUTF8(message[:largest], nil)
	}
	if _, packet := conn.(net.PacketConn); !packet {
		message = append(fmt.Appendf(nil, "%d ", len(message)), message...)
	}
	if err := conn.SetWriteDeadline(time.Now().Add(f.within)); err != nil {
		return err
	}
	_, err := conn.Write(message)
	return err
}

// connect connects to the collector. Over TLS its certificate must be valid
// for its host name and signed by the pasted CA, or else a system CA.
func (f *forwarder) connect(ctx context.Context, to Syslog) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, f.within)
	defer cancel()
	address := net.JoinHostPort(to.Host, strconv.Itoa(to.Port))
	dialer := &net.Dialer{Control: limited}
	switch to.Way {
	case UDP:
		return (&net.Dialer{}).DialContext(ctx, "udp", address)
	case TCP:
		return dialer.DialContext(ctx, "tcp", address)
	}
	secure, err := certs.ClientTLS(to.Host, to.CA, f.now())
	if err != nil {
		// Such as a CA certificate that has expired since it was saved. The
		// page puts the reason in a sentence of its own.
		return nil, errors.New(strings.TrimSuffix(err.Error(), "."))
	}
	own, err := f.certificate()
	if err != nil {
		return nil, fmt.Errorf("the client certificate cannot be read: %w", err)
	}
	if own != nil {
		secure.Certificates = []tls.Certificate{*own}
	}
	return (&tls.Dialer{NetDialer: dialer, Config: secure}).DialContext(ctx, "tcp", address)
}

// limited sets unanswered and held on a connection. By default the system
// goes on for a quarter of an hour with a collector that is gone, and every
// line written meanwhile would count as delivered.
func limited(_, _ string, raw syscall.RawConn) error {
	const userTimeout = 0x12 // TCP_USER_TIMEOUT, which package syscall does not name
	var failed error
	err := raw.Control(func(fd uintptr) {
		failed = errors.Join(syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, userTimeout, int(unanswered.Milliseconds())),
			syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF, held))
	})
	return errors.Join(err, failed)
}

// severity maps a line's level to a syslog severity: error 3, warning 4,
// info 6, debug 7.
func severity(level slog.Level) int {
	switch {
	case level >= slog.LevelError:
		return 3
	case level >= slog.LevelWarn:
		return 4
	case level >= slog.LevelInfo:
		return 6
	}
	return 7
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

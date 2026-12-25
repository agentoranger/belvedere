package audit

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/logfile"
	"github.com/agentoranger/belvedere/internal/syslogtest"
)

// clock is a fake clock that a test advances.
type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// sender is a running forwarder with the log it reads. Its clock stands still
// until the test advances it. Each line that the logger writes advances it by
// a nanosecond, so that no two lines have the same time.
type sender struct {
	t       *testing.T
	log     logfile.Log
	logger  *slog.Logger
	clock   *clock
	forward *forwarder
	// own is the client certificate, or nil.
	own atomic.Pointer[tls.Certificate]
	// last is how long a stop waits for the last lines, and within, if set,
	// how long a connection may take.
	last, within time.Duration
	stop         func()
}

// prepare returns a sender with an empty log and no forwarder.
func prepare(t *testing.T) *sender {
	t.Helper()
	s := &sender{t: t, log: logfile.Log(filepath.Join(t.TempDir(), "visitor.log")), clock: &clock{now: time.Date(2026, 12, 11, 15, 0, 0, 0, time.UTC)}}
	s.logger = slog.New(slog.NewJSONHandler(s, &slog.HandlerOptions{ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
		if len(groups) == 0 && a.Key == slog.TimeKey {
			s.clock.add(time.Nanosecond)
			a.Value = slog.TimeValue(s.clock.Now())
		}
		return a
	}}))
	return s
}

// Write adds a line to the log. Like the service's log writer it opens the
// file for each line, so the first line after a rotation begins a new file.
func (s *sender) Write(line []byte) (int, error) {
	file, err := os.OpenFile(string(s.log), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, err
	}
	defer file.Close()
	return file.Write(line)
}

// begin starts a forwarder, as a start of the service does, with the
// destination and the place in the log that are stored then.
func (s *sender) begin(to Syslog, after logfile.Place) {
	s.forward = newForwarder(s.log, to, after)
	s.forward.host = func() string { return "visitors.example.com" }
	s.forward.certificate = func() (*tls.Certificate, error) { return s.own.Load(), nil }
	s.forward.now = s.clock.Now
	s.run(s.forward.run)
}

// run runs the sender until stop is called or the test ends.
func (s *sender) run(run func(context.Context)) {
	s.forward.every, s.forward.last = 2*time.Millisecond, s.last
	if s.within != 0 {
		s.forward.within = s.within
	}
	ctx, cancel := context.WithCancel(s.t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		run(ctx)
	}()
	s.stop = func() {
		cancel()
		<-done
	}
	s.t.Cleanup(s.stop)
}

// start returns a sender that forwards what is written from now on.
func start(t *testing.T, to Syslog) *sender {
	t.Helper()
	s := prepare(t)
	s.begin(to, logfile.Place{At: s.clock.Now()})
	return s
}

// backoff waits until an attempt has failed, and returns how long the sender
// then waits, by the clock.
func (s *sender) backoff() time.Duration {
	s.t.Helper()
	var wait time.Duration
	eventually(s.t, "the sender waits before another attempt", func() bool {
		s.forward.mu.Lock()
		defer s.forward.mu.Unlock()
		wait = s.forward.next.Sub(s.clock.Now())
		return s.forward.live == nil && wait > 0
	})
	return wait
}

// looked waits until the sender has begun and ended a look for new lines.
func (s *sender) looked() {
	s.t.Helper()
	// It takes the second wake-up once the look for the first has ended.
	for range 2 {
		s.forward.nudge()
		eventually(s.t, "the sender has taken its wake-up", func() bool { return len(s.forward.wake) == 0 })
	}
}

// waiting returns the number of lines that were not sent yet.
func (s *sender) waiting() int {
	s.t.Helper()
	lines, _, err := s.forward.waiting(s.t.Context())
	if err != nil {
		s.t.Errorf("counting the lines that wait: %v", err)
	}
	return lines
}

// sent waits until the collector has a number of lines and the sender has
// counted them as sent, which is a moment later: a connection that ends in
// between sends the last one again.
func (s *sender) sent(collector *syslogtest.Server, lines int) {
	s.t.Helper()
	eventually(s.t, "the collector has the lines, and none is waiting", func() bool {
		return len(collector.Lines()) == lines && s.waiting() == 0
	})
}

// settled keeps the connection open for long enough that every line it
// carried counts as delivered.
func (s *sender) settled() {
	for range 2 {
		s.clock.add(brief)
		s.forward.status()
	}
}

// lines returns what the log holds.
func (s *sender) lines() []logfile.Line {
	s.t.Helper()
	var lines []logfile.Line
	if err := s.log.Read(logfile.Place{}, func(line logfile.Line) error {
		line.Text = bytes.Clone(line.Text)
		lines = append(lines, line)
		return nil
	}); err != nil {
		s.t.Fatal(err)
	}
	return lines
}

// rotate puts the log's file away under a day, as the rotation does.
func (s *sender) rotate(day string) {
	s.t.Helper()
	if err := os.Rename(string(s.log), string(s.log)+"-"+day); err != nil {
		s.t.Fatal(err)
	}
}

// eventually waits up to 10 seconds for a condition the sender brings about.
func eventually(t *testing.T, what string, yes func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !yes(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting until %s", what)
		}
	}
}

// collect starts a collector that listens until the test ends.
func collect(t *testing.T, way string) *syslogtest.Server {
	t.Helper()
	server, err := syslogtest.Start("127.0.0.1:0", way)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	return server
}

func to(server *syslogtest.Server, way string) Syslog {
	return Syslog{Way: way, Host: server.Host(), Port: server.Port(), CA: string(server.CA())}
}

// nowhere is an address where no collector listens. A port that a test
// closed might be another's by now.
var nowhere = Syslog{Way: TCP, Host: "127.0.0.1", Port: 1}

// peers is a collector whose connections the test handles one by one.
type peers struct {
	t        *testing.T
	to       Syslog
	accepted chan net.Conn
}

func listen(t *testing.T) *peers {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	p := &peers{t: t, accepted: make(chan net.Conn, 64)}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			select {
			case p.accepted <- conn:
			default:
				conn.Close()
			}
		}
	}()
	host, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	number, err := strconv.Atoi(port)
	if err != nil {
		t.Fatal(err)
	}
	p.to = Syslog{Way: TCP, Host: host, Port: number}
	return p
}

// next returns the forwarder's next connection.
func (p *peers) next() net.Conn {
	p.t.Helper()
	select {
	case conn := <-p.accepted:
		p.t.Cleanup(func() { conn.Close() })
		return conn
	case <-time.After(10 * time.Second):
		p.t.Fatal("timed out waiting for the forwarder to connect")
		return nil
	}
}

// received reads from a connection until a line with the text is there, and
// returns all it read.
func (p *peers) received(conn net.Conn, text string) string {
	p.t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		p.t.Fatal(err)
	}
	var got []byte
	for part := make([]byte, 4096); !bytes.Contains(got, []byte(text)); {
		n, err := conn.Read(part)
		if err != nil {
			p.t.Fatalf("reading from the forwarder's connection: received %q, error %v; want a line with %q", got, err, text)
		}
		got = append(got, part[:n]...)
	}
	return string(got)
}

// Each line arrives as RFC 5424 over TLS exactly as the log has it, with its
// own time and level, from the first line of a start to the last one.
func TestForwarderSendsEveryLogLine(t *testing.T) {
	t.Parallel()
	server := collect(t, TLS)
	s := prepare(t)
	s.last = time.Second
	began := s.clock.Now()
	s.logger.Info("the first line of a start", slog.String("version", "v1"))
	s.begin(to(server, TLS), logfile.Place{At: began})
	s.clock.add(time.Minute)
	s.logger.Warn("a warning", slog.String("request", "r-1"))
	s.logger.Error("an error")
	if _, err := s.Write([]byte("panic: a line that the logger did not write\n")); err != nil {
		t.Fatal(err)
	}
	s.logger.Info("a line of the installation: \u00e9")
	s.sent(server, 5)
	if status := s.forward.status(); !status.On || !status.Connected || !status.Away.IsZero() || status.Fault != "" || !status.Last.Equal(s.clock.Now()) {
		t.Errorf("status while the collector accepts every line: %+v; want on, connected, no fault, and the last line sent at %v", status, s.clock.Now())
	}

	// The last line reaches the log a moment after the stop has begun.
	time.AfterFunc(20*time.Millisecond, func() { s.logger.Info("shutting down") })
	s.stop()
	wrote, got := s.lines(), server.Lines()
	if len(wrote) != 6 || len(got) != 6 {
		t.Fatalf("after the stop the log has %d lines and the collector %d, want 6 of each: %+v", len(wrote), len(got), got)
	}
	for i, line := range got {
		want := wrote[i]
		if line.Text != string(want.Text) || !line.At.Equal(want.At.Truncate(time.Microsecond)) || line.Host != "visitors.example.com" || line.App != "belvedere" || !line.Secure {
			t.Errorf("line %d arrived as %+v; want the log's line %s, its time %v, the host visitors.example.com, the app belvedere and TLS", i, line, want.Text, want.At)
		}
		// Facility local0, and the level as a syslog severity.
		if want := []int{134, 132, 131, 131, 134, 134}[i]; line.Priority != want {
			t.Errorf("line %d has the priority %d, want %d", i, line.Priority, want)
		}
	}
	if bad := server.Bad(); len(bad) != 0 {
		t.Errorf("the collector rejected messages: %v", bad)
	}
}

func TestForwarderRejectsCollectorWithUntrustedCertificate(t *testing.T) {
	t.Parallel()
	server, other := collect(t, TLS), collect(t, TLS)
	wrong := to(server, TLS)
	wrong.CA = string(other.CA())
	s := start(t, wrong)
	s.logger.Info("a line")
	s.backoff()
	if status := s.forward.status(); status.Connected || status.Away.IsZero() || !strings.HasPrefix(status.Fault, "the certificate of the syslog server was rejected. It must match the hostname and be issued by the configured CA certificate") || len(server.Lines()) != 0 {
		t.Errorf("with a collector whose certificate the pasted CA did not sign: status %+v, lines received %+v; want not connected, the fault that the certificate was rejected and no line", status, server.Lines())
	}
	// With the correct CA, the line that waits is sent.
	s.forward.set(to(server, TLS))
	s.sent(server, 1)
}

// A collector that asks for a certificate gets the configured one. Without
// one the page says what the collector requires, also when lines were being
// written: their failure says only that the connection has ended.
func TestForwarderPresentsItsCertificate(t *testing.T) {
	t.Parallel()
	bundle, err := certs.Credential(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	chain, key, err := bundle.PEM()
	if err != nil {
		t.Fatal(err)
	}
	own, err := tls.X509KeyPair(chain, key)
	if err != nil {
		t.Fatal(err)
	}
	server := collect(t, TLS)
	server.Require(chain)
	s := prepare(t)
	began := s.clock.Now()
	const lines = 500
	for range lines {
		s.logger.Info(strings.Repeat("a line that waits ", 500))
	}
	s.begin(to(server, TLS), logfile.Place{At: began})
	for range 5 {
		wait := s.backoff()
		if status := s.forward.status(); status.Connected || status.Fault != "the syslog server refused the TLS connection (certificate required)" || len(server.Lines()) != 0 {
			t.Fatalf("with a collector that requires a certificate, and none configured: status %+v, lines received %d; want not connected, the fault that a certificate is required and no line", status, len(server.Lines()))
		}
		s.clock.add(wait)
		s.looked()
	}
	s.own.Store(&own)
	s.forward.set(to(server, TLS))
	s.sent(server, lines)
}

// The page gets an actionable sentence, not the network's text and
// addresses.
func TestForwarderSaysThatCollectorDidNotRespond(t *testing.T) {
	t.Parallel()
	s := start(t, nowhere)
	s.backoff()
	if status := s.forward.status(); status.Connected || status.Away.IsZero() || status.Fault != "the syslog server did not respond" || !strings.Contains(status.Cause, "refused") {
		t.Errorf("with no collector listening: status %+v; want not connected, the fault \"the syslog server did not respond\" and the network's words as the cause", status)
	}
}

// So is one that accepts the connection and never answers it, as a firewall
// may for a collector that is gone.
func TestCollectorThatNeverAnswersIsUnreachable(t *testing.T) {
	t.Parallel()
	silent := listen(t).to
	silent.Way = TLS
	s := prepare(t)
	s.within = 50 * time.Millisecond
	s.begin(silent, logfile.Place{At: s.clock.Now()})
	s.backoff()
	if status := s.forward.status(); status.Connected || status.Away.IsZero() || status.Fault != "the syslog server did not respond" {
		t.Errorf("with a collector that does not answer: status %+v; want not connected, an outage and the fault \"the syslog server did not respond\"", status)
	}
}

// The log is the queue: however many lines an outage leaves waiting, and
// whatever the rotation does meanwhile, all arrive once and in order. An
// outage of Patience counts as failing.
func TestForwarderSendsWhatWaitedThroughAnOutage(t *testing.T) {
	t.Parallel()
	server := collect(t, TCP)
	address := net.JoinHostPort(server.Host(), strconv.Itoa(server.Port()))
	s := start(t, to(server, TCP))
	s.logger.Info("line 0")
	s.sent(server, 1)
	if server.Lines()[0].Secure {
		t.Error("a line received over TCP is marked as secure")
	}

	// The sender notices without writing a line that the collector stopped.
	s.settled()
	server.Close()
	s.backoff()
	began := s.forward.status().Away
	if status := s.forward.status(); status.Connected || began.IsZero() || status.Fault == "" || s.forward.failing() {
		t.Errorf("status just after the collector stopped: %+v, failing %v; want not connected, an outage, a fault and not yet failing", status, s.forward.failing())
	}
	const lines = 3000
	first := s.clock.Now().Add(time.Nanosecond)
	for i := 1; i <= lines; i++ {
		s.logger.Info("line " + strconv.Itoa(i))
		if i == 1000 {
			s.rotate("20261211")
		}
	}
	s.rotate("20261212")
	if waiting, since, err := s.forward.waiting(t.Context()); waiting != lines || !since.Equal(first) || err != nil {
		t.Errorf("waiting after %d lines were written during the outage: %d since %v, error %v; want all of them, since %v", lines, waiting, since, err, first)
	}
	gone, leave := context.WithCancel(t.Context())
	leave()
	if waiting, _, err := s.forward.waiting(gone); waiting > 1 || !errors.Is(err, context.Canceled) {
		t.Errorf("counting the lines for a reader who has left: %d counted, error %v; want the context's error at once", waiting, err)
	}
	s.clock.add(began.Add(Patience - time.Nanosecond).Sub(s.clock.Now()))
	if s.forward.failing() {
		t.Error("the outage counts as failing before it has lasted Patience")
	}
	s.clock.add(time.Nanosecond)
	if !s.forward.failing() {
		t.Error("the outage does not count as failing after it has lasted Patience")
	}

	// The collector restarts at the same address.
	wait := s.backoff()
	back, err := syslogtest.Start(address, TCP)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { back.Close() })
	s.clock.add(wait)
	s.sent(back, lines)
	for i, line := range back.Lines() {
		if want := `"msg":"line ` + strconv.Itoa(i+1) + `"`; !strings.Contains(line.Text, want) {
			t.Fatalf("line %d after the reconnection: %s, want the one with %s", i+1, line.Text, want)
		}
	}
	// The collector may still close a new connection, so the outage ends
	// only when it has lasted five seconds.
	s.clock.add(brief - time.Nanosecond)
	if status := s.forward.status(); !status.Connected || !status.Away.Equal(began) || status.Fault == "" || !s.forward.failing() {
		t.Errorf("status just under five seconds after the collector is back: %+v, failing %v; want connected, and still the outage that began at %v, its fault, and failing", status, s.forward.failing(), began)
	}
	s.clock.add(time.Nanosecond)
	if status := s.forward.status(); !status.Connected || !status.Away.IsZero() || status.Fault != "" || s.forward.failing() {
		t.Errorf("status five seconds after the collector is back: %+v, want connected, no outage, no fault and not failing", status)
	}
	if bad := back.Bad(); len(bad) != 0 {
		t.Errorf("the collector rejected messages: %v", bad)
	}
}

// Lines that the retention deleted before they were sent are a gap in the
// trail, and the collector is told of it.
func TestForwarderReportsLinesThatTheLogNoLongerHolds(t *testing.T) {
	t.Parallel()
	server := collect(t, TCP)
	s := prepare(t)
	s.logger.Info("older than the place")
	since := s.clock.Now()
	s.clock.add(time.Hour)
	s.logger.Info("the first line since that is left")
	s.logger.Info("the second")
	s.begin(to(server, TCP), logfile.Place{File: "a file that was deleted", Offset: 100, Line: "its line", At: since})
	s.sent(server, 3)
	got, wrote := server.Lines(), s.lines()
	want := `{"time":"2026-12-11T16:00:00.000000002Z","level":"WARN","msg":"lines may be missing here: the log no longer holds the last line that was forwarded","since":"2026-12-11T15:00:00.000000001Z"}`
	if got[0].Text != want || got[0].Priority != 132 || !got[0].At.Equal(got[1].At) {
		t.Errorf("the first line after a place that the log no longer holds: %+v, want %s with the priority 132 and the time of the next line", got[0], want)
	}
	if got[1].Text != string(wrote[1].Text) || got[2].Text != string(wrote[2].Text) {
		t.Errorf("the lines after the report: %s and %s, want the two written after the place", got[1].Text, got[2].Text)
	}
}

// A log that cannot be read stops the trail as an unreachable collector does.
func TestForwarderReportsLogThatCannotBeRead(t *testing.T) {
	t.Parallel()
	server := collect(t, TCP)
	s := prepare(t)
	folder := filepath.Dir(string(s.log))
	if err := os.Remove(folder); err != nil {
		t.Fatal(err)
	}
	s.begin(to(server, TCP), logfile.Place{At: s.clock.Now()})
	wait := s.backoff()
	if status := s.forward.status(); status.Connected || status.Away.IsZero() || !strings.HasPrefix(status.Fault, "the service log cannot be read: open ") {
		t.Errorf("without the log's folder: status %+v; want not connected, an outage and the fault that the log cannot be read", status)
	}
	if _, _, err := s.forward.waiting(t.Context()); err == nil {
		t.Error("counting the lines that wait without the log's folder: error nil, want an error")
	}
	if err := os.Mkdir(folder, 0o700); err != nil {
		t.Fatal(err)
	}
	s.logger.Info("a line")
	s.clock.add(wait)
	s.sent(server, 1)
}

// A file that cannot be read to its end stops the trail there. The lines
// before that are sent once, not again at every attempt.
func TestLinesBeforeADamagedPartAreSentOnce(t *testing.T) {
	t.Parallel()
	server := collect(t, TCP)
	s := prepare(t)
	began := s.clock.Now()
	s.logger.Info("line 1")
	s.logger.Info("line 2")
	text, err := os.ReadFile(string(s.log))
	if err != nil {
		t.Fatal(err)
	}
	var small bytes.Buffer
	out := gzip.NewWriter(&small)
	_, err = out.Write(text)
	// Without the checksum at its end, the file is cut off.
	if err := errors.Join(err, out.Close(), os.WriteFile(string(s.log)+"-20261212.gz", small.Bytes()[:small.Len()-8], 0o600), os.Remove(string(s.log))); err != nil {
		t.Fatal(err)
	}
	s.logger.Info("line 3")
	s.begin(to(server, TCP), logfile.Place{At: began})
	eventually(t, "the collector has the lines before the damage", func() bool { return len(server.Lines()) == 2 })
	s.looked()
	if status := s.forward.status(); !status.Connected {
		t.Errorf("status while the last lines may not have arrived yet: %+v, want the connection kept", status)
	}
	s.clock.add(brief)
	for range 4 {
		s.clock.add(s.backoff())
		s.looked()
	}
	s.backoff()
	if status := s.forward.status(); status.Away.IsZero() || !strings.HasPrefix(status.Fault, "the service log cannot be read: visitor.log-20261212.gz: ") || len(server.Lines()) != 2 {
		t.Errorf("after several attempts: status %+v, %d lines received; want an outage whose fault names the file, and the two lines before the damage", status, len(server.Lines()))
	}
}

// The collector closes the connection over a longer message than it must
// accept, as a real one can, and would never get the lines after it.
func TestForwarderTruncatesLongLines(t *testing.T) {
	t.Parallel()
	for _, way := range []string{UDP, TCP, TLS} {
		t.Run(way, func(t *testing.T) {
			t.Parallel()
			server := collect(t, way)
			s := start(t, to(server, way))
			// The end of one of the two long lines falls within a character.
			for _, text := range []string{"short", strings.Repeat("\u00e9", largest), "x" + strings.Repeat("\u00e9", largest), "the last"} {
				s.logger.Info(text)
			}
			s.sent(server, 4)
			for i, line := range s.lines() {
				got, wrote := server.Lines()[i].Text, string(line.Text)
				if len(wrote) < largest && got != wrote ||
					len(wrote) > largest && (!strings.HasPrefix(wrote, got) || !utf8.ValidString(got) || len(got) < largest-200) {
					t.Errorf("line %d has %d bytes in the log and %d at the collector; want a short line complete, and the beginning of a long one, cut between characters", i+1, len(wrote), len(got))
				}
			}
			if bad := server.Bad(); len(bad) != 0 {
				t.Errorf("the collector rejected messages: %v", bad)
			}
		})
	}
}

// Nothing confirms a datagram, so at the stop its line counts as delivered.
func TestDatagramCountsAsDeliveredAtTheStop(t *testing.T) {
	t.Parallel()
	server := collect(t, UDP)
	s := start(t, to(server, UDP))
	s.logger.Info("the last line")
	s.sent(server, 1)
	end := s.lines()[0].Place()
	s.stop()
	if place := s.forward.place(); place != end {
		t.Errorf("the next start goes on after %+v, want the last line, %+v", place, end)
	}
}

// Off, nothing connects and nothing waits. Turned on, forwarding begins with
// the next line; turned off again, it closes the connection.
func TestForwardingBeginsWithTheNextLine(t *testing.T) {
	t.Parallel()
	collector := listen(t)
	s := start(t, Syslog{})
	s.logger.Info("written while forwarding is off")
	s.looked()
	if status := s.forward.status(); status != (Status{}) || s.forward.failing() || s.waiting() != 0 || s.forward.place() != (logfile.Place{}) {
		t.Errorf("while forwarding is off: status %+v, failing %v, %d lines waiting, place %+v; want none of it", status, s.forward.failing(), s.waiting(), s.forward.place())
	}
	s.forward.set(collector.to)
	conn := collector.next()
	s.logger.Info("written after forwarding was turned on")
	if got := collector.received(conn, "turned on"); strings.Contains(got, "is off") {
		t.Errorf("the collector received %q, want only the line written after forwarding was turned on", got)
	}
	s.forward.set(Syslog{})
	if status := s.forward.status(); status.On || status.Connected || !status.Away.IsZero() || status.Fault != "" {
		t.Errorf("status after forwarding was turned off: %+v, want off, not connected, no outage and no fault", status)
	}
	if rest, err := io.ReadAll(conn); len(rest) != 0 || err != nil {
		t.Errorf("the connection after forwarding was turned off: received %q, error %v; want its end", rest, err)
	}
}

// Another destination goes on where the last one stopped.
func TestForwarderMovesToNewDestination(t *testing.T) {
	t.Parallel()
	first, second := collect(t, TCP), collect(t, TCP)
	s := start(t, to(first, TCP))
	s.logger.Info("for the first collector")
	s.sent(first, 1)
	s.settled()
	first.Close()
	s.backoff()
	s.logger.Info("written while the first collector was gone")
	s.forward.set(to(second, TCP))
	s.logger.Info("for the second collector")
	s.sent(second, 2)
	if got, wrote := second.Lines(), s.lines(); got[0].Text != string(wrote[1].Text) || got[1].Text != string(wrote[2].Text) {
		t.Errorf("the second collector received %+v, want the log's second and third lines", got)
	}
}

// A connection that was being made when the destination changed is closed,
// and the change counts.
func TestConnectionToAnEarlierDestinationIsClosed(t *testing.T) {
	t.Parallel()
	first, second := collect(t, TLS), collect(t, TCP)
	s := prepare(t)
	f := newForwarder(s.log, to(first, TLS), logfile.Place{At: s.clock.Now()})
	f.host, f.now = func() string { return "" }, s.clock.Now
	f.certificate = func() (*tls.Certificate, error) {
		f.set(to(second, TCP))
		return nil, nil
	}
	s.logger.Info("a line")
	f.round(t.Context())
	if status := f.status(); status.Connected || !status.Away.IsZero() {
		t.Errorf("status after the destination changed during an attempt to connect: %+v, want neither a connection nor an outage", status)
	}
	eventually(t, "the first collector's connection is closed", func() bool { return first.Open() == 0 })
	f.round(t.Context())
	if second.Await(t, "a line"); len(first.Lines()) != 0 {
		t.Errorf("the first collector received %+v, want nothing", first.Lines())
	}
}

// A new line does not shorten the backoff. A connection that carried a line
// and closed within five seconds is a failed attempt: the outage keeps its
// start and the next wait doubles.
func TestClosedConnectionKeepsBackoffAndOutageStart(t *testing.T) {
	t.Parallel()
	collector := listen(t)
	s := start(t, collector.to)
	collector.next().Close()
	if wait := s.backoff(); wait != time.Second {
		t.Errorf("the wait after the first connection that the collector closed: %v, want 1s", wait)
	}
	began := s.forward.status().Away
	if fault := s.forward.status().Fault; began.IsZero() || !strings.Contains(fault, "closed by the syslog server") {
		t.Errorf("status after the collector closed the connection: outage since %v, fault %q; want an outage, with that reason", began, fault)
	}
	s.clock.add(time.Second - 10*time.Nanosecond)
	s.logger.Info("written during the wait")
	s.logger.Info("also written during the wait")
	s.looked()
	if status := s.forward.status(); status.Connected || s.waiting() != 2 || len(collector.accepted) != 0 {
		t.Errorf("after two lines were written during the wait: status %+v, %d lines waiting, connections made %d; want not connected, both lines waiting and no connection", status, s.waiting(), len(collector.accepted))
	}
	s.clock.add(10 * time.Nanosecond)
	second := collector.next()
	collector.received(second, "also written during the wait")

	// The next round finds the connection young; the collector closes it
	// after that round's line.
	s.logger.Info("written to the open connection")
	collector.received(second, "written to the open connection")
	eventually(t, "no line is waiting", func() bool { return s.waiting() == 0 })
	if status := s.forward.status(); !status.Connected || !status.Away.Equal(began) {
		t.Errorf("status while a connection is open that has not lasted five seconds: %+v; want connected, and the outage's start still at the first failure, %v", status, began)
	}
	second.Close()
	wait := s.backoff()
	if status := s.forward.status(); wait != 2*time.Second || status.Connected || !status.Away.Equal(began) || !strings.Contains(status.Fault, "closed by the syslog server") {
		t.Errorf("after the collector closed a young connection that had carried three lines: a wait of %v, status %+v; want 2s, not connected, the fault that the collector closed it, and the outage's start still at the first failure, %v", wait, status, began)
	}
	// The collector may have taken none of the three, so they go again.
	if lines := s.waiting(); lines != 3 {
		t.Errorf("after a young connection closed that had carried three lines: %d waiting, want the 3 again", lines)
	}
	s.clock.add(wait)
	third := collector.next()
	if got := collector.received(third, "written to the open connection"); !strings.Contains(got, `"written during the wait"`) || !strings.Contains(got, `"also written during the wait"`) {
		t.Errorf("the next connection received %q, want the three lines that the closed one had carried", got)
	}
	// A connection that stayed open delivered its lines. Only the last one,
	// written just before the end, goes again.
	eventually(t, "no line is waiting", func() bool { return s.waiting() == 0 })
	s.settled()
	s.logger.Info("written just before the end")
	collector.received(third, "written just before the end")
	eventually(t, "no line is waiting", func() bool { return s.waiting() == 0 })
	third.Close()
	if got := collector.received(collector.next(), "written just before the end"); strings.Contains(got, "written to the open connection") {
		t.Errorf("after a stable connection closed, the next one received %q, want only the line written just before the end", got)
	}
}

// A collector or a load balancer that ends a connection after some idle
// seconds receives every line once: the next connection does not begin with
// the lines of the one before.
func TestIdleConnectionThatEndsRepeatsNothing(t *testing.T) {
	t.Parallel()
	collector := listen(t)
	s := prepare(t)
	began := s.clock.Now()
	s.logger.Info("the first line")
	s.logger.Info("the second line")
	s.begin(collector.to, logfile.Place{At: began})
	conn := collector.next()
	collector.received(conn, "the second line")
	for _, text := range []string{"the third line", "the fourth line"} {
		s.looked()
		s.clock.add(brief)
		conn.Close()
		conn = collector.next()
		s.logger.Info(text)
		if got := collector.received(conn, text); strings.Count(got, `"msg"`) != 1 {
			t.Errorf("the connection after one that had been idle for five seconds began with %q, want only the line written since", got)
		}
	}
}

// Not a moment sooner. Closed after that, it is reconnected without a wait,
// and the next failure starts a new outage with a one-second wait.
func TestConnectionThatLastsFiveSecondsEndsTheOutage(t *testing.T) {
	t.Parallel()
	collector := listen(t)
	s := start(t, collector.to)
	// Two connections closed at once make the next wait four seconds.
	collector.next().Close()
	s.clock.add(s.backoff())
	collector.next().Close()
	s.clock.add(s.backoff())
	began := s.forward.status().Away
	third := collector.next()
	eventually(t, "the forwarder has the third connection", func() bool { return s.forward.status().Connected })
	s.clock.add(brief - time.Nanosecond)
	if status := s.forward.status(); !status.Connected || began.IsZero() || !status.Away.Equal(began) || status.Fault == "" {
		t.Errorf("status just under five seconds into a connection: %+v; want connected, and still the outage that began at %v with its fault", status, began)
	}
	s.clock.add(time.Nanosecond)
	if status := s.forward.status(); !status.Connected || !status.Away.IsZero() || status.Fault != "" {
		t.Errorf("status five seconds into a connection: %+v; want connected, no outage and no fault", status)
	}

	// Closed at exactly five seconds it was stable: reconnect without a
	// wait, and no outage.
	third.Close()
	fourth := collector.next()
	eventually(t, "the forwarder has the fourth connection", func() bool { return s.forward.status().Connected })
	if status := s.forward.status(); !status.Away.IsZero() || status.Fault != "" {
		t.Errorf("status after the collector closed a connection that had lasted five seconds: %+v; want no outage and no fault", status)
	}
	// Closed at once, the fourth starts a new outage.
	fourth.Close()
	wait := s.backoff()
	if status := s.forward.status(); wait != time.Second || status.Connected || !status.Away.Equal(s.clock.Now()) || !strings.Contains(status.Fault, "closed by the syslog server") {
		t.Errorf("after the collector closed the next connection at once: a wait of %v, status %+v; want 1s, not connected, an outage that began now, at %v, and the fault that the collector closed it", wait, status, s.clock.Now())
	}
}

// The next connection must not carry the earlier outage.
func TestStableConnectionEndsTheOutageWithoutStatusRead(t *testing.T) {
	t.Parallel()
	collector := listen(t)
	s := start(t, collector.to)
	collector.next().Close()
	s.clock.add(s.backoff())
	second := collector.next()
	eventually(t, "the forwarder has the second connection", func() bool { return s.forward.status().Connected })
	if began := s.forward.status().Away; began.IsZero() {
		t.Fatal("no outage after the collector closed the first connection at once")
	}
	s.clock.add(brief)
	second.Close()
	// The forwarder reconnects only after noticing the close, so the
	// status is not read before that.
	collector.next()
	eventually(t, "the forwarder has the third connection", func() bool { return s.forward.status().Connected })
	if status := s.forward.status(); !status.Away.IsZero() || status.Fault != "" {
		t.Errorf("status after the collector closed a connection that had lasted five seconds: %+v; want no outage and no fault", status)
	}
}

// It gets a refusing collector's backoff: one second, doubling to thirty,
// never before a wait has ended.
func TestCollectorThatClosesEveryConnectionCountsAsUnreachable(t *testing.T) {
	t.Parallel()
	collector := listen(t)
	s := start(t, collector.to)
	began := s.clock.Now()
	for attempt, want := range []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, longest, longest} {
		collector.next().Close()
		wait := s.backoff()
		s.clock.add(want - time.Nanosecond)
		s.looked()
		if wait != want || len(collector.accepted) != 0 {
			t.Errorf("after connection %d that the collector closed: a wait of %v, and %d more connections made before it ended; want a wait of %v and no connection", attempt+1, wait, len(collector.accepted), want)
		}
		s.clock.add(time.Nanosecond)
	}
	collector.next().Close()
	s.backoff()
	if status := s.forward.status(); status.Connected || !strings.Contains(status.Fault, "closed by the syslog server") || !status.Away.Equal(began) {
		t.Errorf("status of a collector that closes every connection: %+v; want not connected, the fault that the collector closed the connection, and an outage since the first one, at %v", status, began)
	}
	// Each connection was open for too short a time to end the outage.
	s.clock.add(began.Add(Patience).Sub(s.clock.Now()))
	if !s.forward.failing() {
		t.Errorf("the outage does not count as failing after Patience for a collector that closes every connection: status %+v", s.forward.status())
	}
}

// opened is a connection that takes everything, and keeps the deadline of
// the last write.
type opened struct {
	net.Conn
	by time.Time
}

func (o *opened) SetWriteDeadline(by time.Time) error {
	o.by = by
	return nil
}

func (o *opened) Write(p []byte) (int, error) {
	return len(p), nil
}

func (o *opened) Close() error {
	return nil
}

// carrying returns a forwarder that does not run and has an open connection.
func carrying(at *clock) (*forwarder, *opened) {
	f := newForwarder("", Syslog{Way: TCP, Host: "logs.example.com", Port: 514}, logfile.Place{})
	f.host, f.now = func() string { return "" }, at.Now
	conn := &opened{}
	f.live, f.up, f.marked = conn, at.Now(), at.Now()
	return f, conn
}

// A line counts as delivered once the connection has stayed open for five
// seconds after it. So whenever a connection fails, no line is lost that may
// not have arrived, and only the last seconds are sent again, also of a log
// that has fallen silent or that takes long to send.
func TestFailedConnectionRepeatsOnlyTheLastSeconds(t *testing.T) {
	t.Parallel()
	random := rand.New(rand.NewPCG(1, 2))
	// The sender finds no line there, and the test sends its own.
	empty := logfile.Log(filepath.Join(t.TempDir(), "visitor.log"))
	for range 200 {
		at := &clock{now: time.Date(2026, 12, 11, 15, 0, 0, 0, time.UTC)}
		f, conn := carrying(at)
		f.log = empty
		var sent []time.Time
		silent := random.IntN(60)
		for i := range random.IntN(60) {
			// The sender looks at least once a second.
			at.add(time.Duration(random.Int64N(int64(look))))
			f.round(t.Context())
			for i < silent && random.IntN(20) != 0 {
				at.add(time.Duration(random.Int64N(int64(look))))
				sent = append(sent, at.Now())
				f.took(conn, logfile.Place{File: "a file", Offset: int64(len(sent)), At: at.Now()})
			}
		}
		at.add(time.Duration(random.Int64N(int64(2 * look))))
		f.ended(conn, errors.New("a failure"))
		for i, when := range sent {
			switch age, again := at.Now().Sub(when), int64(i) >= f.place().Offset; {
			case age < brief && !again:
				t.Fatalf("a line sent %v before the connection failed counts as delivered", age)
			case age > 2*(brief+look) && again:
				t.Fatalf("a line sent %v before the connection failed is sent again", age)
			}
		}
	}
}

// Of a line written just before its connection ended, the sender hears after
// the end. It may not have arrived, and neither may those before it.
func TestLineCountedAfterTheEndIsSentAgain(t *testing.T) {
	t.Parallel()
	f, conn := carrying(&clock{now: time.Date(2026, 12, 11, 15, 0, 0, 0, time.UTC)})
	f.took(conn, logfile.Place{File: "a file", Offset: 1})
	f.ended(conn, errors.New("a failure"))
	f.took(conn, logfile.Place{File: "a file", Offset: 2})
	if f.sent != f.sure {
		t.Errorf("the next connection begins after %+v, want the last line that counts as delivered, %+v", f.sent, f.sure)
	}
}

// A connection that has lasted five seconds ended the outage before it,
// whether or not anything read the state since: its failure is no outage
// until an attempt to connect has failed too. A younger one continues the
// outage it was made in.
func TestFailureOfAStableConnectionIsNoOutage(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		lasted time.Duration
		stable bool
	}{
		{brief - time.Nanosecond, false},
		{brief, true},
	} {
		at := &clock{now: time.Date(2026, 12, 11, 15, 0, 0, 0, time.UTC)}
		f, conn := carrying(at)
		f.failed(errEnded)
		began := at.Now()
		at.add(time.Minute)
		f.up, f.marked = at.Now(), at.Now()
		at.add(tt.lasted)
		f.ended(conn, errors.New("write: broken pipe"))
		want := Status{On: true, Away: began, Fault: "write: broken pipe", Cause: "write: broken pipe"}
		if tt.stable {
			want = Status{On: true}
		}
		if status := f.status(); status != want {
			t.Errorf("status after a connection failed that had lasted %v: %+v, want %+v", tt.lasted, status, want)
		}
	}
}

// Ten seconds, so that a collector that stops reading cannot hold the sender.
func TestLineWriteDeadline(t *testing.T) {
	t.Parallel()
	f, conn := carrying(&clock{})
	before := time.Now()
	if err := f.write(conn, logfile.Line{At: before, Text: []byte("a line")}); err != nil {
		t.Fatal(err)
	}
	if earliest, latest := before.Add(hurry), time.Now().Add(hurry); conn.by.Before(earliest) || conn.by.After(latest) {
		t.Errorf("the write deadline of a line: %v, want from %v to %v", conn.by, earliest, latest)
	}
}

// stalled is a connection whose collector no longer reads.
type stalled struct{ opened }

func (s *stalled) Write([]byte) (int, error) {
	return 0, os.ErrDeadlineExceeded
}

// A collector that stops reading keeps the connection open, so only the write
// says that it does. The connection may hold half a line, and nothing more
// may follow on it.
func TestCollectorThatStopsReadingLosesTheConnection(t *testing.T) {
	t.Parallel()
	at := &clock{now: time.Date(2026, 12, 11, 15, 0, 0, 0, time.UTC)}
	f, _ := carrying(at)
	path := filepath.Join(t.TempDir(), "visitor.log")
	if err := os.WriteFile(path, []byte(`{"time":"2026-12-11T15:00:00Z","level":"INFO","msg":"a line"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.log, f.live = logfile.Log(path), &stalled{}
	f.round(t.Context())
	want := Status{On: true, Away: at.Now(), Fault: "the syslog server did not respond", Cause: os.ErrDeadlineExceeded.Error()}
	if status := f.status(); status != want || f.sent != f.sure {
		t.Errorf("status after a write that did not end: %+v, and the next connection begins after %+v; want %+v, and the last line that counts as delivered, %+v", status, f.sent, want, f.sure)
	}
}

// By default the system goes on for a quarter of an hour with a collector
// that is gone, and holds megabytes for a slow one. The lines written
// meanwhile would count as delivered.
func TestUnacknowledgedLineEndsTheConnectionBeforeItCounts(t *testing.T) {
	t.Parallel()
	for name, to := range map[string]Syslog{"TCP": listen(t).to, "TLS": to(collect(t, TLS), TLS)} {
		f, _ := carrying(&clock{now: time.Now()})
		f.certificate = func() (*tls.Certificate, error) { return nil, nil }
		conn, err := f.connect(t.Context(), to)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if secure, ok := conn.(*tls.Conn); ok {
			conn = secure.NetConn()
		}
		raw, err := conn.(*net.TCPConn).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		option := func(level, option int) (value int) {
			var failed error
			if err := raw.Control(func(fd uintptr) { value, failed = syscall.GetsockoptInt(int(fd), level, option) }); err != nil || failed != nil {
				t.Fatal(err, failed)
			}
			return value
		}
		if got := time.Duration(option(syscall.IPPROTO_TCP, 0x12)) * time.Millisecond; got != unanswered || got >= brief {
			t.Errorf("over %s a line may stay unacknowledged for %v, want %v, which is less than the %v after which it counts as delivered", name, got, unanswered, brief)
		}
		// The system reports twice what was set.
		if got := option(syscall.SOL_SOCKET, syscall.SO_SNDBUF); got != 2*held {
			t.Errorf("over %s the system may hold %d bytes, want %d", name, got, 2*held)
		}
	}
}

// The stop holds the service up for three seconds at most, whatever the
// collector does.
func TestStopEndsWhatIsUnderWayAfterThreeSeconds(t *testing.T) {
	t.Parallel()
	for name, way := range map[string]string{
		// Over TLS, this collector accepts a connection and never answers.
		"an attempt to connect": TLS,
		// It never reads, so its connection fills up.
		"a line being written": TCP,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			collector := listen(t)
			silent := collector.to
			silent.Way = way
			s := prepare(t)
			began := s.clock.Now()
			for range 500 {
				s.logger.Info(strings.Repeat("x", 50<<10))
			}
			s.begin(silent, logfile.Place{At: began})
			collector.next()
			before := time.Now()
			s.stop()
			if took := time.Since(before); took < parting-100*time.Millisecond || took > parting+2*time.Second {
				t.Errorf("the stop took %v, want the %v that %s may go on", took, parting, name)
			}
		})
	}
}

// A collector that closes its side in return has read everything, so the next
// start sends nothing twice. Without that answer the last lines may be lost,
// and are sent again. On a connection younger than five seconds the answer
// says nothing: a load balancer with no backend closes every one of them.
func TestNextStartGoesOnWhereTheLastOneStopped(t *testing.T) {
	t.Parallel()
	for name, tt := range map[string]struct {
		lasted         time.Duration
		answers, again bool
	}{
		"a collector that closes its side":  {brief, true, false},
		"one that does not":                 {brief, false, true},
		"one that closes a new connection":  {brief - time.Nanosecond, true, true},
		"one that leaves a new one waiting": {brief - time.Nanosecond, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			collector := listen(t)
			s := start(t, collector.to)
			conn := collector.next()
			eventually(t, "the forwarder is connected", func() bool { return s.forward.status().Connected })
			// The line itself takes the last nanosecond.
			s.clock.add(tt.lasted - time.Nanosecond)
			s.logger.Info("the last line of a start")
			collector.received(conn, "the last line of a start")
			ended := make(chan struct{})
			go func() {
				defer close(ended)
				_, _ = io.Copy(io.Discard, conn)
				if tt.answers {
					conn.Close()
				}
			}()
			s.stop()
			<-ended
			s.logger.Info("the first line of the next")
			s.begin(collector.to, s.forward.place())
			got := collector.received(collector.next(), "the first line of the next")
			if again := strings.Contains(got, "the last line of a start"); again != tt.again {
				t.Errorf("the next start sent %q; want the last line of the one before again: %v", got, tt.again)
			}
		})
	}
}

// The test message goes over a connection of its own, and the reason it was
// not accepted is the one that forwarding meets.
func TestTestMessage(t *testing.T) {
	t.Parallel()
	bundle, err := certs.Credential(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	chain, _, err := bundle.PEM()
	if err != nil {
		t.Fatal(err)
	}
	secure, asking, packets := collect(t, TLS), collect(t, TLS), collect(t, UDP)
	asking.Require(chain)
	closing, reading := listen(t), listen(t)
	go func() {
		for conn := range closing.accepted {
			conn.Close()
		}
	}()
	go func() {
		for conn := range reading.accepted {
			// With nothing left to read, the connection ends without a reset.
			_, _ = conn.Read(make([]byte, largest))
			conn.Close()
		}
	}()
	unheard := nowhere
	unheard.Way = UDP
	for name, c := range map[string]struct {
		to    Syslog
		takes *syslogtest.Server
		want  string
	}{
		"a collector over TLS":                       {to(secure, TLS), secure, ""},
		"a collector over UDP":                       {to(packets, UDP), packets, ""},
		"a collector that requires a certificate":    {to(asking, TLS), nil, "the syslog server refused the TLS connection (certificate required)"},
		"a collector that closes the connection":     {closing.to, nil, "connection closed by the syslog server immediately after connecting"},
		"a collector that closes it after the line":  {reading.to, nil, "connection closed by the syslog server immediately after connecting"},
		"an address where nothing listens":           {nowhere, nil, "the syslog server did not respond"},
		"an address where nothing listens, over UDP": {unheard, nil, "the syslog server did not respond"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := start(t, Syslog{})
			// Only the destination is set, so that nothing but the test
			// connects.
			s.stop()
			s.forward.to = c.to
			err := s.forward.try(t.Context(), []byte("a test"))
			if c.want == "" && err != nil || c.want != "" && (err == nil || Why(err) != c.want) {
				t.Errorf("the test message: error %v, want %q", err, c.want)
			}
			if c.takes != nil {
				if line := c.takes.Await(t, "a test"); line.Text != "a test" || line.Priority != 134 || !line.At.Equal(s.clock.Now()) || line.App != "belvedere" {
					t.Errorf("the collector received %+v, want the test message", line)
				}
			}
		})
	}
	s := start(t, Syslog{})
	s.stop()
	s.forward.to = to(secure, TLS)
	s.clock.add(2 * 365 * 24 * time.Hour)
	if err := s.forward.try(t.Context(), []byte("a test")); err == nil || !strings.HasPrefix(Why(err), "The CA certificate a syslog collector expired on ") || strings.HasSuffix(Why(err), ".") {
		t.Errorf("the test message two years later: error %v, want that the CA certificate has expired, without a period", err)
	}
}

func TestResumedOutageKeepsItsStartUntilConnectionIsStable(t *testing.T) {
	t.Parallel()
	collector := listen(t)
	s := start(t, Syslog{})
	began := s.clock.Now().Add(-time.Hour)

	// While off, there is no outage to continue.
	s.forward.resume(began)
	if status := s.forward.status(); status != (Status{}) || s.forward.failing() {
		t.Errorf("status after resuming an outage with forwarding off: %+v, failing %v; want no outage and no fault", status, s.forward.failing())
	}

	// With a young connection the outage continues, failing at once since
	// it is older than Patience.
	s.forward.set(collector.to)
	conn := collector.next()
	eventually(t, "the forwarder is connected", func() bool { return s.forward.status().Connected })
	s.forward.resume(began)
	if status := s.forward.status(); !status.Away.Equal(began) || status.Fault != resumed || !s.forward.failing() {
		t.Errorf("status after resuming an outage that began an hour ago: %+v, failing %v; want the outage since %v with the fault %q, and failing", status, s.forward.failing(), began, resumed)
	}
	// Of two start times the earlier one stands.
	s.forward.resume(began.Add(time.Minute))
	s.forward.resume(began.Add(-time.Minute))
	if away := s.forward.status().Away; !away.Equal(began.Add(-time.Minute)) {
		t.Errorf("the outage's start after resuming with a later and an earlier time: %v, want the earliest, %v", away, began.Add(-time.Minute))
	}
	s.clock.add(brief - time.Nanosecond)
	if !s.forward.failing() {
		t.Error("a resumed outage ended before the connection had lasted five seconds")
	}
	s.clock.add(time.Nanosecond)
	if status := s.forward.status(); !status.Away.IsZero() || status.Fault != "" || s.forward.failing() {
		t.Errorf("status five seconds into the connection: %+v, failing %v; want no outage and no fault", status, s.forward.failing())
	}

	// A stable connection is not in an outage, whatever was stored.
	s.forward.resume(began)
	if status := s.forward.status(); !status.Away.IsZero() || status.Fault != "" {
		t.Errorf("status after resuming an outage while the connection is stable: %+v, want no outage and no fault", status)
	}

	// An outage this run met keeps its reason and takes the earlier start.
	conn.Close()
	collector.next().Close()
	s.backoff()
	if status := s.forward.status(); !status.Away.Equal(s.clock.Now()) || !strings.Contains(status.Fault, "closed by the syslog server") {
		t.Fatalf("status after the collector closed a new connection: %+v; want an outage since %v, and the fault that the collector closed the connection", status, s.clock.Now())
	}
	s.forward.resume(began)
	if status := s.forward.status(); !status.Away.Equal(began) || !strings.Contains(status.Fault, "closed by the syslog server") {
		t.Errorf("status after resuming an earlier outage during one of this run: %+v; want the outage since %v, and still the fault that the collector closed the connection", status, began)
	}
}

// What the network says of a connection is put in the page's words where an
// Administrator can act on it, and is shown as it is otherwise.
func TestWhyWordsAFailure(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		failed error
		want   string
	}{
		{context.DeadlineExceeded, "the syslog server did not respond"},
		{&net.OpError{Op: "write", Err: os.ErrDeadlineExceeded}, "the syslog server did not respond"},
		{&net.OpError{Op: "read", Err: os.NewSyscallError("read", syscall.ETIMEDOUT)}, "the syslog server did not respond"},
		{&net.OpError{Op: "read", Err: os.NewSyscallError("read", syscall.ECONNRESET)}, errEnded.Error()},
		{&net.OpError{Op: "write", Err: os.NewSyscallError("write", syscall.EPIPE)}, errEnded.Error()},
		{errors.New("the service log cannot be read"), "the service log cannot be read"},
	} {
		if got := Why(tt.failed); got != tt.want {
			t.Errorf("Why(%v) returned %q, want %q", tt.failed, got, tt.want)
		}
	}
}

func TestSeverityAndWord(t *testing.T) {
	t.Parallel()
	for level, want := range map[slog.Level]int{slog.LevelDebug: 7, slog.LevelInfo: 6, slog.LevelInfo + 1: 6, slog.LevelWarn: 4, slog.LevelWarn + 1: 4, slog.LevelError: 3, slog.LevelError + 2: 3} {
		if got := severity(level); got != want {
			t.Errorf("the level %v has the severity %d, want %d", level, got, want)
		}
	}
	for name, want := range map[string]string{"visitors.example.com": "visitors.example.com", "": "-", "a name\twith spaces": "anamewithspaces", "caf\u00e9": "caf", strings.Repeat("x", 300): strings.Repeat("x", 255), "!first~last\x7f": "!first~last"} {
		if got := word(name, 255); got != want {
			t.Errorf("word(%q, 255) returned %q, want %q", name, got, want)
		}
	}
}

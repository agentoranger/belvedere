package audit

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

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

// backoff is one wait before the next attempt, as the sender asked for it.
// The wait lasts until the test ends it.
type backoff struct {
	wait  time.Duration
	timer *time.Timer
}

func (b backoff) end() {
	b.timer.Reset(0)
}

// sender is a running forwarder, a logger that writes to both the
// forwarder and a file, and that file. Its clock stands still until the
// test moves it, and so does each wait before another attempt.
type sender struct {
	t       *testing.T
	forward *Forwarder
	logger  *slog.Logger
	file    *bytes.Buffer
	clock   *clock
	waits   chan backoff
	stop    func()
}

func start(t *testing.T) *sender {
	t.Helper()
	s := &sender{t: t, file: &bytes.Buffer{}, clock: &clock{now: time.Date(2026, 12, 11, 15, 0, 0, 0, time.UTC)}, waits: make(chan backoff, 64)}
	s.forward = NewForwarder("belvedere", s.clock.Now)
	s.forward.timer = func(wait time.Duration) *time.Timer {
		timer := time.NewTimer(time.Hour)
		s.waits <- backoff{wait, timer}
		return timer
	}
	s.forward.Named(func() string { return "visitors.example.com" })
	s.logger = slog.New(slog.NewJSONHandler(io.MultiWriter(s.file, s.forward), nil))
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		s.forward.Run(ctx)
		close(done)
	}()
	s.stop = func() {
		cancel()
		<-done
	}
	t.Cleanup(s.stop)
	return s
}

// backoff returns the wait that the sender began after a failed attempt.
func (s *sender) backoff() backoff {
	s.t.Helper()
	select {
	case b := <-s.waits:
		return b
	case <-time.After(10 * time.Second):
		s.t.Fatal("timed out waiting for the sender to wait before another attempt")
		return backoff{}
	}
}

// idle waits until the sender has taken every wake-up it was sent.
func (s *sender) idle() {
	s.t.Helper()
	eventually(s.t, "the sender has taken its wake-up", func() bool { return len(s.forward.wake) == 0 })
}

// lines returns the lines of the file, as they were written.
func (s *sender) lines() []string {
	return strings.Split(strings.TrimRight(s.file.String(), "\n"), "\n")
}

// eventually waits up to 10 seconds for a condition that the sender's
// goroutine brings about.
func eventually(t *testing.T, what string, yes func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !yes(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting until %s", what)
		}
	}
}

func to(server *syslogtest.Server, way string) Syslog {
	return Syslog{Way: way, Host: server.Host(), Port: server.Port(), CA: string(server.CA())}
}

// Every log line reaches the collector exactly as it was written to the
// file, as an RFC 5424 message over TLS. This includes the startup lines,
// which are queued until a destination is set.
func TestForwarderSendsEveryLogLine(t *testing.T) {
	t.Parallel()
	server, err := syslogtest.Start("127.0.0.1:0", syslogtest.TLS)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	s := start(t)
	s.logger.Info("the first line of a start", slog.String("version", "v1"))
	if status := s.forward.Status(); status.On || status.Waiting != 1 || s.forward.Failing() {
		t.Errorf("status before a destination is set: %+v, want forwarding off, one line queued and not failing", status)
	}
	s.forward.Set(to(server, TLS))
	s.logger.Warn("a warning", slog.String("request", "r-1"))
	s.logger.Error("an error")
	s.logger.Info("a line of the installation: \u00e9")
	eventually(t, "four lines have arrived", func() bool { return len(server.Lines()) == 4 })

	wrote := s.lines()
	for i, got := range server.Lines() {
		if got.Text != wrote[i] || got.Host != "visitors.example.com" || got.App != "belvedere" || !got.Secure || !got.At.Equal(s.clock.Now()) {
			t.Errorf("line %d arrived as %+v; want the text of the file's line %s, the host visitors.example.com, the app belvedere, TLS, and the clock's time", i, got, wrote[i])
		}
		// Facility local0, and the level as a syslog severity.
		if want := []int{134, 132, 131, 134}[i]; got.Priority != want {
			t.Errorf("line %d has the priority %d, want %d", i, got.Priority, want)
		}
	}
	if bad := server.Bad(); len(bad) != 0 {
		t.Errorf("the collector rejected messages: %v", bad)
	}
	// The collector has a line before the forwarder counts it as sent.
	eventually(t, "no line is waiting", func() bool { return s.forward.Status().Waiting == 0 })
	if status := s.forward.Status(); !status.On || !status.Connected || !status.Away.IsZero() || status.Fault != "" || status.Waiting != 0 || status.Lost != 0 {
		t.Errorf("status while the collector accepts every line: %+v, want on, connected, no fault, nothing queued and nothing dropped", status)
	}

	// The lines logged during shutdown are sent too.
	s.logger.Info("shutting down")
	s.stop()
	eventually(t, "the shutdown line has arrived", func() bool { return len(server.Lines()) == 5 })
	if got := server.Lines(); got[4].Text != s.lines()[4] {
		t.Errorf("lines received after the shutdown: %+v, want the fifth to be the shutdown line as the file has it", got)
	}
}

// A collector whose certificate was not signed by the pasted CA receives
// no lines.
func TestForwarderRejectsCollectorWithUntrustedCertificate(t *testing.T) {
	t.Parallel()
	server, err := syslogtest.Start("127.0.0.1:0", syslogtest.TLS)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	other, err := syslogtest.Start("127.0.0.1:0", syslogtest.TLS)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { other.Close() })
	s := start(t)
	wrong := to(server, TLS)
	wrong.CA = string(other.CA())
	s.forward.Set(wrong)
	s.logger.Info("a line")
	eventually(t, "the forwarder reports a fault", func() bool { return s.forward.Status().Fault != "" })
	if status := s.forward.Status(); status.Connected || status.Away.IsZero() || !strings.HasPrefix(status.Fault, "the certificate of the syslog server was rejected. It must match the hostname and be issued by the configured CA certificate") || len(server.Lines()) != 0 {
		t.Errorf("with a collector whose certificate the pasted CA did not sign: status %+v, lines received %+v; want not connected, the fault that the certificate was rejected and no line", status, server.Lines())
	}
	// With the correct CA, the queued line is sent.
	s.forward.Set(to(server, TLS))
	eventually(t, "the queued line has arrived", func() bool { return len(server.Lines()) == 1 })
}

// Where nothing listens, the reason on the page is a sentence that an
// Administrator can act on, without the network's own text and addresses.
func TestForwarderSaysThatCollectorDidNotRespond(t *testing.T) {
	t.Parallel()
	server, err := syslogtest.Start("127.0.0.1:0", syslogtest.TCP)
	if err != nil {
		t.Fatal(err)
	}
	gone := to(server, TCP)
	server.Close()
	s := start(t)
	s.forward.Set(gone)
	s.logger.Info("a line")
	eventually(t, "the forwarder reports a fault", func() bool { return s.forward.Status().Fault != "" })
	if status := s.forward.Status(); status.Connected || status.Away.IsZero() || status.Fault != "the syslog server did not respond" {
		t.Errorf("with no collector listening: status %+v; want not connected and the fault \"the syslog server did not respond\"", status)
	}
}

// While the collector is unreachable, lines are queued. When the queue is
// full, the oldest lines are dropped, and on reconnection the collector is
// first told how many were dropped. An outage that has lasted Patience
// counts as failing.
func TestForwarderQueuesDuringOutageAndResends(t *testing.T) {
	t.Parallel()
	server, err := syslogtest.Start("127.0.0.1:0", syslogtest.TCP)
	if err != nil {
		t.Fatal(err)
	}
	address := net.JoinHostPort(server.Host(), strconv.Itoa(server.Port()))
	s := start(t)
	s.forward.Set(to(server, TCP))
	s.logger.Info("line 0")
	eventually(t, "the first line has arrived", func() bool { return len(server.Lines()) == 1 })
	if server.Lines()[0].Secure {
		t.Error("a line received over TCP is marked as secure")
	}

	// The collector stops. The sender notices without writing a line.
	server.Close()
	eventually(t, "the forwarder reports the collector as unreachable", func() bool { return !s.forward.Status().Away.IsZero() })
	if status := s.forward.Status(); status.Connected || status.Fault == "" || s.forward.Failing() {
		t.Errorf("status just after the collector stopped: %+v, failing %v; want not connected, a fault and not yet failing", status, s.forward.Failing())
	}
	for i := 1; i <= Waiting+5; i++ {
		s.logger.Info("line " + strconv.Itoa(i))
	}
	if status := s.forward.Status(); status.Waiting != Waiting || status.Lost != 5 {
		t.Errorf("status after writing five more lines than the queue holds: %+v, want a full queue and 5 lines dropped", status)
	}
	s.clock.add(Patience - time.Second)
	if s.forward.Failing() {
		t.Error("Failing reports true before the outage has lasted Patience")
	}
	s.clock.add(time.Second)
	if !s.forward.Failing() {
		t.Error("Failing reports false after the outage has lasted Patience")
	}

	// The collector restarts at the same address.
	back, err := syslogtest.Start(address, syslogtest.TCP)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { back.Close() })
	began := s.forward.Status().Away
	s.backoff().end()
	eventually(t, "the dropped-lines notice and the queued lines have arrived", func() bool { return len(back.Lines()) == Waiting+1 })
	got := back.Lines()
	if !strings.Contains(got[0].Text, `"msg":"lines of the log were not forwarded: the collector was away","lines":5}`) || got[0].Priority != 132 {
		t.Errorf("the first line after the reconnection is not the dropped-lines notice for 5 lines with priority 132: %+v", got[0])
	}
	if !strings.Contains(got[1].Text, `"msg":"line 6"`) || !strings.Contains(got[Waiting].Text, fmt.Sprintf(`"msg":"line %d"`, Waiting+5)) {
		t.Errorf("the queued lines arrived as %s ... %s, want line 6 first and the last written line last", got[1].Text, got[Waiting].Text)
	}
	if bad := back.Bad(); len(bad) != 0 {
		t.Errorf("the collector rejected messages: %v", bad)
	}
	// A new connection does not end the outage, whatever was written to
	// it: the collector may still close it. The outage ends when the
	// connection has lasted five seconds.
	eventually(t, "no line is waiting", func() bool { return s.forward.Status().Waiting == 0 })
	s.clock.add(brief - time.Nanosecond)
	if status := s.forward.Status(); !status.Connected || !status.Away.Equal(began) || status.Fault == "" || status.Lost != 5 || !s.forward.Failing() {
		t.Errorf("status just under five seconds after the collector is back: %+v, failing %v; want connected, and still the outage that began at %v, its fault, 5 lines dropped and failing", status, s.forward.Failing(), began)
	}
	s.clock.add(time.Nanosecond)
	if status := s.forward.Status(); !status.Connected || !status.Away.IsZero() || status.Fault != "" || status.Waiting != 0 || status.Lost != 5 || s.forward.Failing() {
		t.Errorf("status five seconds after the collector is back: %+v, want connected, no outage, no fault, nothing queued, 5 lines dropped and not failing", status)
	}
	// The dropped-lines notice is not sent twice.
	s.logger.Info("after")
	eventually(t, "the next line has arrived", func() bool { return len(back.Lines()) == Waiting+2 })
	if last := back.Lines()[Waiting+1]; !strings.Contains(last.Text, `"msg":"after"`) {
		t.Errorf("the line after the queued lines: %+v, want the message \"after\"", last)
	}
}

// A datagram holds only the message, and a line too long for one is
// truncated.
func TestForwarderSendsUDPDatagramsAndTruncatesLongLines(t *testing.T) {
	t.Parallel()
	server, err := syslogtest.Start("127.0.0.1:0", syslogtest.UDP)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	s := start(t)
	s.forward.Set(to(server, UDP))
	s.logger.Info("short")
	s.logger.Info(strings.Repeat("long ", 4000))
	eventually(t, "two datagrams have arrived", func() bool { return len(server.Lines()) == 2 })
	got := server.Lines()
	if got[0].Text != s.lines()[0] || !strings.HasPrefix(s.lines()[1], got[1].Text) || len(got[1].Text) >= len(s.lines()[1]) || len(got[1].Text) > datagram {
		t.Errorf("the datagrams have %d and %d bytes of text; want the short line complete, and the long line truncated to fit one datagram", len(got[0].Text), len(got[1].Text))
	}
	if bad := server.Bad(); len(bad) != 0 {
		t.Errorf("the collector rejected messages: %v", bad)
	}
}

// With forwarding off, nothing is queued and nothing is dropped.
func TestForwarderQueuesNothingWhenOff(t *testing.T) {
	t.Parallel()
	s := start(t)
	s.logger.Info("a line of the start")
	s.forward.Set(Syslog{})
	s.logger.Info("a line")
	if status := s.forward.Status(); status.On || status.Waiting != 0 || status.Lost != 0 || s.forward.Failing() {
		t.Errorf("status while forwarding is off: %+v, want off, nothing queued, nothing dropped and not failing", status)
	}
	// The sender makes no connection while forwarding is off, so it has no
	// fault to report. Stopping it waits for its last round.
	s.stop()
	if status := s.forward.Status(); status.Connected || !status.Away.IsZero() || status.Fault != "" {
		t.Errorf("status after the sender ran with forwarding off: %+v, want not connected, no outage and no fault", status)
	}
}

// A change of destination closes the connection to the earlier collector,
// and the next line goes to the new one. Turning forwarding off closes the
// connection too.
func TestForwarderMovesToNewDestination(t *testing.T) {
	t.Parallel()
	first, err := syslogtest.Start("127.0.0.1:0", syslogtest.TCP)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { first.Close() })
	second, err := syslogtest.Start("127.0.0.1:0", syslogtest.TCP)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { second.Close() })
	s := start(t)
	s.forward.Set(to(first, TCP))
	s.logger.Info("for the first collector")
	eventually(t, "the first collector has its line", func() bool { return len(first.Lines()) == 1 })
	s.forward.Set(to(second, TCP))
	s.logger.Info("for the second collector")
	eventually(t, "the second collector has its line", func() bool { return len(second.Lines()) == 1 })
	if got, old := second.Lines()[0].Text, len(first.Lines()); got != s.lines()[1] || old != 1 {
		t.Errorf("after the destination changed: the second collector received %s and the first has %d lines; want the file's second line %s, and 1 line", got, old, s.lines()[1])
	}
	s.forward.Set(Syslog{})
	eventually(t, "the connection is closed after forwarding was turned off", func() bool { return !s.forward.Status().Connected })
}

// peers is a collector whose connections the test handles one by one.
type peers struct {
	t        *testing.T
	to       Syslog
	listener net.Listener
	accepted chan net.Conn
}

func listen(t *testing.T) *peers {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	p := &peers{t: t, listener: listener, accepted: make(chan net.Conn, 64)}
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

// close stops the collector, so that its address refuses connections.
func (p *peers) close() {
	p.listener.Close()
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

// received reads from a connection until a line with the text is there.
func (p *peers) received(conn net.Conn, text string) {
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
}

// A line written while the collector is unreachable does not shorten the
// wait before the next attempt. A connection that carried a line and was
// closed within five seconds is a failed attempt like the one before it:
// the outage keeps the start time of the first failure, and the next wait
// is twice as long.
func TestClosedConnectionKeepsBackoffAndOutageStart(t *testing.T) {
	t.Parallel()
	collector := listen(t)
	s := start(t)
	s.forward.Set(collector.to)
	collector.next().Close()
	eventually(t, "the forwarder reports that the collector closed the connection", func() bool {
		return strings.Contains(s.forward.Status().Fault, "closed by the syslog server")
	})
	began := s.forward.Status().Away
	first := s.backoff()
	if first.wait != time.Second {
		t.Errorf("the wait after the first connection that the collector closed: %v, want 1s", first.wait)
	}
	// Each written line wakes the sender. Once it has taken the second
	// wake-up, it has decided about the first.
	s.clock.add(time.Minute)
	for _, text := range []string{"written during the wait", "also written during the wait"} {
		s.idle()
		s.logger.Info(text)
	}
	s.idle()
	if status := s.forward.Status(); status.Connected || status.Waiting != 2 || len(collector.accepted) != 0 {
		t.Errorf("status after two lines were written during the wait: %+v, connections made %d; want not connected, both lines waiting and no connection", status, len(collector.accepted))
	}
	first.end()
	second := collector.next()
	collector.received(second, "also written during the wait")

	// The sender's next round finds the connection open and young. The
	// collector closes it after that round's line.
	s.logger.Info("written to the open connection")
	collector.received(second, "written to the open connection")
	eventually(t, "no line is waiting", func() bool { return s.forward.Status().Waiting == 0 })
	if status := s.forward.Status(); !status.Connected || !status.Away.Equal(began) {
		t.Errorf("status while a connection is open that has not lasted five seconds: %+v; want connected, and the outage's start still at the first failure, %v", status, began)
	}
	second.Close()
	if again := s.backoff(); again.wait != 2*time.Second {
		t.Errorf("the wait after a second connection that the collector closed, which had carried lines: %v, want 2s", again.wait)
	}
	if status := s.forward.Status(); status.Connected || began.IsZero() || !status.Away.Equal(began) || !strings.Contains(status.Fault, "closed by the syslog server") {
		t.Errorf("status after the collector closed a young connection that had carried three lines: %+v; want not connected, the fault that the collector closed it, and the outage's start still at the first failure, %v", status, began)
	}
}

// A connection ends the outage when it has lasted five seconds, not a
// moment sooner. When the collector closes it after that, the forwarder
// connects again at once, and the next failure starts a new outage with a
// wait of one second.
func TestConnectionThatLastsFiveSecondsEndsTheOutage(t *testing.T) {
	t.Parallel()
	collector := listen(t)
	s := start(t)
	s.forward.Set(collector.to)
	// Two connections that the collector closes at once, so that the next
	// wait would be four seconds.
	collector.next().Close()
	s.backoff().end()
	collector.next().Close()
	wait := s.backoff()
	if wait.wait != 2*time.Second {
		t.Fatalf("the wait after the second connection that the collector closed: %v, want 2s", wait.wait)
	}
	wait.end()
	began := s.forward.Status().Away
	third := collector.next()
	eventually(t, "the forwarder has the third connection", func() bool { return s.forward.Status().Connected })
	s.clock.add(brief - time.Nanosecond)
	if status := s.forward.Status(); !status.Connected || began.IsZero() || !status.Away.Equal(began) || status.Fault == "" {
		t.Errorf("status just under five seconds into a connection: %+v; want connected, and still the outage that began at %v with its fault", status, began)
	}
	s.clock.add(time.Nanosecond)
	if status := s.forward.Status(); !status.Connected || !status.Away.IsZero() || status.Fault != "" {
		t.Errorf("status five seconds into a connection: %+v; want connected, no outage and no fault", status)
	}
	// The sender finds the connection stable at its next round, which a
	// written line starts.
	s.logger.Info("written to the stable connection")
	collector.received(third, "written to the stable connection")
	eventually(t, "no line is waiting", func() bool { return s.forward.Status().Waiting == 0 })
	s.idle()

	// A connection closed exactly five seconds after it was made was
	// stable: the forwarder connects again without a wait, and no outage
	// begins.
	third.Close()
	fourth := collector.next()
	eventually(t, "the forwarder has the fourth connection", func() bool { return s.forward.Status().Connected })
	if status := s.forward.Status(); !status.Away.IsZero() || status.Fault != "" || len(s.waits) != 0 {
		t.Errorf("status after the collector closed a connection that had lasted five seconds: %+v, waits begun %d; want no outage, no fault and a new connection without a wait", status, len(s.waits))
	}
	// Closed at once, the fourth connection is the first failure of a new
	// outage.
	fourth.Close()
	if wait := s.backoff(); wait.wait != time.Second {
		t.Errorf("the wait after the first failure that follows a stable connection: %v, want 1s", wait.wait)
	}
	if status := s.forward.Status(); status.Connected || !status.Away.Equal(s.clock.Now()) || !strings.Contains(status.Fault, "closed by the syslog server") {
		t.Errorf("status after the collector closed the next connection at once: %+v; want not connected, an outage that began now, at %v, and the fault that the collector closed it", status, s.clock.Now())
	}
}

// A connection ends the outage after five seconds whether or not anything
// asks for the status meanwhile: when the collector then closes it, the
// next connection does not carry the earlier outage.
func TestStableConnectionEndsTheOutageWithoutStatusRead(t *testing.T) {
	t.Parallel()
	collector := listen(t)
	s := start(t)
	s.forward.Set(collector.to)
	collector.next().Close()
	s.backoff().end()
	second := collector.next()
	eventually(t, "the forwarder has the second connection", func() bool { return s.forward.Status().Connected })
	if began := s.forward.Status().Away; began.IsZero() {
		t.Fatal("no outage after the collector closed the first connection at once")
	}
	s.clock.add(brief)
	second.Close()
	// The forwarder connects again only after it has noticed that the
	// second connection closed, so the status is not read before that.
	collector.next()
	eventually(t, "the forwarder has the third connection", func() bool { return s.forward.Status().Connected })
	if status := s.forward.Status(); !status.Away.IsZero() || status.Fault != "" || len(s.waits) != 0 {
		t.Errorf("status after the collector closed a connection that had lasted five seconds: %+v, waits begun %d; want no outage, no fault and a new connection without a wait", status, len(s.waits))
	}
}

// A line that the full queue drops while the sender is writing it is not
// taken from the queue a second time: the line behind it is sent, after
// the notice of the dropped line.
func TestQueueOverflowDuringWriteLosesNoOtherLine(t *testing.T) {
	t.Parallel()
	f := NewForwarder("belvedere", nil)
	f.Set(Syslog{Way: TCP, Host: "logs.example.com", Port: 514})
	f.mu.Lock()
	turn := f.turn
	f.mu.Unlock()
	near, far := net.Pipe()
	t.Cleanup(func() {
		near.Close()
		far.Close()
	})
	write := func(n int) {
		t.Helper()
		if _, err := f.Write(fmt.Appendf(nil, "line %d.\n", n)); err != nil {
			t.Fatal(err)
		}
	}
	write(1)
	done := make(chan error, 1)
	go func() { done <- f.drain(near, turn) }()
	// A write to a pipe returns only when all of it was read, so once one
	// byte has arrived the sender is in the middle of writing line 1.
	if err := far.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(far, make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	if err := far.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	for n := 2; n <= Waiting+1; n++ {
		write(n)
	}
	if status := f.Status(); status.Waiting != Waiting || status.Lost != 1 {
		t.Fatalf("status after the queue filled up behind the line being written: %+v, want a full queue and 1 line dropped", status)
	}
	var got bytes.Buffer
	read := make(chan struct{})
	go func() {
		_, _ = io.Copy(&got, far)
		close(read)
	}()
	if err := <-done; err != nil {
		t.Fatalf("sending the queue: error %v, want none", err)
	}
	near.Close()
	<-read
	text := got.String()
	notice, second, last := strings.Index(text, `"lines":1}`), strings.Index(text, "line 2."), strings.Index(text, fmt.Sprintf("line %d.", Waiting+1))
	if notice < 0 || second < notice || last < second {
		t.Errorf("the collector received the notice of 1 dropped line at offset %d, line 2 at %d and the last line at %d; want all three, in that order", notice, second, last)
	}
	if status := f.Status(); status.Waiting != 0 || status.Lost != 1 {
		t.Errorf("status after the queue was sent: %+v, want nothing queued and 1 line dropped", status)
	}
}

// deadlined is a connection that keeps the deadline of the last write and
// sends nothing.
type deadlined struct {
	net.Conn
	by time.Time
}

func (d *deadlined) SetWriteDeadline(by time.Time) error {
	d.by = by
	return nil
}

func (d *deadlined) Write(p []byte) (int, error) {
	return len(p), nil
}

// The write of a line has ten seconds, so that a collector that stops
// reading cannot hold the sender for good. At shutdown it has no longer
// than the time that is left for the queue.
func TestLineWriteDeadline(t *testing.T) {
	t.Parallel()
	f := NewForwarder("belvedere", nil)
	conn := &deadlined{}
	for name, left := range map[string]time.Duration{"no shutdown": 0, "one second left": time.Second, "one hour left": time.Hour} {
		before := time.Now()
		var until time.Time
		if left > 0 {
			until = before.Add(left)
		}
		f.until = until
		if err := f.write(conn, "visitors.example.com", line{severity: 6, at: before, text: []byte("a line")}); err != nil {
			t.Fatal(err)
		}
		earliest, latest := before.Add(hurry), time.Now().Add(hurry)
		if left > 0 && left < hurry {
			earliest, latest = until, until
		}
		if conn.by.Before(earliest) || conn.by.After(latest) {
			t.Errorf("writing a line with %s: write deadline %v, want from %v to %v", name, conn.by, earliest, latest)
		}
	}
}

// The stop ends an attempt that is under way, so that the lines still
// waiting get their own attempt in the three seconds of a shutdown, and not
// after the ten seconds an attempt may take. The attempt that the stop
// ended is no failure of the collector.
func TestStopEndsAttemptThatIsUnderWay(t *testing.T) {
	t.Parallel()
	// Over TLS, this collector accepts a connection and never answers.
	collector := listen(t)
	silent := collector.to
	silent.Way = TLS
	s := start(t)
	s.forward.Set(silent)
	s.logger.Info("a line")
	collector.next()
	stopped := make(chan struct{})
	go func() {
		s.stop()
		close(stopped)
	}()
	var last net.Conn
	select {
	case last = <-collector.accepted:
	case <-time.After(2 * time.Second):
		t.Fatal("no attempt for the lines still waiting within 2 seconds of the stop: the attempt that was under way was not ended")
	}
	if status := s.forward.Status(); status.Fault != "" || !status.Away.IsZero() {
		t.Errorf("status after the stop ended an attempt: %+v, want no fault and no outage", status)
	}
	// The sender returns as soon as its last attempt ends.
	last.Close()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("the sender did not return within 2 seconds of the end of its last attempt")
	}
}

// From the stop on, a write that is under way has no longer than the time
// that is left for the queue: a collector that stopped reading holds the
// shutdown for three seconds and not for ten.
func TestStopShortensWriteThatIsUnderWay(t *testing.T) {
	t.Parallel()
	s := start(t)
	conn := &deadlined{}
	s.forward.mu.Lock()
	s.forward.live = conn
	s.forward.mu.Unlock()
	before := time.Now()
	s.stop()
	if earliest, latest := before.Add(parting), time.Now().Add(parting); conn.by.Before(earliest) || conn.by.After(latest) {
		t.Errorf("the write deadline of the open connection after the stop: %v, want from %v to %v", conn.by, earliest, latest)
	}
}

func TestSeverityAndWord(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]int{
		`{"time":"2026-12-11T15:00:00Z","level":"INFO","msg":"x"}`:    6,
		`{"time":"2026-12-11T15:00:00Z","level":"WARN","msg":"x"}`:    4,
		`{"time":"2026-12-11T15:00:00Z","level":"ERROR","msg":"x"}`:   3,
		`{"time":"2026-12-11T15:00:00Z","level":"ERROR+2","msg":"x"}`: 3,
		`{"time":"2026-12-11T15:00:00Z","level":"DEBUG","msg":"x"}`:   7,
		`{"time":"2026-12-11T15:00:00Z","msg":"\"level\":\"ERROR\""}`: 6,
		`"level":"WARN","time":"2026-12-11T15:00:00Z","msg":"x"}`:     4,
		`not a line of the log`: 6,
	} {
		if got := severity([]byte(text)); got != want {
			t.Errorf("the line %s has the severity %d, want %d", text, got, want)
		}
	}
	for name, want := range map[string]string{"visitors.example.com": "visitors.example.com", "": "-", "a name\twith spaces": "anamewithspaces", "caf\u00e9": "caf", strings.Repeat("x", 300): strings.Repeat("x", 255), "!first~last\x7f": "!first~last"} {
		if got := word(name, 255); got != want {
			t.Errorf("word(%q, 255) returned %q, want %q", name, got, want)
		}
	}
}

// A collector that accepts each connection and closes it immediately counts
// as unreachable, however often it accepts. It is retried with the same
// backoff as a collector that refuses connections: after one second, then
// at intervals that double up to thirty seconds, and never before a wait
// has ended.
func TestCollectorThatClosesEveryConnectionCountsAsUnreachable(t *testing.T) {
	t.Parallel()
	collector := listen(t)
	s := start(t)
	s.forward.Set(collector.to)
	waits := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, longest, longest}
	for attempt, want := range waits {
		collector.next().Close()
		wait := s.backoff()
		if wait.wait != want || len(collector.accepted) != 0 {
			t.Errorf("after connection %d that the collector closed: a wait of %v, and %d more connections made before it ended; want a wait of %v and no connection", attempt+1, wait.wait, len(collector.accepted), want)
		}
		// The last wait is left to stand, so that no connection is open
		// while the outage is measured.
		if attempt < len(waits)-1 {
			wait.end()
		}
	}
	if status := s.forward.Status(); status.Connected || !strings.Contains(status.Fault, "closed by the syslog server") || !status.Away.Equal(s.clock.Now()) {
		t.Errorf("status of a collector that closes every connection: %+v; want not connected, the fault that the collector closed the connection, and an outage since the first one, at %v", status, s.clock.Now())
	}
	s.clock.add(Patience - time.Nanosecond)
	if s.forward.Failing() {
		t.Error("Failing reports true just before the outage has lasted Patience")
	}
	s.clock.add(time.Nanosecond)
	if !s.forward.Failing() {
		t.Errorf("Failing reports false after Patience for a collector that closes every connection: status %+v", s.forward.Status())
	}
}

// An outage that began before the service started keeps its earlier start:
// the restart neither ends it nor starts it again. It ends as any outage
// does, when a connection has lasted five seconds.
func TestResumedOutageKeepsItsStartUntilConnectionIsStable(t *testing.T) {
	t.Parallel()
	collector := listen(t)
	s := start(t)
	began := s.clock.Now().Add(-time.Hour)

	// Before a destination is set, and while forwarding is off, there is no
	// outage to continue.
	s.forward.Resume(began)
	if status := s.forward.Status(); !status.Away.IsZero() || status.Fault != "" {
		t.Errorf("status after resuming an outage before a destination was set: %+v, want no outage and no fault", status)
	}
	s.forward.Set(Syslog{})
	s.forward.Resume(began)
	if status := s.forward.Status(); !status.Away.IsZero() || status.Fault != "" || s.forward.Failing() {
		t.Errorf("status after resuming an outage with forwarding off: %+v, failing %v; want no outage and no fault", status, s.forward.Failing())
	}

	// With a connection that has not lasted five seconds, the outage
	// continues, and it counts as failing at once: it is older than
	// Patience.
	s.forward.Set(collector.to)
	conn := collector.next()
	eventually(t, "the forwarder is connected", func() bool { return s.forward.Status().Connected })
	s.forward.Resume(began)
	if status := s.forward.Status(); !status.Away.Equal(began) || status.Fault != resumed || !s.forward.Failing() {
		t.Errorf("status after resuming an outage that began an hour ago: %+v, failing %v; want the outage since %v with the fault %q, and failing", status, s.forward.Failing(), began, resumed)
	}
	// Of two start times the earlier one stands.
	s.forward.Resume(began.Add(time.Minute))
	s.forward.Resume(began.Add(-time.Minute))
	if away := s.forward.Status().Away; !away.Equal(began.Add(-time.Minute)) {
		t.Errorf("the outage's start after resuming with a later and an earlier time: %v, want the earliest, %v", away, began.Add(-time.Minute))
	}
	s.clock.add(brief - time.Nanosecond)
	if !s.forward.Failing() {
		t.Error("a resumed outage ended before the connection had lasted five seconds")
	}
	s.clock.add(time.Nanosecond)
	if status := s.forward.Status(); !status.Away.IsZero() || status.Fault != "" || s.forward.Failing() {
		t.Errorf("status five seconds into the connection: %+v, failing %v; want no outage and no fault", status, s.forward.Failing())
	}

	// A stable connection is not in an outage, whatever was stored.
	s.forward.Resume(began)
	if status := s.forward.Status(); !status.Away.IsZero() || status.Fault != "" {
		t.Errorf("status after resuming an outage while the connection is stable: %+v, want no outage and no fault", status)
	}

	// An outage that this run has met already keeps its own reason, and
	// takes the earlier start.
	s.forward.Set(collector.to)
	conn.Close()
	collector.next().Close()
	s.backoff()
	if status := s.forward.Status(); !status.Away.Equal(s.clock.Now()) || !strings.Contains(status.Fault, "closed by the syslog server") {
		t.Fatalf("status after the collector closed a new connection: %+v; want an outage since %v, and the fault that the collector closed the connection", status, s.clock.Now())
	}
	s.forward.Resume(began)
	if status := s.forward.Status(); !status.Away.Equal(began) || !strings.Contains(status.Fault, "closed by the syslog server") {
		t.Errorf("status after resuming an earlier outage during one of this run: %+v; want the outage since %v, and still the fault that the collector closed the connection", status, began)
	}
}

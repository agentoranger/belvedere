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
	"sync/atomic"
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

// sender is a running forwarder, a logger that writes to both the
// forwarder and a file, and that file.
type sender struct {
	t       *testing.T
	forward *Forwarder
	logger  *slog.Logger
	file    *bytes.Buffer
	clock   *clock
	stop    func()
}

func start(t *testing.T) *sender {
	t.Helper()
	s := &sender{t: t, file: &bytes.Buffer{}, clock: &clock{now: time.Date(2026, 12, 11, 15, 0, 0, 0, time.UTC)}}
	s.forward = NewForwarder("belvedere", s.clock.Now)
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
			t.Fatalf("it never came that %s", what)
		}
	}
}

func to(server *syslogtest.Server, way string) Syslog {
	return Syslog{Way: way, Host: server.Host(), Port: server.Port(), CA: string(server.CA())}
}

// Every log line reaches the collector exactly as it was written to the
// file, as an RFC 5424 message over TLS. This includes the startup lines,
// which are queued until a destination is set, and every line after them.
func TestEveryLineOfTheLogReachesTheCollector(t *testing.T) {
	t.Parallel()
	server, err := syslogtest.Start("127.0.0.1:0", syslogtest.TLS)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	s := start(t)
	s.logger.Info("the first line of a start", slog.String("version", "v1"))
	if status := s.forward.Status(); status.On || status.Waiting != 1 || s.forward.Failing() {
		t.Errorf("before it is known where lines go: %+v", status)
	}
	s.forward.Set(to(server, TLS))
	s.logger.Warn("a warning", slog.String("request", "r-1"))
	s.logger.Error("an error")
	s.logger.Info("a line of the installation: \u00e9")
	eventually(t, "four lines arrive", func() bool { return len(server.Lines()) == 4 })

	wrote := s.lines()
	for i, got := range server.Lines() {
		if got.Text != wrote[i] || got.Host != "visitors.example.com" || got.App != "belvedere" || !got.Secure || !got.At.Equal(s.clock.Now()) {
			t.Errorf("line %d arrived as %+v, and the file has %s", i, got, wrote[i])
		}
		// Facility local0, and the level as a syslog severity.
		if want := []int{134, 132, 131, 134}[i]; got.Priority != want {
			t.Errorf("line %d has the priority %d, not %d", i, got.Priority, want)
		}
	}
	if bad := server.Bad(); len(bad) != 0 {
		t.Errorf("the collector refused: %v", bad)
	}
	// The collector has a line before the forwarder has counted it as sent,
	// so the count is waited for.
	eventually(t, "no line is waiting", func() bool { return s.forward.Status().Waiting == 0 })
	if status := s.forward.Status(); !status.On || !status.Connected || !status.Away.IsZero() || status.Fault != "" || status.Waiting != 0 || status.Lost != 0 {
		t.Errorf("while the collector takes every line: %+v", status)
	}

	// The lines logged during shutdown are sent too.
	s.logger.Info("shutting down")
	s.stop()
	eventually(t, "the line of the stop arrives", func() bool { return len(server.Lines()) == 5 })
	if got := server.Lines(); got[4].Text != s.lines()[4] {
		t.Errorf("the line of the stop: %+v", got)
	}
}

// A collector whose certificate was not signed by the pasted CA receives
// no lines.
func TestACollectorOfAnotherAuthorityGetsNothing(t *testing.T) {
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
	eventually(t, "the collector is found wanting", func() bool { return s.forward.Status().Fault != "" })
	if status := s.forward.Status(); status.Connected || status.Away.IsZero() || !strings.Contains(status.Fault, "certificate") || len(server.Lines()) != 0 {
		t.Errorf("with a collector of another authority: %+v, and it took %+v", status, server.Lines())
	}
	// With the correct CA, the queued line is sent.
	s.forward.Set(to(server, TLS))
	eventually(t, "the line arrives", func() bool { return len(server.Lines()) == 1 })
}

// While the collector is unreachable, lines are queued. When the queue is
// full, the oldest lines are dropped, and on reconnection the collector is
// first told how many were dropped. An outage longer than Patience counts
// as failing, which raises an alert.
func TestTheCollectorIsAwayAndComesBack(t *testing.T) {
	t.Parallel()
	server, err := syslogtest.Start("127.0.0.1:0", syslogtest.TCP)
	if err != nil {
		t.Fatal(err)
	}
	address := net.JoinHostPort(server.Host(), strconv.Itoa(server.Port()))
	s := start(t)
	s.forward.Set(to(server, TCP))
	s.logger.Info("line 0")
	eventually(t, "the first line arrives", func() bool { return len(server.Lines()) == 1 })
	if server.Lines()[0].Secure {
		t.Error("a line over TCP counts as secure")
	}

	// The collector stops, and the sender detects it without writing a
	// line.
	server.Close()
	eventually(t, "the collector is seen to be away", func() bool { return !s.forward.Status().Away.IsZero() })
	if status := s.forward.Status(); status.Connected || status.Fault == "" || s.forward.Failing() {
		t.Errorf("just after the collector went: %+v, failing %v", status, s.forward.Failing())
	}
	for i := 1; i <= Waiting+5; i++ {
		s.logger.Info("line " + strconv.Itoa(i))
	}
	if status := s.forward.Status(); status.Waiting != Waiting || status.Lost != 5 {
		t.Errorf("with more lines written than can wait: %+v", status)
	}
	s.clock.add(Patience - time.Second)
	if s.forward.Failing() {
		t.Error("the collector counts as failing before an installation's patience is over")
	}
	s.clock.add(time.Second)
	if !s.forward.Failing() {
		t.Error("the collector does not count as failing after an installation's patience")
	}

	// The collector restarts at the same address.
	back, err := syslogtest.Start(address, syslogtest.TCP)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { back.Close() })
	eventually(t, "what waited arrives", func() bool { return len(back.Lines()) == Waiting+1 })
	got := back.Lines()
	if !strings.Contains(got[0].Text, `"msg":"lines of the log were not forwarded: the collector was away","lines":5}`) || got[0].Priority != 132 {
		t.Errorf("the collector is not told first what it did not get: %+v", got[0])
	}
	if !strings.Contains(got[1].Text, `"msg":"line 6"`) || !strings.Contains(got[Waiting].Text, fmt.Sprintf(`"msg":"line %d"`, Waiting+5)) {
		t.Errorf("what waited arrived as %s ... %s", got[1].Text, got[Waiting].Text)
	}
	if bad := back.Bad(); len(bad) != 0 {
		t.Errorf("the collector refused: %v", bad)
	}
	if status := s.forward.Status(); !status.Connected || !status.Away.IsZero() || status.Fault != "" || status.Waiting != 0 || status.Lost != 5 || s.forward.Failing() {
		t.Errorf("once the collector is back: %+v", status)
	}
	// The dropped-lines notice is not sent twice.
	s.logger.Info("after")
	eventually(t, "the next line arrives", func() bool { return len(back.Lines()) == Waiting+2 })
	if last := back.Lines()[Waiting+1]; !strings.Contains(last.Text, `"msg":"after"`) {
		t.Errorf("after what waited: %+v", last)
	}
}

// A datagram holds only the message, and a line too long for one is
// truncated.
func TestLinesGoAsDatagramsWhereNothingElseIsOffered(t *testing.T) {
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
	eventually(t, "two datagrams arrive", func() bool { return len(server.Lines()) == 2 })
	got := server.Lines()
	if got[0].Text != s.lines()[0] || !strings.HasPrefix(s.lines()[1], got[1].Text) || len(got[1].Text) >= len(s.lines()[1]) || len(got[1].Text) > datagram {
		t.Errorf("the datagrams: %d and %d bytes of text", len(got[0].Text), len(got[1].Text))
	}
	if bad := server.Bad(); len(bad) != 0 {
		t.Errorf("the collector refused: %v", bad)
	}
}

// With forwarding off, nothing is queued and nothing is dropped.
func TestForwardingThatIsOffKeepsNothing(t *testing.T) {
	t.Parallel()
	s := start(t)
	s.logger.Info("a line of the start")
	s.forward.Set(Syslog{})
	s.logger.Info("a line")
	if status := s.forward.Status(); status.On || status.Waiting != 0 || status.Lost != 0 || s.forward.Failing() {
		t.Errorf("while forwarding is off: %+v", status)
	}
}

func TestALineHasTheSeverityOfItsLevel(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]int{
		`{"time":"2026-12-11T15:00:00Z","level":"INFO","msg":"x"}`:    6,
		`{"time":"2026-12-11T15:00:00Z","level":"WARN","msg":"x"}`:    4,
		`{"time":"2026-12-11T15:00:00Z","level":"ERROR","msg":"x"}`:   3,
		`{"time":"2026-12-11T15:00:00Z","level":"ERROR+2","msg":"x"}`: 3,
		`{"time":"2026-12-11T15:00:00Z","level":"DEBUG","msg":"x"}`:   7,
		`{"time":"2026-12-11T15:00:00Z","msg":"\"level\":\"ERROR\""}`: 6,
		`not a line of the log`: 6,
	} {
		if got := severity([]byte(text)); got != want {
			t.Errorf("%s has the severity %d, not %d", text, got, want)
		}
	}
	for name, want := range map[string]string{"visitors.example.com": "visitors.example.com", "": "-", "a name\twith spaces": "anamewithspaces", "caf\u00e9": "caf", strings.Repeat("x", 300): strings.Repeat("x", 255)} {
		if got := word(name, 255); got != want {
			t.Errorf("the name %q is written %q", name, got)
		}
	}
}

// A collector that accepts each connection and closes it immediately counts
// as unreachable, however often it accepts. It is retried with the same
// backoff as a collector that refuses connections, and the outage lasts
// until a connection proves stable.
func TestACollectorThatEndsEveryConnectionIsAway(t *testing.T) {
	t.Parallel()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	var taken atomic.Int32
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			taken.Add(1)
			conn.Close()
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
	s := start(t)
	s.forward.Set(Syslog{Way: TCP, Host: host, Port: number})
	s.logger.Info("a line")
	eventually(t, "the collector is found to end what it takes", func() bool {
		return strings.Contains(s.forward.Status().Fault, "closed by the syslog server")
	})
	// The next connection is made one second later, and the one after it
	// two seconds after that, not in a tight loop.
	time.Sleep(1500 * time.Millisecond)
	if asked := taken.Load(); asked < 2 || asked > 3 {
		t.Errorf("the collector was asked %d times in a second and a half", asked)
	}
	if s.forward.Failing() {
		t.Error("the collector counts as failing before an installation's patience is over")
	}
	s.clock.add(Patience)
	if !s.forward.Failing() {
		t.Errorf("a collector that ends every connection does not count as failing: %+v", s.forward.Status())
	}
}

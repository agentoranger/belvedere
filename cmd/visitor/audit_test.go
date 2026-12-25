package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agentoranger/belvedere/internal/syslogtest"
)

// logged returns a logger that writes to the service's log file, as the
// supervisor does with what the service prints.
func logged(t *testing.T, p wiring) *slog.Logger {
	t.Helper()
	file, err := os.OpenFile(string(p.log), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { file.Close() })
	return slog.New(slog.NewJSONHandler(file, nil))
}

// collected starts a syslog collector and stores in dir the auditing
// settings that forward to it.
func collected(t *testing.T, dir string) *syslogtest.Server {
	t.Helper()
	collector, err := syslogtest.Start("127.0.0.1:0", syslogtest.TCP)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { collector.Close() })
	stored(t, dir, map[string]string{"audit/settings.json": fmt.Sprintf(`{"syslog":{"way":"tcp","host":%q,"port":%d,"ca":""}}`, collector.Host(), collector.Port())})
	return collector
}

// The collector receives every line of a run exactly as logged, from the
// first startup line, written before the settings are read, to the last one,
// under the installation's host name.
func TestServiceForwardsLogToCollector(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	collector := collected(t, dir)
	p := wired(dir)
	p.answers = filepath.Join(dir, "update")
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- run(ctx, logged(t, p), env(seed), "v1.2.3-abc1234", p) }()

	collector.Await(t, `"msg":"serving"`)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	log, err := os.ReadFile(string(p.log))
	if err != nil {
		t.Fatal(err)
	}
	wrote := strings.Split(strings.TrimRight(string(log), "\n"), "\n")
	got := collector.Lines()
	if len(got) != len(wrote) || !strings.Contains(string(log), `"msg":"shutting down"`) {
		t.Fatalf("the service's log has %d lines and the collector received %d, want the same number, and the shutdown among them:\n%s", len(wrote), len(got), log)
	}
	for i, line := range got {
		if line.Text != wrote[i] || line.Host != "visitor.example.com" || line.App != "belvedere" {
			t.Errorf("line %d: the collector received %+v, and the service's log has %s; want the same text, the host visitor.example.com and the app belvedere", i, line, wrote[i])
		}
	}
	if bad := collector.Bad(); len(bad) != 0 {
		t.Errorf("the collector rejected messages, for these reasons: %v", bad)
	}
}

// The reason of a failed start is forwarded by the next one, under the host's
// own name while the settings name no address.
func TestServiceForwardsWhyTheLastStartFailed(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	collector := collected(t, dir)
	p := wired(dir)
	logger := logged(t, p)
	missing := p
	missing.socket = filepath.Join(dir, "missing", "visitor.sock")
	err := run(t.Context(), logger, env(nil), "test", missing)
	if err == nil || !strings.HasPrefix(err.Error(), "socket: ") {
		t.Fatalf("run with a socket in a folder that does not exist: error %v, want the socket's error", err)
	}
	// What main writes once run has returned.
	logger.Error("the service stopped", slog.String("error", err.Error()))
	host, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- run(ctx, logger, env(nil), "test", p) }()
	if line := collector.Await(t, `"level":"ERROR","msg":"the service stopped","error":"socket: `); line.Host != host {
		t.Errorf("the collector received %+v, want it under the host name %s", line, host)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

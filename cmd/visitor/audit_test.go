package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agentoranger/belvedere/internal/audit"
	"github.com/agentoranger/belvedere/internal/syslogtest"
)

// The log of a whole run reaches the configured collector exactly as the
// log file holds it: from the first startup line, which waits until the
// settings are read, to the shutdown line, under the host name of the
// installation.
func TestRunForwardsLogToCollector(t *testing.T) {
	t.Parallel()
	collector, err := syslogtest.Start("127.0.0.1:0", syslogtest.TCP)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { collector.Close() })
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "audit"), 0o700); err != nil {
		t.Fatal(err)
	}
	stored := fmt.Sprintf(`{"syslog":{"way":"tcp","host":%q,"port":%d,"ca":""}}`, collector.Host(), collector.Port())
	if err := os.WriteFile(filepath.Join(dir, "audit", "settings.json"), []byte(stored), 0o600); err != nil {
		t.Fatal(err)
	}

	// The same wiring as in main: the log goes to its file and to the
	// forwarder, which outlives the run.
	forward := audit.NewForwarder("belvedere", nil)
	logs := &safeBuilder{}
	// A line that never reaches the collector is explained by the log.
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("the service's log:\n%s", logs)
		}
	})
	logger := slog.New(slog.NewJSONHandler(io.MultiWriter(logs, forward), nil))
	sending, sent := context.WithCancel(t.Context())
	left := make(chan struct{})
	go func() {
		forward.Run(sending)
		close(left)
	}()
	p := wired(dir)
	p.answers, p.forward = filepath.Join(dir, "update"), forward
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- run(ctx, logger, env(seed), "v1.2.3-abc1234", p) }()

	collector.Await(t, `"msg":"serving"`)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	sent()
	<-left
	collector.Await(t, `"msg":"shutting down"`)

	wrote := strings.Split(strings.TrimRight(logs.String(), "\n"), "\n")
	got := collector.Lines()
	if len(got) != len(wrote) {
		t.Fatalf("the service's log has %d lines and the collector received %d", len(wrote), len(got))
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

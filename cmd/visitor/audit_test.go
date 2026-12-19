package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agentoranger/belvedere/internal/syslogtest"
)

// collected starts a syslog collector and stores the auditing settings
// that forward the log to it in dir.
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

// The log of a whole run reaches the configured collector exactly as the
// log file holds it: from the first startup line, which waits until the
// settings are read, to the shutdown line, under the host name of the
// installation.
func TestServiceForwardsLogToCollector(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	collector := collected(t, dir)
	logs := &safeBuilder{}
	// A line that never reaches the collector is explained by the log.
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("the service's log:\n%s", logs)
		}
	})
	p := wired(dir)
	p.answers = filepath.Join(dir, "update")
	ctx, cancel := context.WithCancel(t.Context())
	stopped := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- service(ctx, func() { close(stopped) }, logs, env(seed), "v1.2.3-abc1234", p) }()

	collector.Await(t, `"msg":"serving"`)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	select {
	case <-stopped:
	default:
		t.Error("service returned without calling stopped")
	}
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

// A start that fails sends its last line, the reason, to the collector,
// under the host's own name while the settings name no address for the
// installation.
func TestServiceForwardsWhyItStopped(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	collector := collected(t, dir)
	logs := &safeBuilder{}
	p := wired(dir)
	p.socket = filepath.Join(dir, "missing", "visitor.sock")
	err := service(t.Context(), func() {}, logs, env(nil), "test", p)
	if err == nil || !strings.HasPrefix(err.Error(), "socket: ") {
		t.Fatalf("service with a socket in a folder that does not exist: error %v, want the socket's error", err)
	}
	host, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	want := `"level":"ERROR","msg":"the service stopped","error":"socket: `
	if line := collector.Await(t, want); line.Host != host {
		t.Errorf("the collector received %+v, want it under the host name %s. The service's log:\n%s", line, host, logs)
	}
}

package admin

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/audit"
	"github.com/agentoranger/belvedere/internal/syslogtest"
	"github.com/agentoranger/belvedere/internal/web"
)

// Where the log is forwarded to is set on the Auditing page, which says
// whether the collector takes it.
func TestTheLogIsForwardedAsTheAuditingPageSays(t *testing.T) {
	f := setup(t)
	session := f.signIn()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		f.forward.Run(ctx)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	post := func(form url.Values) (int, string) {
		t.Helper()
		w := f.request("POST", "/admin/auditing", session, form)
		return w.Code, w.Body.String()
	}
	// shows waits for the page to say something, which it does once the
	// sender has got there by itself.
	shows := func(want string) string {
		t.Helper()
		page := ""
		for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			if page = f.request("GET", "/admin/auditing", session, nil).Body.String(); strings.Contains(page, want) {
				return page
			}
			if time.Now().After(deadline) {
				t.Fatalf("the page never said %q: %s", want, page)
			}
		}
	}

	page := f.request("GET", "/admin/auditing", session, nil).Body.String()
	for _, want := range []string{"<h1>Auditing</h1>", `href="/admin/auditing"`, `<option value="">Nowhere: forwarding is off</option>`, `<option value="tls">Over TLS, port 6514 (recommended)</option>`, "<h2>Syslog</h2>"} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if strings.Contains(page, "The collector") || strings.Contains(page, "No encryption") {
		t.Errorf("while forwarding is off the page speaks of a collector: %s", page)
	}

	// What is refused is shown again as it was typed.
	code, body := post(url.Values{"syslog_way": {"tls"}, "syslog_host": {"logs example"}, "syslog_port": {"six"}})
	if code != http.StatusBadRequest || !strings.Contains(body, `role="alert">Syslog: the collector&#39;s name is required, as on its certificate.`) ||
		!strings.Contains(body, `name="syslog_host" value="logs example"`) || f.audit.Settings().Syslog.Way != audit.Off {
		t.Errorf("a collector's name that is none: %d %s", code, body)
	}
	if code, body := post(url.Values{"syslog_way": {"tls"}, "syslog_host": {"logs.example.com"}, "syslog_port": {"six"}}); code != http.StatusBadRequest ||
		!strings.Contains(body, `role="alert">Syslog: the port must be between 1 and 65535.`) {
		t.Errorf("a port that is none: %d %s", code, body)
	}

	// Over TLS, to a collector of a private authority, which the page is
	// given.
	server, err := syslogtest.Start("127.0.0.1:0", syslogtest.TLS)
	if err != nil {
		t.Fatal(err)
	}
	address := url.Values{"syslog_host": {server.Host()}, "syslog_port": {strconv.Itoa(server.Port())}}
	form := url.Values{"syslog_way": {"tls"}, "syslog_host": address["syslog_host"], "syslog_port": address["syslog_port"], "syslog_ca": {string(server.CA())}}
	code, body = post(form)
	if code != http.StatusOK || !strings.Contains(body, `role="status">Settings saved. The log is forwarded from its next line on.`) ||
		!strings.Contains(body, `<option value="tls" selected>`) || !strings.Contains(body, "Trusted now, and nothing else: a syslog collector, until") ||
		!strings.Contains(body, `name="syslog_port" value="`+strconv.Itoa(server.Port())+`"`) {
		t.Fatalf("forwarding over TLS: %d %s", code, body)
	}
	if logs := f.logs.String(); !strings.Contains(logs, `"auditing":"save"`) || !strings.Contains(logs, `"syslog":"tls"`) || !strings.Contains(logs, `"plain_syslog":false`) {
		t.Errorf("the log of the save: %s", logs)
	}
	shows("The collector takes the log.")
	if _, err := f.forward.Write([]byte(`{"time":"2026-12-11T15:00:00Z","level":"INFO","msg":"a line"}` + "\n")); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(10 * time.Second); len(server.Lines()) != 1; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the line never arrived")
		}
	}

	// The collector goes: the page says since when, and how many lines
	// wait and were lost. The alert's words are a banner on every page.
	server.Close()
	shows("The collector has taken no line since Dec 10, 2026, 12:00:00 PM EST.")
	for range audit.Waiting + 3 {
		if _, err := f.forward.Write([]byte("a line\n")); err != nil {
			t.Fatal(err)
		}
	}
	page = shows("Lines that were not forwarded since the service started, because the collector was away for longer than 1000 lines: 3.")
	if !strings.Contains(page, "Lines waiting for it: 1000.") {
		t.Errorf("the page of a collector that is away: %s", page)
	}
	f.alerts.Set(web.SyslogFailed, true)
	page = f.request("GET", "/admin/visits", session, nil).Body.String()
	if words := f.admin.AlertSays(web.SyslogFailed); words != "The collector of the log has taken no line for five minutes. See the Auditing page." || !strings.Contains(page, words) {
		t.Errorf("the alert's words %q are not on a page: %s", words, page)
	}

	// Without encryption the page warns, and the log of the save says so.
	// The port is the way's own again where none is typed.
	code, body = post(url.Values{"syslog_way": {"udp"}, "syslog_host": {"logs.example.com"}})
	if code != http.StatusOK || !strings.Contains(body, `<p class="problem">No encryption is chosen.`) || !strings.Contains(body, `name="syslog_port" value=""`) ||
		!strings.Contains(body, "The log is sent as datagrams, which no collector confirms.") || f.audit.Settings().Syslog.Port != 514 ||
		!strings.Contains(f.logs.String(), `"plain_syslog":true`) {
		t.Errorf("forwarding as datagrams: %d %+v %s", code, f.audit.Settings(), body)
	}

	// Off again, the page says nothing of a collector, and keeps its name.
	code, body = post(url.Values{"syslog_host": {"logs.example.com"}})
	if code != http.StatusOK || !strings.Contains(body, `role="status">Settings saved.</p>`) || strings.Contains(body, "has taken no line since") || strings.Contains(body, "takes the log") || strings.Contains(body, "No encryption") ||
		!strings.Contains(body, `name="syslog_host" value="logs.example.com"`) || f.audit.Forwarding().On {
		t.Errorf("forwarding turned off: %d %s", code, body)
	}
}

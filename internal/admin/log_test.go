package admin

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"io/fs"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/logfile"
	frontend "github.com/agentoranger/belvedere/web"
)

// logLine is a line as the service's logger writes it. more holds further
// fields, each after a comma.
func logLine(at time.Time, level, text, more string) string {
	return fmt.Sprintf(`{"time":%q,"level":%q,"msg":%q%s}`, at.Format(time.RFC3339Nano), level, text, more)
}

// messages returns the messages of a Service Log page's rows, from the first.
func messages(page string) []string {
	var list []string
	for _, found := range regexp.MustCompile(`>(?:Info|Warning|Error)</td>\s*<td class="words">([^<]*)</td>`).FindAllStringSubmatch(page, -1) {
		list = append(list, html.UnescapeString(found[1]))
	}
	return list
}

// The page lists the newest lines first, of two weeks unless other dates are
// chosen, by the reader's calendar. Its search finds a line by its level and
// by its text as the page shows it, except for a duration.
func TestServiceLogPage(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	page := func(query string) string {
		t.Helper()
		w := f.request("GET", "/admin/log"+query, session, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("GET /admin/log%s: status %d, body %s, want 200", query, w.Code, w.Body)
		}
		return w.Body.String()
	}
	if body := page(""); !strings.Contains(body, "No matching lines.") || strings.Contains(body, "Download log") || strings.Contains(body, `class="problem">Failed`) {
		t.Errorf("the page of a log with no line does not say so: %s", body)
	}

	// What the service's logger did not write, or not to its end, is all
	// message.
	const raw = `panic: runtime error|{"time":"2026-12-10T17:00:00Z","level":"ERROR","msg":"cut o|2026/12/10 17:00:00 http: a line of Go's own logger`
	// The two weeks of a reader in New York begin at 5:00 AM UTC.
	first := time.Date(2026, 11, 27, 5, 0, 0, 0, time.UTC)
	f.wrote("20261127", logLine(first.Add(-time.Nanosecond), "INFO", "too old", ""), logLine(first, "INFO", "the first shown", ""))
	f.wrote("", logLine(f.now.Add(-3*time.Second), "INFO", "request", `,"request":"ABCDEFGHIJKL","route":"GET /admin/{$}","status":200,"duration":2742531,"admin":"Grace Hopper","user":1`),
		logLine(f.now.Add(-2*time.Second), "ERROR", "request", `,"route":"PUT /api/visits/{id}","status":500,"error":"Code 49 \"Disk\": <full>","stack":"`+strings.Repeat("s", 400)+`"`),
		logLine(f.now.Add(-time.Second), "WARN", "Kiosk <b> is quiet", `,"sites":["NYC","STL"],"fits":"`+strings.Repeat("\u00e9", detail-len("fits="))+`"`),
		"2026/12/10 17:00:00 http: a line of Go's own logger", `{"time":"2026-12-10T17:00:00Z","level":"ERROR","msg":"cut o`, "panic: runtime error")
	body := page("")
	if got := strings.Join(messages(body), "|"); got != raw+"|Kiosk <b> is quiet|request|request|the first shown" {
		t.Errorf("the page lists the messages %s; want those of two weeks, the newest first", got)
	}
	for _, want := range []string{`name="from" value="2026-11-27"`, `name="to" value=""`, `<option value="DEBUG">All</option>`, `<option value="" selected>All except page refreshes</option>`,
		"<td>Dec 10, 2026, 11:59:57 AM</td>\n      <td>Info</td>", `<td class="due">Warning</td>`, `<td class="fail">Error</td>`,
		`<small class="facts"><span>request=ABCDEFGHIJKL</span><span>route=GET /admin/{$}</span><span>status=200</span><span>duration=2.74ms</span><span>admin=Grace Hopper</span><span>user=1</span></small>`,
		`<span>error=Code 49 &#34;Disk&#34;: &lt;full&gt;</span><span>stack=` + strings.Repeat("s", 294) + `...</span>`,
		`<span>sites=[&#34;NYC&#34;,&#34;STL&#34;]</span><span>fits=` + strings.Repeat("\u00e9", 295) + `</span>`} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q: %s", want, body)
		}
	}
	for query, want := range map[string]string{
		"?from=&to=":                        raw + "|Kiosk <b> is quiet|request|request|the first shown|too old",
		"?from=&to=2026-11-26":              "too old",
		"?from=2026-11-27&to=2026-12-09":    "the first shown",
		"?level=WARN":                       raw + "|Kiosk <b> is quiet|request",
		"?level=ERROR":                      raw + "|request",
		"?level=ERROR&q=status%3D500":       "request",
		"?q=GET+/ADMIN":                     "request",
		"?q=%22admin%22:%22grace+hopper%22": "request",
		"?q=QUIET":                          "Kiosk <b> is quiet",
		// As the page shows it, with a quotation mark within the field.
		"?q=error%3DCode+49+%22disk%22:+%3Cfull%3E": "request",
		"?q=status%3D404": "",
	} {
		if got := strings.Join(messages(page(query)), "|"); got != want {
			t.Errorf("GET /admin/log%s lists the messages %s, want %s", query, got, want)
		}
	}
	// In Tokyo it is already the next day.
	abroad := map[string]string{zoneCookie: "Asia/Tokyo", "__Host-admin": session["__Host-admin"]}
	if body := f.request("GET", "/admin/log", abroad, nil).Body.String(); !strings.Contains(body, `name="from" value="2026-11-28"`) || !strings.Contains(body, "<td>Dec 11, 2026, 1:59:59 AM</td>") {
		t.Errorf("for a reader in Tokyo, the page does not begin on Nov 28, or its times are not Tokyo's: %s", body)
	}
	for query, want := range map[string]string{
		"?level=LOUD":  "Invalid search: unknown level.",
		"?from=friday": "Invalid search: the start date is invalid.",
		"?to=friday":   "Invalid search: the end date is invalid.",
	} {
		for _, path := range []string{"/admin/log", "/admin/log/download"} {
			if w := f.request("GET", path+query, session, nil); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `role="alert">`+want) || strings.Contains(w.Body.String(), "Download log") {
				t.Errorf("GET %s%s: status %d, want 400 with %q and no download: %s", path, query, w.Code, want, w.Body)
			}
		}
	}

	// A file that cannot be read is named, and the newer ones are listed.
	if err := os.WriteFile(string(f.log)+"-20261126.gz", []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if body := page("?from="); !strings.Contains(body, `<p class="problem">Failed to read a file of the log: visitor.log-20261126.gz: `) || len(messages(body)) != 8 {
		t.Errorf("with a damaged file, the page lists the messages %q, or does not name the file; want the 8 of the newer files: %s", messages(body), body)
	}
	if !strings.Contains(f.logs.String(), `"log_error":"visitor.log-20261126.gz: `) {
		t.Errorf("the log lacks the damaged file: %s", f.logs)
	}
	if body := page("?from=&q=status%3D404"); strings.Contains(body, "No matching lines.") {
		t.Errorf("without a matching line in the newer files, the page says that there is none, although it could not read all: %s", body)
	}

	var many []string
	for i := range 501 {
		many = append(many, logLine(f.now.Add(time.Duration(i)*time.Second), "INFO", fmt.Sprint("line ", i), ""))
	}
	f.wrote("", many[:500]...)
	if body := page("?q=msg%3Dline"); len(messages(body)) != 500 || strings.Contains(body, "most recent matching lines") {
		t.Errorf("of 500 matching lines, the page lists %d, or says that there are more", len(messages(body)))
	}
	f.wrote("", many[500])
	body = page("?q=msg%3Dline")
	if got := messages(body); len(got) != 500 || got[0] != "line 500" || !strings.Contains(body, "Showing the 500 most recent matching lines.") {
		t.Errorf("of 501 matching lines, the page lists %d from %q; want 500 from the newest, and that there are more", len(got), got[0])
	}
	long := logLine(f.now, "INFO", strings.Repeat("m", detail+1), "")
	if row := newLogRow(time.UTC, logfile.Line{At: f.now, Text: []byte(long)}); row.Message != strings.Repeat("m", detail)+"..." {
		t.Errorf("a message of %d characters is shown as %q, want the first %d", detail+1, row.Message, detail)
	}
}

// The download holds the lines of a search as they are in the log. One that
// the log ends before its time is cut off, so nobody takes it for complete.
func TestServiceLogDownload(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	lines := []string{logLine(f.now.Add(-48*time.Hour), "INFO", "one", `,"status":500`), logLine(f.now.Add(-47*time.Hour), "INFO", "other", ""),
		logLine(f.now, "WARN", "two", `,"status":500`), "no line of the logger's, status=500"}
	f.wrote("20261209", lines[:2]...)
	f.wrote("", lines[2:]...)

	page := f.request("GET", "/admin/log?q=status%3D500", session, nil).Body.String()
	link := regexp.MustCompile(`href="(/admin/log/download[^"]*)"`).FindStringSubmatch(page)
	if link == nil {
		t.Fatalf("the page has no link to the download: %s", page)
	}
	target := html.UnescapeString(link[1])
	w := f.request("GET", target, session, nil)
	if want := lines[0] + "\n" + lines[2] + "\n" + lines[3] + "\n"; w.Code != http.StatusOK || w.Body.String() != want {
		t.Errorf("GET %s: status %d, body %s, want 200 with the matching lines as written, the oldest first: %s", target, w.Code, w.Body, want)
	}
	if kind, name := w.Header().Get("Content-Type"), w.Header().Get("Content-Disposition"); kind != "text/plain; charset=utf-8" || name != `attachment; filename="service-2026-11-27.log"` {
		t.Errorf("the download has the Content-Type %q and the Content-Disposition %q", kind, name)
	}
	if !strings.Contains(f.logs.String(), `"downloaded":3`) {
		t.Errorf("the log lacks the number of lines downloaded: %s", f.logs)
	}
	if w := f.request("GET", target, session, nil, func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }); w.Code != http.StatusForbidden {
		t.Errorf("a download that another site started: status %d, want 403", w.Code)
	}

	// The reader's connection fails: the log says so, and no more.
	r := httptest.NewRequest("GET", origin+target, nil)
	r.AddCookie(&http.Cookie{Name: "__Host-admin", Value: session["__Host-admin"]})
	f.logs.Reset()
	f.handler.ServeHTTP(gone{&patientWriter{ResponseRecorder: httptest.NewRecorder()}}, r)
	if logs := f.logs.String(); !strings.Contains(logs, `"level":"INFO"`) || !strings.Contains(logs, `"stopped":"the connection failed"`) {
		t.Errorf("the log of a download whose connection failed: %s", logs)
	}

	// A file that breaks off in the middle.
	var packed bytes.Buffer
	content := gzip.NewWriter(&packed)
	for i := range 2000 {
		fmt.Fprintln(content, logLine(f.now.Add(-24*time.Hour), "INFO", fmt.Sprint(i, rand.Uint64()), ""))
	}
	if err := errors.Join(content.Close(), os.WriteFile(string(f.log)+"-20261210.gz", packed.Bytes()[:packed.Len()/2], 0o600)); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(f.handler)
	defer server.Close()
	request, err := http.NewRequest("GET", server.URL+"/admin/log/download?"+url.Values{"from": {""}}.Encode(), nil)
	if err != nil {
		t.Fatal(err)
	}
	request.AddCookie(&http.Cookie{Name: "__Host-admin", Value: session["__Host-admin"]})
	f.logs.Reset()
	answer, err := server.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer answer.Body.Close()
	got, err := io.ReadAll(answer.Body)
	server.Close()
	if !strings.HasPrefix(string(got), lines[0]+"\n"+lines[1]+"\n") || strings.Contains(string(got), lines[2]) || err == nil {
		t.Errorf("a download with a damaged file: %d bytes, error %v; want the lines before the damage and an error of the connection", len(got), err)
	}
	if logs := f.logs.String(); !strings.Contains(logs, `"level":"ERROR"`) || !strings.Contains(logs, `"panic":"visitor.log-20261210.gz: `) {
		t.Errorf("the log of a download with a damaged file lacks the reason: %s", logs)
	}

	// The client leaves while its lines are sent.
	ctx, leave := context.WithCancel(t.Context())
	r = httptest.NewRequestWithContext(ctx, "GET", origin+"/admin/log/download?from=", nil)
	r.AddCookie(&http.Cookie{Name: "__Host-admin", Value: session["__Host-admin"]})
	f.logs.Reset()
	f.handler.ServeHTTP(leaving{&patientWriter{ResponseRecorder: httptest.NewRecorder()}, leave}, r)
	if logs := f.logs.String(); !strings.Contains(logs, `"level":"INFO"`) || !strings.Contains(logs, `"stopped":"the request was canceled"`) {
		t.Errorf("the log of a download that the client left: %s", logs)
	}

	// As long as nothing was sent, the damage is an error page.
	for query, found := range map[string]int{"msg%3Done": 1, "status%3D404": 0} {
		f.logs.Reset()
		w := f.request("GET", "/admin/log/download?from=&q="+query, session, nil)
		if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "The request could not be completed.") || strings.Contains(w.Body.String(), `"msg"`) || w.Header().Get("Content-Disposition") != "" {
			t.Errorf("a download of %d lines with a damaged file: status %d, header %v; want 500 and an error page: %s", found, w.Code, w.Header(), w.Body)
		}
		if logs := f.logs.String(); !strings.Contains(logs, fmt.Sprintf(`"downloaded":%d,"error":"visitor.log-20261210.gz: `, found)) {
			t.Errorf("the log of a download of %d lines with a damaged file lacks the reason: %s", found, logs)
		}
	}
}

// The page and its download leave out the pages' own refreshes until All is
// chosen, and nothing else: not a page that a person opened or saved, an
// action, a download or an error, nor a text that reads like the mark.
func TestServiceLogLeavesOutPageRefreshes(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	lines, marked := []string{logLine(f.now, "INFO", `a text with "refresh":true`, "")}, 0
	for _, test := range []struct {
		method, target, dest string
		status               int
		refresh              bool
	}{
		{"GET", "/admin/", "empty", http.StatusOK, true},
		{"GET", "/admin/updates", "empty", http.StatusOK, true},
		{"GET", "/admin/", "document", http.StatusOK, false},
		{"GET", "/admin/", "", http.StatusOK, false},
		{"POST", "/admin/setup/dismiss", "empty", http.StatusOK, false},
		{"GET", "/admin/export.csv", "empty", http.StatusOK, false},
		{"GET", "/admin/visits", "empty", http.StatusOK, false},
		{"GET", "/admin/log?level=LOUD", "empty", http.StatusBadRequest, false},
		{"GET", "/admin/visits/3f2b8c1e-5d4a-4f6b-9a7c-000000000009", "empty", http.StatusNotFound, false},
	} {
		f.logs.Reset()
		w := f.request(test.method, test.target, session, nil, func(r *http.Request) { r.Header.Set("Sec-Fetch-Dest", test.dest) })
		line := strings.TrimSpace(f.logs.String())
		if w.Code != test.status || strings.Contains(line, `"refresh":true`) != test.refresh {
			t.Errorf("%s %s with Sec-Fetch-Dest %q: status %d, want %d, and its line marked as a refresh: %v: %s", test.method, test.target, test.dest, w.Code, test.status, test.refresh, line)
		}
		if lines = append(lines, line); test.refresh {
			marked++
		}
	}
	// Nor is the refresh of a page whose session has ended, which tells when.
	f.logs.Reset()
	w := f.request("GET", "/admin/", nil, nil, func(r *http.Request) { r.Header.Set("Sec-Fetch-Dest", "empty") })
	if w.Code != http.StatusSeeOther || strings.Contains(f.logs.String(), `"refresh":true`) {
		t.Errorf("a refresh after the session has ended: status %d, want 303 and a line without the mark: %s", w.Code, f.logs)
	}
	f.wrote("", lines...)
	for level, want := range map[string]int{"": len(lines) - marked, "DEBUG": len(lines)} {
		page := f.request("GET", "/admin/log?from=&level="+level, session, nil).Body.String()
		link := regexp.MustCompile(`href="(/admin/log/download[^"]*)"`).FindStringSubmatch(page)
		if link == nil {
			t.Fatalf("the page has no link to the download: %s", page)
		}
		saved := f.request("GET", html.UnescapeString(link[1]), session, nil).Body.String()
		if listed := len(messages(page)); listed != want || strings.Count(saved, "\n") != want {
			t.Errorf("with the level %q, the page lists %d lines and its download has %d, want %d", level, listed, strings.Count(saved, "\n"), want)
		}
	}
}

// The pages marked as live are those whose template has a live element.
func TestLivePagesAreThoseWithALiveElement(t *testing.T) {
	t.Parallel()
	for _, p := range pages {
		text, err := fs.ReadFile(frontend.Templates, "admin_"+p.name+".html")
		if err != nil {
			t.Fatal(err)
		}
		if has := strings.Contains(string(text), "data-live"); has != p.live {
			t.Errorf("admin_%s.html has a live element: %v, and the page is marked as live: %v", p.name, has, p.live)
		}
	}
}

// gone is a response whose connection the client has closed.
type gone struct{ *patientWriter }

func (gone) Write([]byte) (int, error) { return 0, errors.New("the connection is closed") }

// leaving is a response whose client leaves at the first write.
type leaving struct {
	*patientWriter
	leave func()
}

func (l leaving) Write(p []byte) (int, error) {
	l.leave()
	return len(p), nil
}

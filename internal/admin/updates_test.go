package admin

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/system"
)

func TestUpdatesPage(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	if err := os.WriteFile(filepath.Join(f.answers, system.UpdateFile), []byte("2026-12-10 02:11:40 -0500\nBuilt v1.2.3 in 35 seconds.\nv1.2.3 is running.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.rootAnswers("", nil)
	body := f.request("GET", "/admin/updates", session, nil).Body.String()
	for _, want := range []string{
		"<code>" + version + "</code>", `name="automatic" checked`, `<option value="2" selected>2:00 AM</option>`, `name="day" value="sun" checked`,
		// The clock is Thursday noon in New York: the next run is tonight.
		"<dd>Dec 11, 2026, 2:00:00 AM</dd>", "<dt>Random delay</dt><dd>Up to 30 minutes</dd>", "<li>v1.2.3 is running.</li>", "Start time (America/New_York)",
		`<p class="note">Ended Dec 10, 2026, 2:11:40 AM.</p>`, "<ul>\n<li>Built v1.2.3 in 35 seconds.</li>",
		`<li><a href="https://github.com/example/visitor-kiosk/releases/tag/v1.2.3" rel="noreferrer">v1.2.3 changelog on GitHub</a></li>`,
		`<a href="https://github.com/example/visitor-kiosk/blob/main/SECURITY.md" rel="noreferrer">Security assessment on GitHub</a>`,
		// The list of delays, with the saved one selected.
		`<option value="0">None</option>`, `<option value="30" selected>Up to 30 minutes</option>`, `<option value="60">Up to 1 hour</option>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}

	w := f.request("POST", "/admin/updates", session, url.Values{"automatic": {"on"}, "hour": {"23"}, "delay": {"120"}, "day": {"sat", "sun"}})
	if got := f.system.Request().Updates; w.Code != http.StatusOK || got.Hour != 23 || got.Delay != 120 || !strings.Contains(w.Body.String(), "<dt>Random delay</dt><dd>Up to 2 hours</dd>") || strings.Join(got.Days, " ") != "sat sun" ||
		!strings.Contains(w.Body.String(), "<dd>Dec 12, 2026, 11:00:00 PM</dd>") {
		t.Errorf("saving the update schedule: status %d, update settings %+v, want 200, hour 23, delay 120, the days sat sun, and the delay and the next run on the page", w.Code, got)
	}
	if !strings.Contains(f.logs.String(), `"changed":"update schedule"`) {
		t.Errorf("the log lacks the saved schedule (\"changed\":\"update schedule\"): %s", f.logs)
	}
	// A schedule without a random delay shows none beside the next run.
	w = f.request("POST", "/admin/updates", session, url.Values{"automatic": {"on"}, "hour": {"23"}, "delay": {"0"}, "day": {"sat", "sun"}})
	if got := f.system.Request().Updates; w.Code != http.StatusOK || got.Delay != 0 || strings.Contains(w.Body.String(), "<dt>Random delay</dt>") ||
		!strings.Contains(w.Body.String(), `<option value="0" selected>None</option>`) || !strings.Contains(w.Body.String(), "<dd>Dec 12, 2026, 11:00:00 PM</dd>") {
		t.Errorf("saving a schedule without a random delay: status %d, saved delay %d, want 200, delay 0, the next run on the page, no \"Random delay\" beside it, and None selected in the list; body %s", w.Code, got.Delay, w.Body)
	}
	for want, form := range map[string]url.Values{
		"At least one day is required": {"automatic": {"on"}, "hour": {"2"}, "delay": {"30"}},
		"Invalid start time":           {"automatic": {"on"}, "hour": {"noon"}, "delay": {"30"}, "day": {"mon"}},
		"Unknown day":                  {"automatic": {"on"}, "hour": {"2"}, "delay": {"30"}, "day": {"someday"}},
		"Unknown random delay":         {"automatic": {"on"}, "hour": {"2"}, "delay": {"45"}, "day": {"mon"}},
	} {
		if w := f.request("POST", "/admin/updates", session, form); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), want) {
			t.Errorf("expected the error %s: status %d, want 400", want, w.Code)
		}
	}
	// Automatic updates turned off, with a plain warning.
	w = f.request("POST", "/admin/updates", session, url.Values{"hour": {"2"}, "delay": {"0"}, "day": {"mon"}})
	if w.Code != http.StatusOK || f.system.Request().Updates.Automatic || !strings.Contains(w.Body.String(), "No updates are installed, including security updates") || !strings.Contains(w.Body.String(), "Not scheduled") {
		t.Errorf("turning automatic updates off: status %d, want 200 with \"No updates are installed, including security updates\" and \"Not scheduled\"", w.Code)
	}

	// A manual update requests the root job and follows the run.
	before := f.system.Request()
	w = f.request("POST", "/admin/updates/run", session, url.Values{})
	after := f.system.Request()
	// Without JavaScript the page reloads its own URL, not the button's
	// response's. No second run is offered; one sent anyway changes nothing
	// and says so.
	const reload = `<noscript><meta http-equiv="refresh" content="2; url=/admin/updates"></noscript>`
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `role="status">Successfully started the update.`) || !strings.Contains(w.Body.String(), reload) ||
		after.UpdateNow != before.Serial+1 || !strings.Contains(f.logs.String(), `"changed":"update now"`) {
		t.Errorf("POST /admin/updates/run: status %d, request for the root job %+v, want 200 with \"Successfully started the update.\", the noscript refresh and UpdateNow set to the next serial", w.Code, after)
	}
	follows := func(what string, want ...string) {
		t.Helper()
		w := f.request("GET", "/admin/updates", session, nil)
		for _, mark := range []string{reload, `id="run" data-live="1"`, `id="output" data-tail data-live="1"`, `<button class="primary" disabled>`} {
			if !strings.Contains(w.Body.String(), mark) {
				t.Errorf("%s, the page does not follow the update run: it lacks %s", what, mark)
			}
		}
		if strings.Contains(w.Body.String(), `id="answer" data-live`) {
			t.Errorf("%s, the page also waits for an answer about the web server, which the run delays", what)
		}
		for _, text := range want {
			if !strings.Contains(w.Body.String(), text) {
				t.Errorf("%s, the page lacks %q", what, text)
			}
		}
	}
	follows("after the update was requested", `<strong class="running" role="status">In progress</strong>`, `data-live="1">Update requested. Starting.</pre>`)
	if w = f.request("POST", "/admin/updates/check", session, url.Values{}); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), `role="alert">Failed to start the update check: an update or update check is already in progress.`) || f.system.Request().Serial != after.Serial {
		t.Errorf("update check while an update is requested: status %d, want 409 with \"Failed to start the update check: an update or update check is already in progress.\" and no new request for the root job", w.Code)
	}
	f.rootAnswers("", nil)
	output := func(text string, age time.Duration) {
		t.Helper()
		path := filepath.Join(f.answers, system.OutputFile)
		if err := errors.Join(os.WriteFile(path, []byte(text), 0o644), os.Chtimes(path, f.now.Add(-age), f.now.Add(-age))); err != nil {
			t.Fatal(err)
		}
	}
	output("12:00:01 Update started (manual)\n12:00:02 Fetching the <repository>\n", time.Second)
	follows("while the update runs", "12:00:02 Fetching the &lt;repository&gt;</pre>")
	// The page stops following a run that ended or went silent, keeping its
	// output.
	for what, write := range map[string]func(){
		"ended":                         func() { output("12:00:02 Fetching the repository\n12:03:10 Update completed\n", time.Second) },
		"went silent without an ending": func() { output("12:00:02 Fetching the repository\n", system.Silence+time.Second) },
	} {
		write()
		w = f.request("GET", "/admin/updates", session, nil)
		if strings.Contains(w.Body.String(), reload) || strings.Contains(w.Body.String(), "data-live") || strings.Contains(w.Body.String(), "In progress") ||
			!strings.Contains(w.Body.String(), "Fetching the repository") || strings.Contains(w.Body.String(), " disabled>") {
			t.Errorf("the page still follows an update run that %s, or lacks the run's output", what)
		}
	}
	// An update check is requested the same way.
	before = f.system.Request()
	w = f.request("POST", "/admin/updates/check", session, url.Values{})
	if after := f.system.Request(); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `role="status">Successfully started the update check.`) || after.Check != before.Serial+1 || after.UpdateNow != before.UpdateNow ||
		!strings.Contains(f.logs.String(), `"changed":"check for updates"`) {
		t.Errorf("POST /admin/updates/check: status %d, request for the root job %+v, want 200 with \"Successfully started the update check.\", Check set to the next serial and UpdateNow unchanged", w.Code, after)
	}

	// Neither starts while a web server change waits for a browser: the run
	// would wait, too, and the page would lose sight of it.
	f.rootStatus(system.Status{Web: system.WebState{Pending: &system.Pending{Serial: 1, Deadline: f.now.Add(3 * time.Minute)}}})
	before = f.system.Request()
	for path, want := range map[string]string{
		"/admin/updates/run":   "Failed to start the update: a web server change is waiting for confirmation.",
		"/admin/updates/check": "Failed to start the update check: a web server change is waiting for confirmation.",
	} {
		w = f.request("POST", path, session, url.Values{})
		if body := w.Body.String(); w.Code != http.StatusConflict || !strings.Contains(body, `role="alert">`+want) || !strings.Contains(body, `action="/admin/web/confirm"`) || f.system.Request().Serial != before.Serial {
			t.Errorf("POST %s while a web server change waits for confirmation: status %d, want 409 with %q, the form that confirms the change, and no new request for the root job", path, w.Code, want)
		}
	}

	// The page reports a failed run.
	if err := os.WriteFile(filepath.Join(f.answers, system.UpdateFile), []byte("Failed step: Fetching the repository.\nupdate_failed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if body := f.request("GET", "/admin/updates", session, nil).Body.String(); !strings.Contains(body, `<p class="problem">The last update failed.</p>`) || strings.Contains(body, "<li>update_failed</li>") {
		t.Error("after a failed update run, the page lacks \"The last update failed.\" or lists update_failed as a step")
	}
}

// A web server change that failed days ago is shown with its own time, also
// beside the answer to a schedule saved now; a failure of this answer's own
// has the answer's time.
func TestUpdatesPageDatesAnOldProblem(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	const problem = "Failed to keep the web server change: no browser confirmed it within 3 minutes."
	for when, since := range map[string]time.Time{"Dec 7, 2026, 11:00:00 AM": f.now.Add(-73 * time.Hour), "Dec 10, 2026, 12:00:00 PM": {}} {
		f.rootStatus(system.Status{Problem: problem, Since: since})
		if body := f.request("GET", "/admin/updates", session, nil).Body.String(); !strings.Contains(body, problem+" <small>("+when+")</small>") {
			t.Errorf("a problem since %v is not shown with the time %q", since, when)
		}
	}
}

// A scheduled run waits for its random delay after its hour. Meanwhile the
// page shows when it starts, which has the delay in it. A run that could not
// start then is tried every minute, and the page names the next one.
func TestUpdatesPageShowsARunThatWaits(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	shows := func(when, next string, delayed bool, body string) {
		t.Helper()
		if !strings.Contains(body, "<dt>Next scheduled update</dt><dd>"+next+"</dd>") {
			t.Errorf("%s, the page does not show the next update as %q", when, next)
		}
		if strings.Contains(body, "<dt>Random delay</dt>") != delayed {
			t.Errorf("%s, the page shows a random delay beside the next update: %t, want %t", when, !delayed, delayed)
		}
	}
	// A rejected form comes back as it was sent. The schedule stays as it is, and
	// so does its next update.
	refuses := func(when, next string, delayed bool) {
		t.Helper()
		for what, form := range map[string]url.Values{
			"a form without a day":                              {"automatic": {"on"}, "hour": {"17"}, "delay": {"0"}},
			"a form that turns updates off, with a wrong delay": {"hour": {"17"}, "delay": {"45"}, "day": {"mon"}},
		} {
			w := f.request("POST", "/admin/updates", session, form)
			body := w.Body.String()
			shows(when+", after "+what, next, delayed, body)
			if w.Code != http.StatusBadRequest || !strings.Contains(body, `<option value="17" selected>5:00 PM</option>`) || strings.Contains(body, `name="automatic" checked`) != form.Has("automatic") {
				t.Errorf("%s, %s: status %d, want 400 and the form as it was sent", when, what, w.Code)
			}
		}
	}
	refuses("before the root job's first report", "Dec 11, 2026, 2:00:00 AM", true)
	for when, c := range map[string]struct {
		due     time.Time
		next    string
		delayed bool
	}{
		"while the run waits":     {f.now.Add(17 * time.Minute), "Dec 10, 2026, 12:17:00 PM", false},
		"once it should have run": {f.now, "Dec 10, 2026, 12:01:00 PM", false},
		"nine hours after that":   {f.now.Add(-9 * time.Hour), "Dec 10, 2026, 12:01:00 PM", false},
		"without a run waiting":   {time.Time{}, "Dec 11, 2026, 2:00:00 AM", true},
	} {
		f.rootStatus(system.Status{Due: c.due})
		shows(when, c.next, c.delayed, f.request("GET", "/admin/updates", session, nil).Body.String())
		refuses(when, c.next, c.delayed)
	}
	f.rootStatus(system.Status{Due: f.now.Add(17 * time.Minute)})
	w := f.request("POST", "/admin/updates", session, url.Values{"hour": {"2"}, "delay": {"30"}, "day": {"mon"}})
	shows("turned off while the run waits", "Not scheduled", false, w.Body.String())
	if w.Code != http.StatusOK || f.system.Request().Updates.Automatic || strings.Contains(w.Body.String(), `name="automatic" checked`) {
		t.Errorf("turning automatic updates off: status %d, update settings %+v, want 200, the updates off in the request, and the box not ticked on the page", w.Code, f.system.Request().Updates)
	}

	// After midnight, on a day that the schedule does not name, the root job
	// tries it for less than an hour after its wait. The page does not name a
	// minute in which it has given up.
	f.now = time.Date(2026, 12, 11, 5, 50, 0, 0, time.UTC) // 12:50 AM in New York
	session = f.signIn()
	if err := f.system.SaveUpdates(system.Updates{Automatic: true, Hour: 23, Delay: 120, Days: []string{"thu"}}); err != nil {
		t.Fatal(err)
	}
	for ago, c := range map[time.Duration]struct {
		next    string
		delayed bool
	}{
		58 * time.Minute: {"Dec 11, 2026, 12:51:00 AM", false},
		59 * time.Minute: {"Dec 17, 2026, 11:00:00 PM", true},
	} {
		f.rootStatus(system.Status{Scheduled: "2026-12-10", Due: f.now.Add(-ago)})
		shows(fmt.Sprintf("after midnight, %v after the wait", ago), c.next, c.delayed, f.request("GET", "/admin/updates", session, nil).Body.String())
	}
}

// While the request cannot be read, the root job starts no run by a schedule,
// and the page says so and names no start, also for a run that was waiting. The
// form shows the default schedule, which a save stores only in place of a
// damaged request.
func TestUpdatesPageNamesNoStartWhileTheRequestIsUnread(t *testing.T) {
	t.Parallel()
	for what, text := range map[string]string{"of a newer release": `{"version":99}`, "that is damaged": `{"version":1,`} {
		f := setup(t)
		session := f.signIn()
		if err := os.WriteFile(filepath.Join(f.dir, system.Folder, system.RequestFile), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		for wait, due := range map[string]time.Time{"no run waiting": {}, "a run waiting": f.now.Add(17 * time.Minute), "a run that should have started": f.now.Add(-time.Minute)} {
			f.rootStatus(system.Status{Problem: "The settings cannot be read.", Due: due})
			body := f.request("GET", "/admin/updates", session, nil).Body.String()
			if !strings.Contains(body, "<dt>Next scheduled update</dt><dd>Not scheduled</dd>") || strings.Contains(body, "<dt>Random delay</dt>") ||
				!strings.Contains(body, "The settings cannot be read.") || !strings.Contains(body, `name="automatic" checked`) {
				t.Errorf("with a request %s and %s, the page names a start or a random delay, or lacks the problem or the default schedule in its form", what, wait)
			}
		}
	}
}

// A page that shows a run as ended is not renewed again, so it has all that the
// run left, also if the run ends while the page is made.
func TestUpdatesPageOfAnEndedRunHasItsResults(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	f.installCaddy("v2.11.9-go1.27.5+v4_7b9623a3")
	f.rootStatus(system.Status{Started: f.now.Add(-time.Minute), Updated: f.now.Add(-time.Minute)})
	leave := func(name, text string) error {
		return os.WriteFile(filepath.Join(f.answers, name), []byte(text), 0o644)
	}
	const begun = "2026-12-10 11:59:01 Update started (manual)\n"
	if err := errors.Join(leave(system.UpdateFile, "2026-12-09 02:11:40 -0500\nOld note.\n"), leave(system.OutputFile, begun)); err != nil {
		t.Fatal(err)
	}
	// shown reports what the page shows: a run in progress, a version that is
	// marked as newer, and the note of the run that ends.
	shown := func() (renewed, marked, noted bool) {
		body := f.request("GET", "/admin/updates", session, nil).Body.String()
		return strings.Contains(body, `data-live="1"`), strings.Contains(body, " available</small>"), strings.Contains(body, "New note.")
	}
	if renewed, marked, noted := shown(); !renewed || !marked || noted {
		t.Errorf("during a run: the page is renewed %v, marks a newer version %v, has the run's note %v; want true, true, false", renewed, marked, noted)
	}
	// From now on the output is a pipe, which the run opens once the page does.
	// It leaves its results and then its last line, for which the page waits.
	output := filepath.Join(f.answers, system.OutputFile)
	if err := errors.Join(os.Remove(output), syscall.Mkfifo(output, 0o600)); err != nil {
		t.Fatal(err)
	}
	left := make(chan error, 1)
	go func() {
		run, err := os.OpenFile(output, os.O_WRONLY, 0)
		if err != nil {
			left <- err
			return
		}
		_, err = run.WriteString(begun)
		err = errors.Join(err, leave(system.CaddyFile, ""), leave(system.UpdateFile, "2026-12-10 11:59:58 -0500\nNew note.\n"))
		_, last := run.WriteString("2026-12-10 11:59:59 Update completed\n")
		left <- errors.Join(err, last, run.Close())
	}()
	renewed, marked, noted := shown()
	select {
	case err := <-left:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the page did not read the output of the run")
	}
	if renewed || marked || !noted {
		t.Errorf("a run that ends while the page is made: the page is renewed %v, marks a newer version %v, has the run's note %v; want false, false, true", renewed, marked, noted)
	}
}

// The components are what an Administrator holds against SECURITY.md: the two
// programs, what they run on, and the modules that each was built from. What
// there is to notice about one comes first, and is said in words.
func TestUpdatesPageListsTheComponents(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	caps := system.Capabilities{Caddy: "v2.11.9", Go: "go1.27.4", Build: "v2.11.9-go1.27.4_b", SHA256: strings.Repeat("5e", 32), Module: "v1.26.0-cd900eea"}
	f.rootStatus(system.Status{At: f.now, Repository: "https://github.com/example/belvedere", Web: system.WebState{Capabilities: caps}})
	put := func(name, text string, at time.Time) {
		t.Helper()
		if err := errors.Join(os.MkdirAll(filepath.Dir(name), 0o755), os.WriteFile(name, []byte(text), 0o644), os.Chtimes(name, at, at)); err != nil {
			t.Fatal(err)
		}
	}
	built := f.now.Add(-6 * time.Hour)
	programs := filepath.Join(f.installed, "usr/local/lib")
	for name, inputs := range map[string]string{
		"visitor/v1.2.2-aaaa-go1.27.4": "go-1.27.4-r0 x86_64\ngithub.com/example/plain v1.0.0 h1:a=\n",
		"visitor/v1.2.3-bbbb-go1.27.5": "go-1.27.5-r0 x86_64\ngithub.com/example/plain v1.0.0 h1:a=\ngithub.com/Example/Alpha/v3 v3.1.0+incompatible h1:b=\n",
		"caddy/v2.11.9-go1.27.4_a":     "go-1.27.4-r0 x86_64\nGOFIPS140=v1.26.0-cd900eea\n" + system.Caddy + " v2.11.9 h1:c=\ngithub.com/example/zebra v1.6.12 h1:d=\n",
		"caddy/v2.11.9-go1.27.4_b": "go-1.27.4-r0 x86_64\nGOFIPS140=v1.26.0-cd900eea\n" + system.Caddy + ` v2.11.9 h1:c=
github.com/example/zebra v1.7.0 h1:e=
github.com/example/held v0.64.1 h1:f=
github.com/example/plain v1.21.0 h1:g=
github.com/example/gone v1.0.1 h1:h=
example.org/telemetry/sdk/log v1.48.0 h1:i=
example.org/beta v0.0.0-20230129092748-24d4a6f8daec h1:j=
`,
	} {
		at := built
		if strings.HasSuffix(name, "_a") || strings.Contains(name, "aaaa") {
			at = built.Add(-24 * time.Hour)
		}
		put(filepath.Join(programs, name, "inputs"), inputs, at)
	}
	if err := errors.Join(os.Symlink("v1.2.3-bbbb-go1.27.5", programs+"/visitor/current"), os.Symlink("v2.11.9-go1.27.4_b", programs+"/caddy/current")); err != nil {
		t.Fatal(err)
	}
	put(filepath.Join(f.installed, "etc/alpine-release"), "3.25.1\n", built)
	put(filepath.Join(f.answers, system.PackagesFile), "updated alpine-release 3.25.0 3.25.1\navailable go 1.27.5 1.27.6\n", built)
	put(filepath.Join(f.answers, system.ServiceFile), system.Belvedere+" v1.2.3 v1.3.0 program - -\n", built.Add(time.Hour))
	put(filepath.Join(f.answers, system.CaddyFile), system.Caddy+` v2.11.9 - program https://github.com/caddyserver/caddy -
github.com/example/zebra v1.7.0 - - https://github.com/example/zebra -
github.com/example/held v0.64.1 v0.67.0 held https://github.com/example/held -
github.com/example/plain v1.21.0 v1.21.1 - https://github.com/example/plain -
github.com/example/gone v1.0.1 retracted - https://github.com/example/gone -
example.org/telemetry/sdk/log v1.48.0 - - https://gitlab.com/example/telemetry-go.git sdk/log
example.org/beta v0.0.0-20230129092748-24d4a6f8daec - - https://git.example.com/tools/beta -
`, built.Add(2*time.Hour))
	page := func() (body, table string) {
		t.Helper()
		body = html.UnescapeString(f.request("GET", "/admin/updates", session, nil).Body.String())
		_, table, _ = strings.Cut(body, "<h2>Components</h2>")
		table, _, _ = strings.Cut(table, "</section>")
		// A cell ends with a bar, and what is under a version stands after it.
		table = regexp.MustCompile(`</t[dh]>(</tr>)?`).ReplaceAllString(table, "|")
		table = regexp.MustCompile(` *<dt>|<dl>\n`).ReplaceAllString(strings.ReplaceAll(table, "</dt><dd>", ": "), "")
		table = regexp.MustCompile(`<small(?: class="([a-z]*)")?>`).ReplaceAllString(table, " $1:")
		table = regexp.MustCompile(`<a href="([^"]*)"[^>]*>`).ReplaceAllString(table, "$1 ")
		table = regexp.MustCompile(`<[^>]*>`).ReplaceAllString(table, "")
		return body, regexp.MustCompile(`\n\n+`).ReplaceAllString(table, "\n")
	}
	// The two files that run are named by their SHA-256, the service's own by
	// itself: the test program's here.
	program, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	file, err := os.ReadFile(program)
	if err != nil {
		t.Fatal(err)
	}
	eastern, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	body, table := page()
	if want := `
https://github.com/example/belvedere/blob/main/SECURITY.md Security assessment on GitHub
Name|Project|Version|
Belvedere|https://github.com/agentoranger/belvedere github/agentoranger/belvedere|1.2.3 due:1.3.0 available pass:updated from 1.2.2|
Caddy|https://github.com/caddyserver/caddy github/caddyserver/caddy|2.11.9|
Alpine Linux|https://alpinelinux.org alpinelinux.org|3.25.1 pass:updated from 3.25.0|
Go|https://github.com/golang/go github/golang/go|1.27.5 due:1.27.6 available pass:updated from 1.27.4|
Modules of Belvedere
Build: v1.2.3-bbbb-go1.27.5
SHA-256: ` + fmt.Sprintf("%x", sha256.Sum256(file)) + `
Built: ` + timeIn(eastern, built) + `
Last checked: ` + timeIn(eastern, built.Add(time.Hour)) + `
Name|Project|Version|
Alpha|https://github.com/Example/Alpha github/Example/Alpha|3.1.0|
plain|https://github.com/example/plain github/example/plain|1.0.0|
Modules of Caddy
Build: v2.11.9-go1.27.4_b
SHA-256: ` + caps.SHA256 + `
Built: ` + timeIn(eastern, built) + `
Last checked: ` + timeIn(eastern, built.Add(2*time.Hour)) + `
Held back: Caddy cannot be built with this version yet.
Name|Project|Version|
gone|https://github.com/example/gone github/example/gone|1.0.1 due:withdrawn by its author|
held|https://github.com/example/held github/example/held|0.64.1 :0.67.0 held back|
plain|https://github.com/example/plain github/example/plain|1.21.0 due:1.21.1 available|
zebra|https://github.com/example/zebra github/example/zebra|1.7.0 pass:updated from 1.6.12|
beta|https://git.example.com/tools/beta git.example.com/tools/beta|0.0.0-20230129092748-24d4a6f8daec|
Go|https://github.com/golang/go github/golang/go|1.27.4|
Go Cryptographic Module|https://github.com/golang/go github/golang/go|1.26.0-cd900eea|
telemetry-go/sdk/log|https://gitlab.com/example/telemetry-go gitlab/example/telemetry-go|1.48.0|
`; table != want {
		t.Errorf("the list is\n%s\nwant\n%s", table, want)
	}
	for want, what := range map[string]string{
		`<td title="github.com/Example/Alpha/v3">Alpha<wbr></td>`: "the path of a module",
		`<td>Go<wbr></td>`:            "a component that is no module, without a path",
		`<p class="note" hidden></p>`: "the place for a note that Belvedere does not need, taking no room",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %s: %s", want, what)
		}
	}
	const webServer = "<dt>Web server</dt><dd>Caddy <code>v2.11.9</code></dd>"
	if !strings.Contains(body, webServer) {
		t.Errorf("the page lacks %s", webServer)
	}
	// Right after an update, the root job has not reported the new web server
	// yet, and the update to the first release that lists what is newer left
	// no list.
	caps.Caddy, caps.Build = "v2.11.8", "v2.11.8-go1.27.4_z"
	f.rootStatus(system.Status{At: f.now, Web: system.WebState{Capabilities: caps}})
	if err := os.Remove(filepath.Join(f.answers, system.ServiceFile)); err != nil {
		t.Fatal(err)
	}
	if body, table := page(); !strings.Contains(table, "\nBelvedere|https://github.com/agentoranger/belvedere github/agentoranger/belvedere|1.2.3 pass:updated from 1.2.2|\n") ||
		!strings.Contains(table, "\nBuilt: "+timeIn(eastern, built)+"\nLast checked: Not yet\n") ||
		!strings.Contains(table, "\nBuild: v2.11.9-go1.27.4_b\nBuilt: ") || !strings.Contains(body, webServer) {
		t.Errorf("without a list of newer versions and before the root job's next report, the list is\n%s", table)
	}

	// The update run of an older release leaves nothing about its build but
	// what the program knows of itself.
	if err := os.RemoveAll(filepath.Join(programs, "visitor")); err != nil {
		t.Fatal(err)
	}
	if _, table := page(); !strings.Contains(table, "\nBelvedere|https://github.com/agentoranger/belvedere github/agentoranger/belvedere|1.2.3|\n") ||
		!strings.Contains(table, "\nGo|https://github.com/golang/go github/golang/go|"+strings.TrimPrefix(runtime.Version(), "go")+"|\n") || strings.Contains(table, "Modules of Belvedere") {
		t.Errorf("without a word on what the service was built from, the list is\n%s", table)
	}

	// Alpine's Caddy, of which only the root job knows the version.
	if err := os.RemoveAll(filepath.Join(programs, "caddy")); err != nil {
		t.Fatal(err)
	}
	alpine := system.Capabilities{Caddy: "v2.11.8", Go: "go1.26.3"}
	f.rootStatus(system.Status{At: f.now, Web: system.WebState{Capabilities: alpine}})
	body, table = page()
	const its = "\nGo of Caddy|https://github.com/golang/go github/golang/go|1.26.3|\n"
	if !strings.Contains(table, "\nCaddy|https://github.com/caddyserver/caddy github/caddyserver/caddy|2.11.8|\n") || !strings.Contains(table, its) ||
		strings.Contains(table, "Modules of Caddy") || strings.Contains(table, "Cryptographic") {
		t.Errorf("with Alpine's web server, the list is\n%s", table)
	}
	if !strings.Contains(body, `<dd>Caddy <code>v2.11.8</code></dd>`) || !strings.Contains(body, `<p class="note">Caddy is the Alpine package. An update builds the newest version.</p>`) {
		t.Error("with Alpine's web server, the page does not say that an update builds one")
	}
	// Built with the same Go as the service, it needs no line for it.
	alpine.Go = runtime.Version()
	f.rootStatus(system.Status{At: f.now, Web: system.WebState{Capabilities: alpine}})
	if _, table := page(); strings.Contains(table, "Go of Caddy") {
		t.Errorf("with Alpine's web server, built with the Go of the service, the list is\n%s", table)
	}
	// Until the root job has asked it, nothing is known of it.
	f.rootStatus(system.Status{At: f.now})
	if body, table := page(); strings.Contains(table, "Caddy") || strings.Contains(body, "<dt>Web server</dt>") {
		t.Errorf("the page lists Caddy without knowing its version:\n%s", table)
	}
}

// A module's project is where the module proxy says that it comes from, and
// its name the project's, with the module's folder if it has one. Without an
// answer, the path says it, or leads to Go's list of packages. A few projects
// are where neither says.
func TestComponentsLeadToTheirProjects(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		part          system.Part
		name, address string
	}{
		{system.Part{Path: "example.org/mail/v7", Project: "https://github.com/example/mail"}, "mail", "https://github.com/example/mail"},
		{system.Part{Path: "example.org/mail/imap/v2", Project: "https://github.com/example/mail.git", Folder: "imap/v2"}, "mail/imap", "https://github.com/example/mail"},
		{system.Part{Path: "github.com/example/mail/v3", Project: "https://github.com/example/mail", Folder: "v3"}, "mail", "https://github.com/example/mail"},
		{system.Part{Path: "github.com/example/mail/v3"}, "mail", "https://github.com/example/mail"},
		{system.Part{Path: "github.com/example/mail/cmd/send"}, "mail/cmd/send", "https://github.com/example/mail"},
		{system.Part{Path: "golang.org/x/crypto", Project: "https://go.googlesource.com/crypto"}, "crypto", "https://github.com/golang/crypto"},
		{system.Part{Path: "golang.org/x/crypto/x509roots/fallback"}, "crypto/x509roots/fallback", "https://github.com/golang/crypto"},
		{system.Part{Path: "gopkg.in/example.v3"}, "example", "https://pkg.go.dev/gopkg.in/example.v3"},
		{system.Part{Path: "gopkg.in/yaml.v3"}, "yaml", "https://github.com/go-yaml/yaml"},
		{system.Part{Path: "google.golang.org/protobuf", Project: "https://go.googlesource.com/protobuf"}, "protobuf-go", "https://github.com/protocolbuffers/protobuf-go"},
		{system.Part{Path: "example.org/telemetry/sdk/v2"}, "telemetry/sdk", "https://pkg.go.dev/example.org/telemetry/sdk/v2"},
	} {
		if name, address := project(c.part); name != c.name || address != c.address {
			t.Errorf("%+v is %q at %s, want %q at %s", c.part, name, address, c.name, c.address)
		}
	}
}

// The schedule, next run and last start show in the container's zone that
// the root job reports, or the installation's own while none is reported.
func TestUpdatesPageShowsContainerTimeZoneAndLastStart(t *testing.T) {
	t.Parallel()
	f := setup(t)
	session := f.signIn()
	if err := os.WriteFile(filepath.Join(f.answers, system.UpdateFile), []byte("v1.2.3 is running.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	page := func() string {
		t.Helper()
		w := f.request("GET", "/admin/updates", session, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("GET /admin/updates: status %d, body %s, want 200", w.Code, w.Body)
		}
		return w.Body.String()
	}

	// Nothing reported yet: no zone, no run, no repository to link.
	body := page()
	for _, want := range []string{"Start time (America/New_York)", "<dd>Dec 11, 2026, 2:00:00 AM</dd>", "<dt>Last update started</dt><dd>Never</dd>", "<li>v1.2.3 is running.</li>"} {
		if !strings.Contains(body, want) {
			t.Errorf("before the root job reported, the page lacks %q", want)
		}
	}
	if strings.Contains(body, "changelog on GitHub") {
		t.Error("before the root job reported a repository, the page links to a changelog on GitHub")
	}

	// The container is in another zone, where the clock reads 11:00 AM.
	// A check a minute ago is not an update.
	f.rootStatus(system.Status{Zone: "America/Chicago", Updated: f.now.Add(-time.Hour), Started: f.now.Add(-time.Minute), Repository: "https://github.com/example/visitor-kiosk"})
	body = page()
	for _, want := range []string{"Start time (America/Chicago)", "<dd>Dec 11, 2026, 3:00:00 AM</dd>", "<dt>Last update started</dt><dd>Dec 10, 2026, 11:00:00 AM</dd>",
		`<a href="https://github.com/example/visitor-kiosk/releases/tag/v1.2.3" rel="noreferrer">v1.2.3 changelog on GitHub</a>`} {
		if !strings.Contains(body, want) {
			t.Errorf("with the container in America/Chicago, a run started an hour ago and a check a minute ago, the page lacks %q", want)
		}
	}
	// The next run is the root job's: today's, past its hour and not yet
	// started, begins in the next minute; once started, tomorrow's.
	for scheduled, want := range map[string]string{"2026-12-09": "<dd>Dec 10, 2026, 12:01:00 PM</dd>", "2026-12-10": "<dd>Dec 11, 2026, 3:00:00 AM</dd>"} {
		f.rootStatus(system.Status{At: f.now, Zone: "America/Chicago", Scheduled: scheduled})
		if body := page(); !strings.Contains(body, want) {
			t.Errorf("with the last scheduled start on %s, the page lacks %q", scheduled, want)
		}
	}

	// Not a zone, so the installation's stays: "Local" is the reader's own
	// zone, the other is none.
	for _, zone := range []string{"Local", "Mars/Olympus_Mons"} {
		f.rootStatus(system.Status{Zone: zone})
		if body := page(); !strings.Contains(body, "Start time (America/New_York)") || !strings.Contains(body, "<dd>Dec 11, 2026, 2:00:00 AM</dd>") {
			t.Errorf("with the container's zone reported as %q, the page does not show the schedule in America/New_York with the next run at 2:00 AM", zone)
		}
	}
}

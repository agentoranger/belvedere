package system

import (
	"crypto"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/certs"
)

func problem(err error) string {
	if p, ok := err.(Problem); ok {
		return string(p)
	}
	return ""
}

// The file in the repository matches what the defaults generate, so an
// unchanged installation and one whose choices are the defaults run the
// same text.
func TestTheRepositorysCaddyfileIsTheDefaults(t *testing.T) {
	t.Parallel()
	file, err := os.ReadFile("../../deploy/caddy/Caddyfile")
	if err != nil {
		t.Fatal(err)
	}
	if string(file) != Defaults().Web.Caddyfile() {
		t.Errorf("deploy/caddy/Caddyfile is not what the defaults make, which is:\n%s", Defaults().Web.Caddyfile())
	}
	if _, err := Defaults().Clean(); err != nil {
		t.Errorf("the defaults: %v", err)
	}
}

func TestTheChoicesAndWhatTheyMake(t *testing.T) {
	t.Parallel()
	web, err := Web{
		TLS12: true, HTTP3: true, Restrict: true,
		Groups:   []string{"secp256r1", "x25519mlkem768", "secp256r1"},
		Suites:   []string{"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"},
		Compress: nil,
		Names:    []string{" Visitor.Example.com ", "192.0.2.5", "", "visitor.example.com"},
	}.Clean()
	if err != nil {
		t.Fatal(err)
	}
	text := web.Caddyfile()
	for _, want := range []string{
		"\t\tprotocols h1 h2 h3\n",
		"\t\tprotocols tls1.2 tls1.3\n",
		// In list order, whatever the input order.
		"\t\tcurves x25519mlkem768 secp256r1\n",
		"\t\tciphers TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384\n",
		"\t@stranger not host visitor.example.com 192.0.2.5\n\tabort @stranger\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the configuration lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "encode") {
		t.Error("compression that was turned off")
	}
	if text := Defaults().Web.Caddyfile(); strings.Contains(text, "ciphers") || strings.Contains(text, "@stranger") || strings.Contains(text, "tls1.2") {
		t.Errorf("the defaults:\n%s", text)
	}

	base := Defaults().Web
	for want, edit := range map[string]func(*Web){
		"Unknown key exchange group":                   func(w *Web) { w.Groups = []string{"x25519", "sect571r1"} },
		"At least one key exchange group":              func(w *Web) { w.Groups = nil },
		"Unknown cipher suite":                         func(w *Web) { w.Suites = []string{"TLS_RSA_WITH_AES_128_CBC_SHA"} },
		"At least one TLS 1.2 cipher suite":            func(w *Web) { w.TLS12, w.Suites = true, nil },
		"Unknown compression method":                   func(w *Web) { w.Compress = []string{"br"} },
		"At least one hostname or address is required": func(w *Web) { w.Restrict = true },
		"A maximum of 16 hostnames and addresses": func(w *Web) {
			for i := range MaxNames + 1 {
				w.Names = append(w.Names, string(rune('a'+i))+".example")
			}
		},
	} {
		w := base
		edit(&w)
		if _, err := w.Clean(); !strings.Contains(problem(err), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
	// Only valid names can appear in the configuration.
	for _, name := range []string{"a b", "a.example {", "a.example\nabort", "https://a.example", "a.example/x", "*.example.com", "::1", "a_b.example", "{$HOME}", "a.example;"} {
		w := base
		w.Names = []string{name}
		if _, err := w.Clean(); !strings.Contains(problem(err), "Invalid hostname or IPv4 address") {
			t.Errorf("the name %q: %v", name, err)
		}
	}
}

func TestTheSchedule(t *testing.T) {
	t.Parallel()
	zone := time.FixedZone("here", -8*3600)
	// 10 December 2026 is a Thursday.
	at := func(day, hour, minute int) time.Time { return time.Date(2026, 12, day, hour, minute, 0, 0, zone) }
	nightly := Defaults().Updates
	weekend := Updates{Automatic: true, Hour: 23, Days: []string{"sat", "sun"}}
	off := Updates{Hour: 2, Days: []string{"mon"}}
	tests := []struct {
		name    string
		updates Updates
		now     time.Time
		started string
		due     bool
		next    string
	}{
		{"before the hour", nightly, at(10, 1, 59), "2026-12-09", false, "2026-12-10 02:00"},
		{"at the hour", nightly, at(10, 2, 0), "2026-12-09", true, "2026-12-11 02:00"},
		{"later that day, started already", nightly, at(10, 15, 0), "2026-12-10", false, "2026-12-11 02:00"},
		{"later that day, after a missed start", nightly, at(10, 15, 0), "2026-12-09", true, "2026-12-11 02:00"},
		{"a weekday, for the weekend's schedule", weekend, at(10, 23, 30), "", false, "2026-12-12 23:00"},
		{"Saturday night", weekend, at(12, 23, 0), "2026-12-06", true, "2026-12-13 23:00"},
		{"Sunday before the hour", weekend, at(13, 9, 0), "2026-12-12", false, "2026-12-13 23:00"},
		{"turned off", off, at(14, 3, 0), "", false, ""},
	}
	for _, test := range tests {
		if got := test.updates.Due(test.now, test.started); got != test.due {
			t.Errorf("%s: due %v", test.name, got)
		}
		next, ok := test.updates.Next(test.now)
		if got := next.Format("2006-01-02 15:04"); ok != (test.next != "") || ok && got != test.next {
			t.Errorf("%s: next %s %v", test.name, got, ok)
		}
	}
	for want, updates := range map[string]Updates{
		"Unknown day of the week":      {Automatic: true, Days: []string{"someday"}},
		"Invalid start time":           {Automatic: true, Hour: 24, Days: []string{"mon"}},
		"At least one day is required": {Automatic: true, Hour: 2},
		"Unknown random delay":         {Automatic: true, Hour: 2, Delay: 45, Days: []string{"mon"}},
	} {
		if _, err := updates.Clean(); !strings.Contains(problem(err), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
}

func TestTheServicesSide(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	answers := filepath.Join(folder, "answers")
	if err := os.MkdirAll(filepath.Join(folder, "data"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(answers, 0o755); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(filepath.Join(folder, "data"))
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	desk, err := Open(root, answers)
	if err != nil {
		t.Fatal(err)
	}

	// No request yet: the defaults apply, and nothing is pending.
	if request := desk.Request(); request.Serial != 0 || request.Web.TLS12 || !request.Updates.Automatic || desk.Waiting() {
		t.Errorf("before anything: %+v", request)
	}
	if leaf, _ := desk.Served(); leaf != nil || desk.Status().Serial != 0 {
		t.Error("answers before root gave any")
	}
	if notes, err := desk.UpdateNotes(); notes != nil || err != nil {
		t.Errorf("the update's notes before any run: %q, %v", notes, err)
	}

	web := Defaults().Web
	web.TLS12 = true
	if err := desk.SaveWeb(web); err != nil {
		t.Fatal(err)
	}
	if err := desk.SaveUpdates(Updates{Automatic: true, Hour: 4, Days: []string{"sun", "sat"}}); err != nil {
		t.Fatal(err)
	}
	if err := desk.UpdateNow(); err != nil {
		t.Fatal(err)
	}
	request := desk.Request()
	if request.Serial != 3 || request.UpdateNow != 3 || !request.Web.TLS12 || request.Updates.Hour != 4 || strings.Join(request.Updates.Days, " ") != "sat sun" || !desk.Waiting() {
		t.Errorf("after three changes: %+v", request)
	}
	// A rejected choice changes nothing.
	web.Groups = []string{"none"}
	if err := desk.SaveWeb(web); problem(err) == "" || desk.Request().Serial != 3 {
		t.Errorf("a refused choice: %v", err)
	}
	// The file passes the strict parsing that both sides use.
	text, _ := os.ReadFile(filepath.Join(folder, "data", Folder, RequestFile))
	if _, err := ReadRequest(text); err != nil {
		t.Errorf("the file read back: %v\n%s", err, text)
	}
	// The file has no version field while the format is the first one, so
	// a release from before the version field existed can read it.
	if strings.Contains(string(text), "version") {
		t.Errorf("the file names its form:\n%s", text)
	}
	for _, bad := range []string{`{"serial":1,"web":{"groups":["x25519"],"extra":true}}`, `{"serial":1,"shell":"rm"}`, `{"serial":-1}`, `{"version":-1,"serial":1,"web":{"groups":["x25519"]}}`, `{"serial":1,"update_now":2,"web":{"groups":["x25519"]}}`, `{"serial":1,"check":2,"web":{"groups":["x25519"]}}`, `nothing`, `{"serial":1}{"serial":2}`, `{"serial":1}}`} {
		if _, err := ReadRequest([]byte(bad)); err == nil {
			t.Errorf("read as a request: %s", bad)
		}
	}
	// A request from before the delay was configurable keeps the 30 minutes
	// every scheduled run had, and one that sets a delay of 0 has none.
	for updates, want := range map[string]int{`{"automatic":true,"hour":2,"days":["mon"]}`: 30, `{"automatic":true,"hour":2,"delay":0,"days":["mon"]}`: 0} {
		request, err := ReadRequest([]byte(`{"serial":1,"web":{"groups":["x25519"]},"updates":` + updates + `}`))
		if err != nil || request.Updates.Delay != want {
			t.Errorf("%s: a delay of %d, %v", updates, request.Updates.Delay, err)
		}
	}
	// An invalid request is read as the defaults.
	if err := os.WriteFile(filepath.Join(folder, "data", Folder, RequestFile), []byte(`{"serial":9,"web":{"groups":["sect571r1"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if request := desk.Request(); request.Serial != 0 {
		t.Errorf("a file that is not a request: %+v", request)
	}
	// A request in a newer format than this release's is also read as the
	// defaults, but it still holds an Administrator's choices, so no change
	// overwrites it.
	unreadable, _ := os.ReadFile(filepath.Join(folder, "data", Folder, RequestFile))
	newer := `{"version":99,"serial":9,"later":true}` + "\n"
	if err := os.WriteFile(filepath.Join(folder, "data", Folder, RequestFile), []byte(newer), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRequest([]byte(newer)); !errors.Is(err, ErrNewer) {
		t.Errorf("a request of a newer form: %v", err)
	}
	if request := desk.Request(); request.Serial != 0 || !request.Updates.Automatic {
		t.Errorf("a request of a newer form: %+v", request)
	}
	for what, change := range map[string]func() error{
		"update now":     desk.UpdateNow,
		"a look":         desk.CheckNow,
		"the web server": func() error { return desk.SaveWeb(Defaults().Web) },
		"the schedule":   func() error { return desk.SaveUpdates(Defaults().Updates) },
	} {
		if err := change(); !errors.Is(err, ErrNewer) {
			t.Errorf("%s, over a request of a newer form: %v", what, err)
		}
	}
	if text, _ := os.ReadFile(filepath.Join(folder, "data", Folder, RequestFile)); string(text) != newer {
		t.Errorf("a request of a newer form was written over:\n%s", text)
	}
	if err := os.WriteFile(filepath.Join(folder, "data", Folder, RequestFile), unreadable, 0o600); err != nil {
		t.Fatal(err)
	}

	// A certificate offered to root: one file, readable only by the
	// service.
	now := time.Now()
	bundle, err := certs.SelfSigned([]string{"visitor.example.com"}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := desk.Offer(bundle); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{Offered} {
		info, err := os.Stat(filepath.Join(folder, "data", Folder, name))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v", name, err)
		}
	}
	if desk.Request().Serial != 1 {
		t.Errorf("an offer counts as a change: %d", desk.Request().Serial)
	}

	// A signing request is stored with its key, and then deleted.
	key, csr, err := certs.Request([]string{"visitor.example.com"}, "", certs.KeyECDSA)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := desk.Pending(); ok {
		t.Error("a request before one was made")
	}
	if err := desk.SetPending(key, csr); err != nil {
		t.Fatal(err)
	}
	if text, back, ok := desk.Pending(); !ok || string(text) != string(csr) || !key.Public().(interface{ Equal(crypto.PublicKey) bool }).Equal(back.Public()) {
		t.Error("the waiting request read back")
	}
	if err := desk.DropPending(); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := desk.Pending(); ok || desk.DropPending() != nil {
		t.Error("the request after it was dropped")
	}

	// Root's response files.
	certificate, _, _ := bundle.PEM()
	for name, body := range map[string]string{
		StatusFile: `{"serial":1,"at":"2026-12-10T10:00:00Z","caddy":"v2.11.9","problem":"refused"}`,
		ServedFile: string(certificate),
		UpdateFile: "2026-12-10 02:11:40 -0800\nBuilt v0.4.0 in 35 seconds.\n\nv0.4.0 is running.\n",
	} {
		if err := os.WriteFile(filepath.Join(answers, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if status := desk.Status(); status.Serial != 1 || status.Caddy != "v2.11.9" || status.Problem != "refused" || desk.Waiting() {
		t.Errorf("the answer: %+v", status)
	}
	if leaf, chain := desk.Served(); leaf == nil || !leaf.Equal(bundle.Leaf) || len(chain) != 0 {
		t.Error("the served certificate")
	}
	if notes, err := desk.UpdateNotes(); err != nil || len(notes) != 3 || notes[2] != "v0.4.0 is running." {
		t.Errorf("the update's notes: %q, %v", notes, err)
	}
	// A notes file that is a symbolic link out of the folder is not
	// followed and returns no notes; the caller gets a read error.
	outside := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(outside, []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(os.Remove(filepath.Join(answers, UpdateFile)), os.Symlink(outside, filepath.Join(answers, UpdateFile))); err != nil {
		t.Fatal(err)
	}
	if notes, err := desk.UpdateNotes(); err == nil || notes != nil {
		t.Errorf("notes that are a link out of the folder: %q, %v", notes, err)
	}
}

// A run's progress is derived from root's status and the update run's
// output: requested, just started, in progress, ended, or silent without a
// final line.
func TestWhereARunStands(t *testing.T) {
	t.Parallel()
	folder := t.TempDir()
	answers := filepath.Join(folder, "answers")
	if err := os.Mkdir(answers, 0o755); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(folder)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	desk, err := Open(root, answers)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	if p := desk.Progress(now); p.Busy || p.Output != "" {
		t.Errorf("before anything: %+v", p)
	}

	// Requested, until the root job processes the request.
	if err := desk.CheckNow(); err != nil {
		t.Fatal(err)
	}
	if request, p := desk.Request(), desk.Progress(now); request.Check != 1 || request.UpdateNow != 0 || !p.Busy || !p.Starting {
		t.Errorf("a look asked for: %+v", request)
	}
	answer := func(started time.Time) {
		t.Helper()
		text := `{"serial":1,"at":"2026-12-10T12:00:00Z","started":"` + started.Format(time.RFC3339) + `"}`
		if err := os.WriteFile(filepath.Join(answers, StatusFile), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// A run started a moment ago has not written its first line yet.
	answer(now.Add(-3 * time.Second))
	if p := desk.Progress(now); !p.Busy || !p.Starting {
		t.Error("a run that was just started is not under way")
	}
	answer(now.Add(-time.Minute))
	if desk.Progress(now).Busy {
		t.Error("a run that was started a minute ago and wrote nothing is under way")
	}

	output := func(text string, age time.Duration) {
		t.Helper()
		path := filepath.Join(answers, OutputFile)
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, now.Add(-age), now.Add(-age)); err != nil {
			t.Fatal(err)
		}
	}
	output("12:00:01 Fetching the repository\n", time.Second)
	if p := desk.Progress(now); !p.Busy || p.Starting || p.Output != "12:00:01 Fetching the repository" {
		t.Errorf("under way: %+v", p)
	}
	output("12:00:01 Fetching the repository\n12:00:09 Update completed\n", time.Second)
	if p := desk.Progress(now); p.Busy || p.Starting || !strings.Contains(p.Output, "Fetching the repository") {
		t.Errorf("ended: %+v", p)
	}
	// Output longer than the limit is shown by its end, and the run counts
	// as ended.
	long := strings.Repeat("12:00:02 a line of the build\n", MaxFile/20) + "12:00:09 Update failed\n"
	output(long, time.Second)
	if p := desk.Progress(now); p.Busy || len(p.Output) > MaxFile || !strings.HasPrefix(p.Output, "12:00:02 a line") || !strings.HasSuffix(p.Output, "Update failed") {
		t.Errorf("a long run: busy %v, %d bytes", p.Busy, len(p.Output))
	}
	output("12:00:01 Fetching the repository\n", Silence+time.Second)
	if p := desk.Progress(now); p.Busy || p.Output == "" {
		t.Errorf("silent without an end: %+v", p)
	}
	// Requested again: the next run is starting, and the previous run's
	// output is not shown as its own.
	output("12:00:01 Fetching the repository\n12:00:09 Update completed\n", time.Second)
	if err := desk.UpdateNow(); err != nil {
		t.Fatal(err)
	}
	if p := desk.Progress(now); !p.Busy || !p.Starting || p.Output != "" {
		t.Errorf("asked for again: %+v", p)
	}
}

// The update run writes to the files the service reads, and ends its output
// with the words the service recognizes as the end.
func TestTheUpdateRunWritesWhatTheServiceReads(t *testing.T) {
	t.Parallel()
	script, err := os.ReadFile("../../deploy/update/visitor-update")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`exec >>"$state/` + OutputFile + `"`, `kind='Update'`, `kind='Update check'`,
		`say "$kind $([ -n "$failed" ] && echo 'failed' || echo 'completed')"`, `>"$state/` + UpdateFile + `.new"`} {
		if !strings.Contains(string(script), want) {
			t.Errorf("deploy/update/visitor-update lacks %s", want)
		}
	}
	// The four endings of a run, and the two that a release before 0.17
	// wrote (its script is the one that installs this release). A line that
	// only contains such words elsewhere is an ordinary line of the run.
	for line, want := range map[string]bool{
		"12:00:09 Update completed": true, "12:00:09 Update failed": true, "12:00:09 Update check completed": true, "12:00:09 Update check failed": true,
		"12:00:09 the run ended, well": true, "12:00:09 the run ended, failed": true, "12:00:09 Update started (manual)": false,
		"12:00:09 Built v1.2.3 in 40 seconds.": false, "12:00:09 ERROR: Failed step: Starting v1.2.3": false, "vendor/Update completed.go": false, "": false,
	} {
		if Ended(line) != want {
			t.Errorf("Ended(%q) is %v", line, !want)
		}
	}
}

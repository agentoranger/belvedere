package system

import (
	"crypto"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/web"
)

func problem(err error) string {
	if p, ok := err.(web.Problem); ok {
		return string(p)
	}
	return ""
}

// An unchanged installation and one whose choices are the defaults run the
// same text.
func TestRepositoryCaddyfileMatchesDefaults(t *testing.T) {
	t.Parallel()
	file, err := os.ReadFile("../../deploy/caddy/Caddyfile")
	if err != nil {
		t.Fatal(err)
	}
	if string(file) != Defaults().Web.Caddyfile() {
		t.Errorf("deploy/caddy/Caddyfile differs from the Caddyfile generated from the defaults, which is:\n%s", Defaults().Web.Caddyfile())
	}
	if _, err := Defaults().Clean(); err != nil {
		t.Errorf("Clean rejected the defaults: %v", err)
	}
}

// Caddy logs the URL and headers of a failed request to http.log.error, and of
// one whose response was cut off to http.handlers.reverse_proxy, and a search's
// URL can hold a visitor's name: the log must leave both loggers out, whatever
// the choices on the Web server page.
func TestCaddyfileLogsNoFailedRequest(t *testing.T) {
	t.Parallel()
	chosen, err := Web{
		TLS12: true, HTTP3: true, Restrict: true,
		Groups: []string{"x25519"}, Suites: []string{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"},
		Names: []string{"visitor.example.com"},
	}.Clean()
	if err != nil {
		t.Fatal(err)
	}
	for name, web := range map[string]Web{"the defaults": Defaults().Web, "every choice made": chosen} {
		text := web.Caddyfile()
		_, block, found := strings.Cut(text, "\n\tlog {\n")
		block, _, closed := strings.Cut(block, "\n\t}\n")
		if !found || !closed {
			t.Errorf("the Caddyfile generated from %s has no global log block:\n%s", name, text)
			continue
		}
		if !strings.HasSuffix(block, "\n\t\texclude http.log.error http.handlers.reverse_proxy") {
			t.Errorf("the global log block generated from %s does not end with the line that excludes both loggers; the block is:\n%s", name, block)
		}
		// A log directive in a site block would be an access log.
		_, sites, _ := strings.Cut(text, "\n}\n")
		if strings.Contains(sites, "\tlog") {
			t.Errorf("a site block generated from %s holds a log directive, want none:\n%s", name, sites)
		}
	}
}

func TestWebCleanAndCaddyfile(t *testing.T) {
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
			t.Errorf("the generated Caddyfile does not contain %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "encode") {
		t.Error("the generated Caddyfile contains \"encode\" although no compression method is selected")
	}
	if text := Defaults().Web.Caddyfile(); strings.Contains(text, "ciphers") || strings.Contains(text, "@stranger") || strings.Contains(text, "tls1.2") ||
		strings.Contains(text, "timeouts") || !strings.Contains(text, "\thandle {\n\t\tredir https://{host}{uri} permanent\n\t}\n}") ||
		!strings.Contains(text, "handle /.well-known/acme-challenge/* {\n\t\treverse_proxy "+Challenges+"\n\t}") {
		t.Errorf("the Caddyfile generated from the defaults contains \"ciphers\", \"@stranger\", \"tls1.2\" or \"timeouts\", "+
			"or port 80 neither passes challenges on nor redirects the rest:\n%s", text)
	}
	// Each timeout is written by itself, and port 80 off leaves no site for it.
	for want, w := range map[string]Web{
		"timeouts {\n\t\t\tread_header 10s\n\t\t}": {HeaderTimeout: 10},
		"timeouts {\n\t\t\tidle 30s\n\t\t}":        {IdleTimeout: 30},
		"# A choice: nothing listens on port 80.":  {HTTP: HTTPOff},
	} {
		if text := w.Caddyfile(); !strings.Contains(text, want) || w.HTTP == HTTPOff && strings.Contains(text, "http://") {
			t.Errorf("the Caddyfile generated from %+v does not contain %q, or has a site on port 80 that is off:\n%s", w, want, text)
		}
	}

	base := Defaults().Web
	for want, edit := range map[string]func(*Web){
		"Unknown key exchange group":                   func(w *Web) { w.Groups = []string{"x25519", "sect571r1"} },
		"At least one key exchange group":              func(w *Web) { w.Groups = nil },
		"Unknown cipher suite":                         func(w *Web) { w.Suites = []string{"TLS_RSA_WITH_AES_128_CBC_SHA"} },
		"At least one TLS 1.2 cipher suite":            func(w *Web) { w.TLS12, w.Suites = true, nil },
		"Unknown compression method":                   func(w *Web) { w.Compress = []string{"br"} },
		"At least one hostname or address is required": func(w *Web) { w.Restrict = true },
		"a maximum of 16 hostnames and addresses": func(w *Web) {
			for i := range maxNames + 1 {
				w.Names = append(w.Names, string(rune('a'+i))+".example")
			}
		},
	} {
		w := base
		edit(&w)
		if _, err := w.Clean(); !strings.Contains(problem(err), want) {
			t.Errorf("Web.Clean: want a problem containing \"%s\", got %v", want, err)
		}
	}
	// Exactly maxNames names are still accepted.
	most := base
	for i := range maxNames {
		most.Names = append(most.Names, string(rune('a'+i))+".example")
	}
	if cleaned, err := most.Clean(); err != nil || len(cleaned.Names) != maxNames {
		t.Errorf("Web.Clean with %d names: %d names and the error %v; want all %d names and no error", maxNames, len(cleaned.Names), err, maxNames)
	}
	// An IPv6 address is kept in one form, with or without a URL's brackets,
	// and an IPv4-mapped one as the IPv4 address.
	six := base
	six.Names = []string{"[2001:DB8:0:0::5]", "2001:db8::5", "::1", "::ffff:192.0.2.5", "192.0.2.5", "visitor.example.com", "[2001:db8:0::5]"}
	if cleaned, err := six.Clean(); err != nil || !slices.Equal(cleaned.Names, []string{"2001:db8::5", "::1", "192.0.2.5", "visitor.example.com"}) {
		t.Errorf("Web.Clean with IPv6 addresses: %q, %v", cleaned.Names, err)
	}
	// Only valid names can appear in the configuration. An IPv6 address
	// is one without a zone, a port or a prefix length.
	for _, name := range []string{"a b", "a.example {", "a.example\nabort", "https://a.example", "a.example/x", "*.example.com", "fe80::1%eth0", "[2001:db8::5]:443", "2001:db8::5/64", "[a.example]", "a_b.example", "{$HOME}", "a.example;"} {
		w := base
		w.Names = []string{name}
		if _, err := w.Clean(); !strings.Contains(problem(err), "invalid hostname or IP address") {
			t.Errorf("Web.Clean with the name %q: error %v, want the problem \"invalid hostname or IP address\"", name, err)
		}
	}
}

func TestUpdateScheduleDueNextAndClean(t *testing.T) {
	t.Parallel()
	zone := time.FixedZone("here", -8*3600)
	// 10 December 2026 is a Thursday.
	at := func(day, hour, minute int) time.Time { return time.Date(2026, 12, day, hour, minute, 0, 0, zone) }
	nightly := Defaults().Updates
	weekend := Updates{Automatic: true, Hour: 23, Days: []string{"sat", "sun"}}
	off := Updates{Hour: 2, Days: []string{"mon"}}
	afternoon, weekly := nightly, Updates{Automatic: true, Hour: 23, Days: []string{"thu"}}
	afternoon.Hour = 14
	tests := []struct {
		name    string
		updates Updates
		now     time.Time
		started string
		due     bool
		next    string
	}{
		{"nightly schedule, before the start time", nightly, at(10, 1, 59), "2026-12-09", false, "2026-12-10 02:00"},
		{"nightly schedule, at the start time", nightly, at(10, 2, 0), "2026-12-09", true, "2026-12-10 02:01"},
		{"nightly schedule, later that day, already started", nightly, at(10, 15, 0), "2026-12-10", false, "2026-12-11 02:00"},
		{"nightly schedule, later that day, after a missed start", nightly, at(10, 15, 0), "2026-12-09", true, "2026-12-10 15:01"},
		{"nightly schedule turned on later that day", nightly, at(10, 10, 30), "", true, "2026-12-10 10:31"},
		{"start time moved later on a day already started", afternoon, at(10, 10, 0), "2026-12-10", false, "2026-12-11 14:00"},
		{"start time moved later on the only day, already started", weekly, at(10, 10, 0), "2026-12-10", false, "2026-12-17 23:00"},
		{"weekend schedule, on a weekday", weekend, at(10, 23, 30), "", false, "2026-12-12 23:00"},
		{"weekend schedule, Saturday at the start time", weekend, at(12, 23, 0), "2026-12-06", true, "2026-12-12 23:01"},
		{"weekend schedule, Sunday before the start time", weekend, at(13, 9, 0), "2026-12-12", false, "2026-12-13 23:00"},
		{"automatic updates off", off, at(14, 3, 0), "", false, ""},
	}
	for _, test := range tests {
		if got := test.updates.Due(test.now, test.started); got != test.due {
			t.Errorf("%s: Due returned %v, want %v", test.name, got, test.due)
		}
		next, ok := test.updates.Next(test.now, test.started)
		if got := next.Format("2006-01-02 15:04"); ok != (test.next != "") || ok && got != test.next {
			t.Errorf("%s: Next returned %s, ok %v; want %q with ok true, or ok false where no next run is expected", test.name, got, ok, test.next)
		}
	}
	for want, updates := range map[string]Updates{
		"Unknown day of the week":      {Automatic: true, Days: []string{"someday"}},
		"Invalid start time":           {Automatic: true, Hour: 24, Days: []string{"mon"}},
		"At least one day is required": {Automatic: true, Hour: 2},
		"Unknown random delay":         {Automatic: true, Hour: 2, Delay: 45, Days: []string{"mon"}},
	} {
		if _, err := updates.Clean(); !strings.Contains(problem(err), want) {
			t.Errorf("Updates.Clean: want a problem containing \"%s\", got %v", want, err)
		}
	}
	// The start time is an hour of the day, from 0 to 23.
	for hour, want := range map[int]bool{-1: false, 0: true, 23: true, 24: false} {
		_, err := Updates{Automatic: true, Hour: hour, Days: []string{"mon"}}.Clean()
		if (err == nil) != want || err != nil && !strings.Contains(problem(err), "Invalid start time") {
			t.Errorf("Updates.Clean with the hour %d: error %v; want no error for an hour from 0 to 23, and the problem \"Invalid start time\" for any other", hour, err)
		}
	}
}

// Where the clocks go forward at the start time, that night has no such hour,
// and the run starts with the hour after it. The page names that start, also in
// the last hour before it.
func TestUpdateScheduleOnANightThatSkipsTheStartTime(t *testing.T) {
	t.Parallel()
	const minute = "2006-01-02 15:04"
	for _, tt := range []struct {
		zone, days string
		hour       int
		now, next  string
	}{
		{"America/New_York", "mon tue wed thu fri sat sun", 2, "2027-03-13 12:00", "2027-03-14 03:00"},
		{"America/New_York", "mon tue wed thu fri sat sun", 2, "2027-03-14 01:30", "2027-03-14 03:00"},
		{"America/New_York", "mon tue wed thu fri sat sun", 2, "2027-03-14 12:00", "2027-03-15 02:00"},
		// The day begins at 1:00, and is the only one of the schedule.
		{"America/Santiago", "sun", 0, "2027-09-04 12:00", "2027-09-05 01:00"},
		// The clocks go forward by half an hour.
		{"Australia/Lord_Howe", "sun", 2, "2027-10-02 12:00", "2027-10-03 02:30"},
		// The hour is the last of the only day, which ends without it.
		{"America/Nuuk", "sat", 23, "2027-03-21 12:00", "2027-04-03 23:00"},
		// The clocks stay, but the hours begin a quarter after those of UTC.
		{"Asia/Kathmandu", "sun", 2, "2027-03-13 12:00", "2027-03-14 02:00"},
	} {
		zone, err := time.LoadLocation(tt.zone)
		if err != nil {
			t.Fatal(err)
		}
		now, err := time.ParseInLocation(minute, tt.now, zone)
		if err != nil {
			t.Fatal(err)
		}
		updates := Updates{Automatic: true, Hour: tt.hour, Days: strings.Fields(tt.days)}
		// Started today, if its hour has passed.
		if next, ok := updates.Next(now, updates.Unstarted(now)); !ok || next.Format(minute) != tt.next || !updates.Due(next, "") {
			t.Errorf("%s at %s, a schedule for %d:00 on %s: Next returned %s, ok %v; want %s, at which a run is due", tt.zone, tt.now, tt.hour, tt.days, next.Format(minute), ok, tt.next)
		}
	}
}

func TestDeskWritesRequestsAndReadsRootResponses(t *testing.T) {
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
	desk, err := Open(root, answers, "")
	if err != nil {
		t.Fatal(err)
	}
	earlier(t, answers)

	// No request yet: the defaults apply, and nothing is pending.
	if request := desk.Request(); request.Serial != 0 || request.Web.TLS12 || !request.Updates.Automatic || desk.Look().Waiting() {
		t.Errorf("the request before any change: %+v; want serial 0, the defaults and no request waiting", request)
	}
	if leaf, _ := desk.Served(); leaf != nil || desk.Status().Serial != 0 {
		t.Error("Served returned a certificate, or Status a serial other than 0, before root wrote a response")
	}
	if outcome, err := desk.Outcome(); !reflect.DeepEqual(outcome, Outcome{}) || err != nil {
		t.Errorf("Outcome before any update run: %+v, error %v; want the zero value and no error", outcome, err)
	}

	web := Defaults().Web.Earlier()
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
	if request.Serial != 3 || request.UpdateNow != 3 || !request.Web.TLS12 || request.Updates.Hour != 4 || strings.Join(request.Updates.Days, " ") != "sat sun" || !desk.Look().Waiting() {
		t.Errorf("the request after SaveWeb, SaveUpdates and UpdateNow: %+v; want serial 3, UpdateNow 3, TLS 1.2 on, hour 4, the days \"sat sun\" and a request waiting", request)
	}
	// A rejected choice changes nothing.
	web.Groups = []string{"none"}
	if err := desk.SaveWeb(web); problem(err) == "" || desk.Request().Serial != 3 {
		t.Errorf("SaveWeb with an unknown key exchange group: error %v; want a Problem, and the serial still 3", err)
	}
	// The file passes the strict parsing that both sides use.
	text, _ := os.ReadFile(filepath.Join(folder, "data", Folder, RequestFile))
	if _, err := ReadRequest(text); err != nil {
		t.Errorf("ReadRequest rejected the request file that the service wrote: %v\n%s", err, text)
	}
	// The file has no version field while the format is the first one, so
	// a release from before the version field existed can read it.
	if strings.Contains(string(text), "version") {
		t.Errorf("the request file contains \"version\", want no version field:\n%s", text)
	}
	for _, bad := range []string{`{"serial":1,"web":{"groups":["x25519"],"extra":true}}`, `{"serial":1,"shell":"rm"}`, `{"serial":-1}`, `{"version":-1,"serial":1,"web":{"groups":["x25519"]}}`, `{"serial":1,"update_now":2,"web":{"groups":["x25519"]}}`, `{"serial":1,"check":2,"web":{"groups":["x25519"]}}`, `nothing`, `{"serial":1}{"serial":2}`, `{"serial":1}}`,
		`{"serial":-1,"web":{"groups":["x25519"]}}`, `{"serial":1,"update_now":-1,"web":{"groups":["x25519"]}}`, `{"serial":1,"check":-1,"web":{"groups":["x25519"]}}`} {
		if _, err := ReadRequest([]byte(bad)); err == nil {
			t.Errorf("ReadRequest accepted the invalid request %s", bad)
		}
	}
	// The same request with its serial numbers in order is accepted, so each
	// request above is rejected for its numbers and not for its other fields.
	if _, err := ReadRequest([]byte(`{"serial":1,"update_now":1,"check":1,"web":{"groups":["x25519"]}}`)); err != nil {
		t.Errorf("ReadRequest rejected a request with the serial 1 and an update run and a check requested at 1: %v", err)
	}
	// Clean itself rejects a format this release does not know, for a caller
	// that did not read the request with ReadRequest.
	later := Defaults()
	later.Version = Format + 1
	if _, err := later.Clean(); problem(err) == "" {
		t.Errorf("Request.Clean of the defaults with the format version %d: error %v, want a Problem", later.Version, err)
	}
	// A request that names no delay gets the default of 30 minutes, and one
	// that sets a delay of 0 has none.
	for updates, want := range map[string]int{`{"automatic":true,"hour":2,"days":["mon"]}`: 30, `{"automatic":true,"hour":2,"delay":0,"days":["mon"]}`: 0} {
		request, err := ReadRequest([]byte(`{"serial":1,"web":{"groups":["x25519"]},"updates":` + updates + `}`))
		if err != nil || request.Updates.Delay != want {
			t.Errorf("ReadRequest with the updates %s: delay %d, error %v; want delay %d and no error", updates, request.Updates.Delay, err, want)
		}
	}
	// An invalid request is read as the defaults.
	if err := os.WriteFile(filepath.Join(folder, "data", Folder, RequestFile), []byte(`{"serial":9,"web":{"groups":["sect571r1"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if request := desk.Request(); request.Serial != 0 {
		t.Errorf("Request with an invalid request file: %+v, want the defaults with serial 0", request)
	}
	// A request in a newer format is read as the defaults, but no change
	// overwrites the Administrator's choices it holds.
	unreadable, _ := os.ReadFile(filepath.Join(folder, "data", Folder, RequestFile))
	newer := `{"version":99,"serial":9,"later":true}` + "\n"
	if err := os.WriteFile(filepath.Join(folder, "data", Folder, RequestFile), []byte(newer), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadRequest([]byte(newer)); !errors.Is(err, ErrNewer) {
		t.Errorf("ReadRequest of a request in a newer format: error %v, want ErrNewer", err)
	}
	if request := desk.Request(); request.Serial != 0 || !request.Updates.Automatic {
		t.Errorf("Request with a request file in a newer format: %+v, want the defaults with serial 0", request)
	}
	for what, change := range map[string]func() error{
		"UpdateNow":   desk.UpdateNow,
		"CheckNow":    desk.CheckNow,
		"VerifyNow":   desk.VerifyNow,
		"RefreshNow":  desk.RefreshNow,
		"SaveWeb":     func() error { return desk.SaveWeb(Defaults().Web) },
		"SaveUpdates": func() error { return desk.SaveUpdates(Defaults().Updates) },
	} {
		if err := change(); !errors.Is(err, ErrNewer) {
			t.Errorf("%s with a request file in a newer format: error %v, want ErrNewer", what, err)
		}
	}
	if text, _ := os.ReadFile(filepath.Join(folder, "data", Folder, RequestFile)); string(text) != newer {
		t.Errorf("the request file in a newer format was overwritten:\n%s", text)
	}
	if err := os.WriteFile(filepath.Join(folder, "data", Folder, RequestFile), unreadable, 0o600); err != nil {
		t.Fatal(err)
	}

	// A certificate offered to root: one file, readable only by the
	// service.
	now := time.Now()
	bundle, err := certs.SelfSigned([]string{"visitor.example.com"}, "", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := desk.Offer(bundle); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{Offered} {
		info, err := os.Stat(filepath.Join(folder, "data", Folder, name))
		if err != nil {
			t.Errorf("the offered certificate's file %s: os.Stat error %v; want a file with mode 600", name, err)
		} else if info.Mode().Perm() != 0o600 {
			t.Errorf("the offered certificate's file %s: mode %o, want 600", name, info.Mode().Perm())
		}
	}
	if desk.Request().Serial != 1 {
		t.Errorf("the request's serial after a certificate was offered: %d, want 1", desk.Request().Serial)
	}
	// The file names the request that announces it, in a line that a reader
	// of PEM skips.
	offer, _ := os.ReadFile(filepath.Join(folder, "data", Folder, Offered))
	if read, err := certs.Handed(offer, now); Announced(offer) != 1 || err != nil || !read.Leaf.Equal(bundle.Leaf) {
		t.Errorf("the offered certificate's file names request %d and is read with error %v; want request 1 and the offered certificate", Announced(offer), err)
	}
	for text, want := range map[string]int64{
		"": 0, "request 7": 7, "request 7\nrest": 7, "request 12\n-----BEGIN CERTIFICATE-----\n": 12,
		"-----BEGIN CERTIFICATE-----\n": 0, "request \n": 0, "request -3\n": 0, "request 7 \n": 0, "Request 7\n": 0, " request 7\n": 0,
		"7\n": 0, "request +7\n": 0, "request 99999999999999999999\n": 0, "request 9223372036854775807\n": 9223372036854775807,
	} {
		if got := Announced([]byte(text)); got != want {
			t.Errorf("Announced(%q) = %d, want %d", text, got, want)
		}
	}

	// A signing request is stored with its key, and then deleted.
	key, csr, err := certs.Request([]string{"visitor.example.com"}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := desk.Pending(); ok {
		t.Error("Pending returned a signing request before one was stored")
	}
	if err := desk.SetPending(key, csr); err != nil {
		t.Fatal(err)
	}
	if text, back, ok := desk.Pending(); !ok || string(text) != string(csr) || !key.Public().(interface{ Equal(crypto.PublicKey) bool }).Equal(back.Public()) {
		t.Error("Pending did not return the stored signing request and its key")
	}
	if err := desk.DropPending(); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := desk.Pending(); ok || desk.DropPending() != nil {
		t.Error("after DropPending, Pending still returned a signing request, or a second DropPending returned an error")
	}
	// It is settled only once its certificate is in force for good. The
	// certificate offered above has the request's key here.
	if err := desk.SetPending(bundle.Key, csr); err != nil {
		t.Fatal(err)
	}
	issued, _, _ := bundle.PEM()
	other, err := certs.SelfSigned([]string{"other.example.com"}, "", now)
	if err != nil {
		t.Fatal(err)
	}
	replaced, _, _ := other.PEM()
	for _, step := range []struct {
		when, status string
		served       []byte
		settled      bool
	}{
		{"nothing is served yet", "", nil, false},
		{"root has not answered", `{"serial":0}`, issued, false},
		{"the change waits for a confirmation", `{"serial":1,"web":{"pending":{"serial":1}}}`, issued, false},
		{"the change could not be undone yet", `{"serial":1,"problem":"The previous settings are not restored yet."}`, issued, false},
		{"another certificate is served", `{"serial":1}`, replaced, false},
		{"its certificate is in force", `{"serial":1}`, issued, true},
	} {
		if step.served != nil {
			if err := errors.Join(os.WriteFile(filepath.Join(answers, StatusFile), []byte(step.status), 0o644),
				os.WriteFile(filepath.Join(answers, ServedFile), step.served, 0o644)); err != nil {
				t.Fatal(err)
			}
		}
		if err := desk.Settle(); err != nil {
			t.Errorf("Settle while %s: %v", step.when, err)
		}
		if _, _, waits := desk.Pending(); waits == step.settled {
			t.Errorf("Settle while %s: the signing request still waits: %v, want %v", step.when, waits, !step.settled)
		}
	}
	// A signing request that cannot be deleted is reported. Here the name of
	// its key belongs to a folder that is not empty.
	blocked := filepath.Join(folder, "data", Folder, pendingKey)
	if err := os.MkdirAll(filepath.Join(blocked, "kept"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := desk.DropPending(); err == nil {
		t.Error("DropPending returned no error although the key's name belongs to a folder that is not empty")
	}
	if err := os.RemoveAll(blocked); err != nil {
		t.Fatal(err)
	}

	// Root's response files.
	certificate, _, _ := bundle.PEM()
	for name, body := range map[string]string{
		StatusFile: `{"serial":1,"at":"2026-12-10T10:00:00Z","web":{"capabilities":{"caddy":"v2.11.9"}},"problem":"refused"}`,
		ServedFile: string(certificate),
		UpdateFile: "2026-12-10 02:11:40 -0800\nBuilt v0.4.0 in 35 seconds.\n\nv0.4.0 is running.\n",
	} {
		if err := os.WriteFile(filepath.Join(answers, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if status := desk.Status(); status.Serial != 1 || status.Web.Capabilities.Caddy != "v2.11.9" || status.Problem != "refused" || desk.Look().Waiting() {
		t.Errorf("Status after root wrote its response: %+v; want serial 1, Caddy v2.11.9, the problem \"refused\" and no request waiting", status)
	}
	if leaf, chain := desk.Served(); leaf == nil || !leaf.Equal(bundle.Leaf) || len(chain) != 0 {
		t.Error("Served did not return the certificate in root's file with an empty chain")
	}
	at := time.Date(2026, 12, 10, 10, 11, 40, 0, time.UTC)
	if outcome, err := desk.Outcome(); err != nil || !outcome.Ended.Equal(at) || !slices.Equal(outcome.Notes, []string{"Built v0.4.0 in 35 seconds.", "v0.4.0 is running."}) || outcome.Failed {
		t.Errorf("Outcome: %+v, error %v; want the run ended at %v, its two notes and no alert", outcome, err, at)
	}
	// What a run that failed leaves, and what a file without a time holds: a
	// first line that is no time is a note like the others.
	for text, want := range map[string]Outcome{
		"2026-12-10 02:11:40 -0800\nFailed step: Building.\nupdate_failed\n": {Ended: at, Notes: []string{"Failed step: Building."}, Failed: true},
		"v0.4.0 is running.\n": {Notes: []string{"v0.4.0 is running."}},
		"update_failed\n":      {Failed: true},
		"The update_failed alert is raised by a line of its own.\n": {Notes: []string{"The update_failed alert is raised by a line of its own."}},
	} {
		if err := os.WriteFile(filepath.Join(answers, UpdateFile), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		got, err := desk.Outcome()
		if same := got.Ended.Equal(want.Ended); err != nil || !same || !slices.Equal(got.Notes, want.Notes) || got.Failed != want.Failed {
			t.Errorf("Outcome for the file %q: %+v, error %v; want %+v", text, got, err, want)
		}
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
	if outcome, err := desk.Outcome(); err == nil || !reflect.DeepEqual(outcome, Outcome{Failed: true}) {
		t.Errorf("Outcome for a symbolic link that leads out of the folder: %+v, error %v; want the zero value and an error", outcome, err)
	}
}

// A request that cannot be read this time is kept: the defaults and one
// change, saved in its place, would undo every saved choice. A damaged one
// is replaced, as nothing else can be done with it.
func TestDeskKeepsARequestItCannotRead(t *testing.T) {
	t.Parallel()
	desk := openDesk(t)
	file := filepath.Join(desk.root.Name(), Folder, RequestFile)
	outside := filepath.Join(t.TempDir(), "elsewhere")
	if err := errors.Join(os.WriteFile(outside, []byte("{}"), 0o600), os.Symlink(outside, file)); err != nil {
		t.Fatal(err)
	}
	if err := desk.UpdateNow(); err == nil {
		t.Error("UpdateNow over a request that cannot be read: no error, want the read's")
	}
	if target, err := os.Readlink(file); err != nil || target != outside {
		t.Errorf("the request that could not be read was replaced: link to %q, error %v", target, err)
	}
	if err := errors.Join(os.Remove(file), os.WriteFile(file, []byte("{"), 0o600)); err != nil {
		t.Fatal(err)
	}
	if err := desk.UpdateNow(); err != nil || desk.Request().UpdateNow != 1 {
		t.Errorf("UpdateNow over a damaged request: error %v, request %+v; want it replaced by the defaults and the change", err, desk.Request())
	}
}

// With the request file gone or damaged, the next request starts from the
// defaults, whatever it asks for. It brings back no choice that is in force:
// root may have removed the file to get rid of one that locked everyone out.
func TestRequestAfterALostOneStartsFromTheDefaults(t *testing.T) {
	t.Parallel()
	active := Defaults().Web.RequireFIPS()
	active.Restrict, active.Names, active.TLS12 = true, []string{"visitor.example.com"}, true
	report, err := json.Marshal(Status{Web: WebState{Active: &active}})
	if err != nil {
		t.Fatal(err)
	}
	for what, left := range map[string]string{"gone": "", "damaged": "{"} {
		desk := openDesk(t)
		if err := os.WriteFile(filepath.Join(desk.answers, StatusFile), report, 0o644); err != nil {
			t.Fatal(err)
		}
		if left != "" {
			if err := desk.write(RequestFile, []byte(left)); err != nil {
				t.Fatal(err)
			}
		}
		if err := desk.CheckNow(); err != nil {
			t.Fatal(err)
		}
		if got, want := desk.Request().Web, Defaults().Web; got.Caddyfile() != want.Caddyfile() || got.FIPS != want.FIPS {
			t.Errorf("after a check for updates over a request that is %s: %+v, want %+v", what, got, want)
		}
	}
}

// A certificate whose request could not be written is not left for the next
// request of another kind, which would bear the serial it names.
func TestOfferWithoutItsRequestIsRemoved(t *testing.T) {
	t.Parallel()
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	desk, err := Open(root, t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	// A folder of that name takes no file.
	if err := root.MkdirAll(filepath.Join(Folder, RequestFile), 0o700); err != nil {
		t.Fatal(err)
	}
	bundle, err := certs.SelfSigned([]string{"visitor.example.com"}, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := desk.Offer(bundle); err == nil {
		t.Error("an offer whose request cannot be written returned no error")
	}
	if _, err := root.Stat(filepath.Join(Folder, Offered)); err == nil {
		t.Error("the offered certificate is still there without its request")
	}
}

func TestProgressReportsUpdateRunState(t *testing.T) {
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
	desk, err := Open(root, answers, "")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	if p := desk.Progress(desk.Look(), now); p.Busy || p.Output != "" {
		t.Errorf("Progress before any request: %+v; want not busy and no output", p)
	}

	// Requested, until the root job processes the request.
	if err := desk.CheckNow(); err != nil {
		t.Fatal(err)
	}
	if request, p := desk.Request(), desk.Progress(desk.Look(), now); request.Check != 1 || request.UpdateNow != 0 || !p.Busy || !p.Starting {
		t.Errorf("after CheckNow: request %+v, progress %+v; want Check 1 and UpdateNow 0, and Progress busy and starting", request, p)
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
	if p := desk.Progress(desk.Look(), now); !p.Busy || !p.Starting {
		t.Error("a run that started 3 seconds ago is not reported as busy and starting")
	}
	// A run has ten seconds to write its first line.
	answer(now.Add(-9 * time.Second))
	if p := desk.Progress(desk.Look(), now); !p.Busy || !p.Starting {
		t.Errorf("Progress of a run that started 9 seconds ago and wrote no output: %+v; want busy and starting", p)
	}
	answer(now.Add(-10 * time.Second))
	if p := desk.Progress(desk.Look(), now); p.Busy || p.Starting {
		t.Errorf("Progress of a run that started 10 seconds ago and wrote no output: %+v; want neither busy nor starting", p)
	}
	answer(now.Add(-time.Minute))
	if desk.Progress(desk.Look(), now).Busy {
		t.Error("a run that started a minute ago and wrote no output is reported as busy")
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
	if p := desk.Progress(desk.Look(), now); !p.Busy || p.Starting || p.Output != "12:00:01 Fetching the repository" {
		t.Errorf("Progress of a run that wrote one line a second ago: %+v; want busy, not starting, and that line as the output", p)
	}
	output("12:00:01 Fetching the repository\n12:00:09 Update completed\n", time.Second)
	if p := desk.Progress(desk.Look(), now); p.Busy || p.Starting || !strings.Contains(p.Output, "Fetching the repository") {
		t.Errorf("Progress of a run whose output ends with \"Update completed\": %+v; want not busy, not starting, and the run's output", p)
	}
	// Output longer than the limit is shown by its end, and the run counts
	// as ended.
	long := strings.Repeat("12:00:02 a line of the build\n", MaxFile/20) + "12:00:09 Update failed\n"
	output(long, time.Second)
	if p := desk.Progress(desk.Look(), now); p.Busy || len(p.Output) > MaxFile || !strings.HasPrefix(p.Output, "12:00:02 a line") || !strings.HasSuffix(p.Output, "Update failed") {
		t.Errorf("Progress of a run with more output than MaxFile: busy %v, output of %d bytes; want not busy, and the end of the output within MaxFile bytes, starting at a line", p.Busy, len(p.Output))
	}
	output("12:00:01 Fetching the repository\n", Silence+time.Second)
	if p := desk.Progress(desk.Look(), now); p.Busy || p.Output == "" {
		t.Errorf("Progress of a run that wrote nothing for longer than Silence and has no final line: %+v; want not busy, with its output", p)
	}
	// Output of exactly MaxFile bytes is shown whole, from its first line.
	const first, last = "12:00:01 Fetching the repository\n", "\n12:00:09 Update completed\n"
	output(first+strings.Repeat("x", MaxFile-len(first)-len(last))+last, time.Second)
	if p := desk.Progress(desk.Look(), now); p.Busy || len(p.Output) != MaxFile-1 || !strings.HasPrefix(p.Output, first) {
		t.Errorf("Progress of a run with exactly MaxFile bytes of output: busy %v, output of %d bytes; want not busy, and all of the output but its last line break, starting at its first line", p.Busy, len(p.Output))
	}
	// A run that started before its output was last written counts as
	// running until that is Silence ago.
	answer(now.Add(-Silence - time.Minute))
	output("12:00:01 Fetching the repository\n", Silence-time.Second)
	if p := desk.Progress(desk.Look(), now); !p.Busy || p.Starting || p.Output == "" {
		t.Errorf("Progress of a run that last wrote a second less than Silence ago and has no final line: %+v; want busy, not starting, with its output", p)
	}
	output("12:00:01 Fetching the repository\n", Silence)
	if p := desk.Progress(desk.Look(), now); p.Busy || p.Output == "" {
		t.Errorf("Progress of a run that last wrote exactly Silence ago and has no final line: %+v; want not busy, with its output", p)
	}
	answer(now.Add(-time.Minute))
	// Requested again: the next run is starting, and the previous run's
	// output is not shown as its own.
	output("12:00:01 Fetching the repository\n12:00:09 Update completed\n", time.Second)
	if err := desk.UpdateNow(); err != nil {
		t.Fatal(err)
	}
	if p := desk.Progress(desk.Look(), now); !p.Busy || !p.Starting || p.Output != "" {
		t.Errorf("Progress after UpdateNow, with the output of the previous run still in the file: %+v; want busy, starting and no output", p)
	}
}

// The update run writes to the files the service reads, and ends its output
// with the words the service recognizes as the end.
func TestUpdateScriptUsesServiceFileNamesAndEndLines(t *testing.T) {
	t.Parallel()
	script, err := os.ReadFile("../../deploy/update/visitor-update")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`exec >>"$state/` + OutputFile + `"`, `kind='Update'`, `kind='Update check'`,
		`say "$kind $([ -n "$failed" ] && echo 'failed' || echo 'completed')"`, `>"$state/` + UpdateFile + `.new"`,
		// The outcome's lines, as Outcome reads them: date's format is the
		// layout outcomeTime in the words of strftime.
		`date '+` + strings.NewReplacer("2006", "%Y", "01", "%m", "02", "%d", "15", "%H", "04", "%M", "05", "%S", "-0700", "%z").Replace(outcomeTime) + `'`,
		`echo ` + outcomeFailed + `;`,
		// The lists for the page's components.
		"\n    list=$state/" + ServiceFile + "\n", "\n    list=$state/" + CaddyFile + "\n", `mv -f "$state/packages.new" "$state/` + PackagesFile + `"`, "\n  packages || true\n",
		"\n[ ! -e \"$scratch/available\" ] || say 'Select Update now to install it.'\n"} {
		if !strings.Contains(string(script), want) {
			t.Errorf("deploy/update/visitor-update does not contain %s", want)
		}
	}
	// A line the script words itself fits an 80-column console behind its
	// timestamp. One with a variable can take more lines.
	for _, said := range regexp.MustCompile(`(?m)\b(?:say|note) (?:'([^'$]*)'|"([^"$]*)")$`).FindAllStringSubmatch(string(script), -1) {
		if line := said[1] + said[2]; len(line) > 60 {
			t.Errorf("deploy/update/visitor-update writes a line of %d characters, more than 60: %s", len(line), line)
		}
	}
	// The four endings of a run. A line that only contains such words
	// elsewhere is an ordinary line of the run.
	for line, want := range map[string]bool{
		"12:00:09 Update completed": true, "12:00:09 Update failed": true, "12:00:09 Update check completed": true, "12:00:09 Update check failed": true,
		"12:00:09 Update started (manual)": false, "12:00:09 Built v1.2.3 in 40 seconds.": false,
		"12:00:09 ERROR: Failed step: Starting v1.2.3": false, "vendor/Update completed.go": false, "": false,
	} {
		if ended(line) != want {
			t.Errorf("ended(%q) returned %v", line, !want)
		}
	}
}

// The build shares the container's two processors with the service and
// Caddy, which serve the lobby meanwhile. At the default priority it doubled
// the 99th percentile of a light request's time in the lab; at the lowest it
// takes no longer while they are idle.
func TestUpdateScriptBuildsAtLowestPriority(t *testing.T) {
	t.Parallel()
	script, err := os.ReadFile("../../deploy/update/visitor-update")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(script), "exec nice -n 19 env -i ") {
		t.Error("deploy/update/visitor-update does not start the build with nice -n 19")
	}
}

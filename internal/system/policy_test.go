package system

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/agentoranger/belvedere/internal/web"
)

// validated is a web server built with a validated module, and stock the
// one Alpine ships, which accepts only one of the three hybrids.
var (
	validated = Capabilities{Caddy: "v2.11.9", Go: "go1.27.5", Module: "v1.26.0-cd900eea",
		Groups: Values(Groups), Suites: Values(Suites)}
	stock = Capabilities{Caddy: "v2.11.9", Go: "go1.27.4",
		Groups: []string{"x25519mlkem768", "x25519", "secp256r1", "secp384r1", "secp521r1"}, Suites: Values(Suites)}
)

func leafWith(t *testing.T, key any) *x509.Certificate {
	t.Helper()
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		return &x509.Certificate{PublicKey: &k.PublicKey}
	case *rsa.PrivateKey:
		return &x509.Certificate{PublicKey: &k.PublicKey}
	}
	t.Fatalf("no key of type %T", key)
	return nil
}

// On a web server that can do both, each combination resolves to the policy
// in the design's table, or is refused with the reason.
func TestSixCombinationsOfFIPSAndPostQuantum(t *testing.T) {
	t.Parallel()
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := leafWith(t, p256)
	for _, c := range []struct {
		fips, pqc string
		groups    []string
		tls12     bool
		want      string // the groups in force, or the refusal
	}{
		{"", PQCOff, []string{"x25519", "secp256r1"}, true, "x25519 secp256r1"},
		{"", PQCPrefer, []string{"x25519mlkem768", "x25519"}, true, "x25519mlkem768 x25519"},
		{"", PQCRequire, []string{"x25519mlkem768", "secp384r1mlkem1024"}, false, "x25519mlkem768 secp384r1mlkem1024"},
		{FIPSRequired, PQCOff, []string{"secp256r1", "secp384r1"}, true, "secp256r1 secp384r1"},
		{FIPSRequired, PQCPrefer, []string{"secp256r1mlkem768", "secp256r1"}, false, "secp256r1mlkem768 secp256r1"},
		{FIPSRequired, PQCRequire, []string{"x25519mlkem768", "secp256r1mlkem768"}, false, "x25519mlkem768 secp256r1mlkem768"},
		// Contradictions, which no capability changes.
		{"", PQCOff, []string{"x25519mlkem768", "x25519"}, false, "Post-quantum key exchange is Disabled, but a hybrid group is selected."},
		{"", PQCPrefer, []string{"x25519"}, false, "Post-quantum key exchange is Preferred, but no hybrid group is selected. Select one, or select Disabled."},
		{"", PQCPrefer, []string{"x25519mlkem768"}, false, "Post-quantum key exchange is Preferred, but no classical group"},
		{"", PQCRequire, []string{"x25519mlkem768", "x25519"}, false, "Post-quantum key exchange is Required, but a classical group is selected."},
		{"", PQCRequire, []string{"x25519mlkem768"}, true, "Post-quantum key exchange is Required, but TLS 1.2 is enabled."},
		// FIPS mode refuses what its module does not approve.
		{FIPSRequired, PQCOff, []string{"x25519", "secp256r1"}, false, "FIPS mode does not allow the key exchange group X25519 (Curve25519)."},
	} {
		w := Defaults().Web
		w.FIPS, w.PQC, w.Groups, w.TLS12 = c.fips, c.pqc, c.groups, c.tls12
		if c.tls12 {
			w.Suites = []string{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"}
		}
		got := ""
		clean, err := w.Clean()
		var e Effective
		if err == nil {
			e, err = clean.Resolve(validated, leaf)
		}
		if err != nil {
			got = err.Error()
		} else {
			got = strings.Join(e.Groups, " ")
			if e.FIPS != (c.fips != "") || e.Mode != c.pqc || slices.Contains(e.TLS13, "TLS_CHACHA20_POLY1305_SHA256") == e.FIPS {
				t.Errorf("FIPS %q, post-quantum %q: %+v; want FIPS as chosen, the chosen mode, and ChaCha20 in TLS 1.3 only outside FIPS mode", c.fips, c.pqc, e)
			}
		}
		if !strings.Contains(got, c.want) {
			t.Errorf("FIPS %q, post-quantum %q, groups %v: %q, want %q", c.fips, c.pqc, c.groups, got, c.want)
		}
	}
}

// What the installed web server cannot do is refused, never dropped.
func TestResolveRefusesWhatTheWebServerCannotDo(t *testing.T) {
	t.Parallel()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p521, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		what string
		caps Capabilities
		edit func(*Web)
		leaf *x509.Certificate
		want string
	}{
		{"a hybrid the stock Caddy rejects", stock, func(w *Web) { w.Groups = []string{"secp256r1mlkem768", "secp256r1"} }, nil,
			"does not support the key exchange group NIST P-256 + ML-KEM-768"},
		{"FIPS on the stock Caddy", stock, func(w *Web) { w.FIPS, w.Groups = FIPSRequired, []string{"secp256r1"} }, nil,
			"FIPS mode is unavailable: Caddy has no validated FIPS module."},
		{"FIPS with ChaCha20", validated, func(w *Web) {
			w.FIPS, w.Groups, w.TLS12, w.Suites = FIPSRequired, []string{"secp256r1"}, true, []string{"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"}
		}, nil, "FIPS mode does not allow the cipher suite TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256."},
		{"FIPS with a P-521 key", validated, func(w *Web) { w.FIPS, w.Groups = FIPSRequired, []string{"secp256r1"} }, leafWith(t, p521),
			"FIPS mode does not allow the certificate's key."},
		{"TLS 1.2 suites that fit no key", stock, func(w *Web) {
			w.TLS12, w.Suites = true, []string{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"}
		}, leafWith(t, rsaKey), "None of the selected TLS 1.2 cipher suites works with the certificate's RSA key."},
		{"a suite of a capability list that lacks it", Capabilities{Groups: Values(Groups), Suites: []string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}},
			func(w *Web) { w.TLS12, w.Suites = true, []string{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"} }, nil,
			"does not support the cipher suite TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"},
		{"unknown capabilities, which are Caddy 2.11's", Capabilities{}, func(w *Web) { w.Groups = []string{"secp384r1mlkem1024"} }, nil,
			"does not support the key exchange group NIST P-384 + ML-KEM-1024"},
	} {
		w := Defaults().Web
		c.edit(&w)
		clean, err := w.Clean()
		if err == nil {
			_, err = clean.Resolve(c.caps, c.leaf)
		}
		if _, problem := errors.AsType[web.Problem](err); !problem || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want the Problem %q", c.what, err, c.want)
		}
	}
}

// FIPS mode needs a module that NIST validated, by its whole version: a
// version without its suffix or with another, and the names that Go gives to
// whatever module it has, can stand for one that is not validated.
func TestFIPSReadyNeedsAValidatedModuleBuild(t *testing.T) {
	t.Parallel()
	for module, certificate := range map[string]string{"v1.26.0-cd900eea": "5581", "v1.0.0-c2097c7c": "5247"} {
		caps := Capabilities{Module: module, Groups: []string{"secp256r1"}}
		if caps.FIPSReady() != "" || caps.Certificate() != certificate {
			t.Errorf("the module %s: %q, certificate %q; want it ready with certificate %s", module, caps.FIPSReady(), caps.Certificate(), certificate)
		}
	}
	for _, module := range []string{"v1.26.0", "v1.0.0", "v1.26.0-b2c1e3f4", "v1.26.0-cd900eea-dirty", "v1.26.0-CD900EEA", "v1.0.1", "v1.27.0-cd900eea", "latest", "inprocess", "certified", "on"} {
		caps := Capabilities{Module: module, Groups: []string{"secp256r1"}}
		if want := "FIPS module " + module + " is not validated."; caps.FIPSReady() != want || caps.Certificate() != "" {
			t.Errorf("the module %s: %q, certificate %q; want %q and no certificate", module, caps.FIPSReady(), caps.Certificate(), want)
		}
	}
	if got := (Capabilities{Groups: []string{"secp256r1"}}).FIPSReady(); got != "Caddy has no validated FIPS module." {
		t.Errorf("a build without a module: %q, want that it has none", got)
	}
	if got := (Capabilities{}).FIPSReady(); !strings.Contains(got, "not known yet") {
		t.Errorf("unknown capabilities: %q, want that they were not read yet", got)
	}
}

// A request saved before the modes existed keeps its groups exactly, and
// its mode is the one the groups amount to.
func TestLegacyChoicesKeepTheirGroups(t *testing.T) {
	t.Parallel()
	for groups, mode := range map[string]string{
		"x25519mlkem768 x25519 secp256r1 secp384r1": PQCPrefer,
		"x25519 secp384r1":                          PQCOff,
		"x25519mlkem768":                            PQCRequire,
	} {
		w := Defaults().Web
		w.Groups = strings.Fields(groups)
		clean, err := w.Clean()
		if err != nil {
			t.Fatal(err)
		}
		e, err := clean.Resolve(stock, nil)
		if err != nil || clean.Mode() != mode || e.Mode != mode || strings.Join(e.Groups, " ") != groups {
			t.Errorf("legacy groups %s: mode %s, policy %+v, error %v; want mode %s and the same groups", groups, clean.Mode(), e, err, mode)
		}
	}
}

// Narrows names the changes that may shut out a browser.
func TestNarrows(t *testing.T) {
	t.Parallel()
	base := Effective{TLS12: true, Groups: []string{"x25519mlkem768", "x25519"}, Suites: []string{"A", "B"}}
	for what, c := range map[string]struct {
		next Effective
		want bool
	}{
		"the same":            {base, false},
		"a group added":       {Effective{TLS12: true, Groups: []string{"x25519mlkem768", "x25519", "secp256r1"}, Suites: []string{"A", "B"}}, false},
		"a group removed":     {Effective{TLS12: true, Groups: []string{"x25519mlkem768"}, Suites: []string{"A", "B"}}, true},
		"TLS 1.2 off":         {Effective{Groups: base.Groups}, true},
		"a TLS 1.2 suite off": {Effective{TLS12: true, Groups: base.Groups, Suites: []string{"A"}}, true},
		"FIPS on":             {Effective{TLS12: true, FIPS: true, Groups: base.Groups, Suites: []string{"A", "B"}}, true},
	} {
		if got := base.Narrows(c.next); got != c.want {
			t.Errorf("%s: Narrows %v, want %v", what, got, c.want)
		}
	}
}

// A request records the lowest format that holds it, so an earlier release
// reads one that uses nothing new, and refuses one that does.
func TestRequestRecordsTheFormatItNeeds(t *testing.T) {
	t.Parallel()
	desk := earlierDesk(t)
	if err := desk.SaveWeb(Defaults().Web.Earlier()); err != nil {
		t.Fatal(err)
	}
	if r := desk.Request(); r.Version != 0 || r.Retry != 0 {
		t.Errorf("a request without anything new: version %d, retry %d; want 0 and 0", r.Version, r.Retry)
	}
	if err := desk.SaveWeb(Defaults().Web.Earlier()); err != nil {
		t.Fatal(err)
	}
	if r := desk.Request(); r.Version != 1 || r.Retry != r.Serial {
		t.Errorf("the same choices saved again: version %d, retry %d; want 1 and the serial %d", r.Version, r.Retry, r.Serial)
	}
	w := Defaults().Web.Earlier()
	w.HTTP = HTTPOff
	if err := desk.SaveWeb(w); err != nil {
		t.Fatal(err)
	}
	r := desk.Request()
	if r.Version != 1 || r.Retry != 0 {
		t.Errorf("other choices with port 80 off: version %d, retry %d; want 1 and 0", r.Version, r.Retry)
	}
	if err := desk.Confirm(r.Serial); err != nil || desk.Request().Confirm != r.Serial {
		t.Errorf("Confirm: error %v, confirmation %d; want the serial %d", err, desk.Request().Confirm, r.Serial)
	}
	for _, serial := range []int64{r.Serial + 5, 0, -1} {
		if err := desk.Confirm(serial); err == nil {
			t.Errorf("Confirm accepted the serial %d, which no change had", serial)
		}
	}
	// Each field that format 1 added needs format 1 by itself.
	for name, needing := range map[string]Request{
		"post-quantum mode": {Web: Web{PQC: PQCOff}}, "FIPS mode": {Web: Web{FIPS: FIPSRequired}},
		"header timeout": {Web: Web{HeaderTimeout: 10}}, "idle timeout": {Web: Web{IdleTimeout: 30}},
		"confirmation": {Confirm: 1}, "retry": {Retry: 1},
	} {
		if needing.needs() != 1 {
			t.Errorf("a request with only a %s needs format %d, want 1", name, needing.needs())
		}
	}
	// Serial numbers out of order are refused.
	for _, c := range []struct {
		confirm, retry int64
		read           bool
	}{{2, 3, true}, {9, 0, false}, {-1, 0, false}, {0, 9, false}, {0, -1, false}} {
		r := Defaults()
		r.Web = r.Web.Earlier()
		r.Version, r.Serial, r.Confirm, r.Retry = 1, 3, c.confirm, c.retry
		text, _ := json.Marshal(r)
		if _, err := ReadRequest(text); (err == nil) != c.read {
			t.Errorf("a request with serial 3, confirmation %d and retry %d: error %v, want it read: %v", c.confirm, c.retry, err, c.read)
		}
	}
	// A request that uses a field of format 1 but claims format 0 was not
	// written by any release.
	r.Version = 0
	text, _ := json.Marshal(r)
	if _, err := ReadRequest(text); err == nil {
		t.Error("a request with port 80 off that claims format 0 was read")
	}
}

func TestLogRetentionPeriod(t *testing.T) {
	t.Parallel()
	desk := earlierDesk(t)
	if days := desk.Look().LogDays(); days != 0 {
		t.Errorf("the logs' retention period before the root job's first report is %d days, want 0", days)
	}
	for _, days := range []int{30, 3650} {
		if err := desk.SaveLogDays(days); err != nil || desk.Look().LogDays() != days || desk.Request().Version != 2 {
			t.Errorf("SaveLogDays with %d days: error %v, request %+v; want them stored in format 2", days, err, desk.Request())
		}
	}
	for _, days := range []int{-1, 29, 3651} {
		if err := desk.SaveLogDays(days); problem(err) != "Log retention period must be a whole number of days from 30 to 3,650." || desk.Request().LogDays != 3650 {
			t.Errorf("SaveLogDays with %d days: error %v, stored period %d; want the problem and the period unchanged", days, err, desk.Request().LogDays)
		}
	}
	// The root job checks the same limits, and another change keeps the
	// period.
	low := Defaults()
	low.Version, low.LogDays = 2, 29
	text, _ := json.Marshal(low)
	if _, err := ReadRequest(text); err == nil {
		t.Error("a request with a period of 29 days for the logs was read")
	}
	if err := desk.CheckNow(); err != nil || desk.Request().LogDays != 3650 {
		t.Errorf("another request: error %v, period of the logs %d days; want it unchanged at 3650", err, desk.Request().LogDays)
	}
	// Without a requested period, the one the root job reports counts.
	if days := (State{Status: Status{LogDays: 90}}).LogDays(); days != 90 {
		t.Errorf("the period with only the root job's report of 90 days is %d", days)
	}
	if days := (State{Request: Request{LogDays: 30}, Status: Status{LogDays: 90}}).LogDays(); days != 30 {
		t.Errorf("the period with a request of 30 days and a report of 90 is %d, want 30", days)
	}
}

func openDesk(t *testing.T) *Desk {
	t.Helper()
	desk, _ := deskIn(t)
	return desk
}

// earlierDesk opens the desk of an installation that a release before the
// HSTS header was a choice set up: the root job reports choices in force
// that name no header.
func earlierDesk(t *testing.T) *Desk {
	t.Helper()
	desk, answers := deskIn(t)
	earlier(t, answers)
	return desk
}

// earlier writes the root job's answer of such an installation.
func earlier(t *testing.T, answers string) {
	t.Helper()
	active := Defaults().Web.Earlier()
	text, err := json.Marshal(Status{Web: WebState{Active: &active}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(answers, StatusFile), text, 0o644); err != nil {
		t.Fatal(err)
	}
}

func deskIn(t *testing.T) (desk *Desk, answers string) {
	t.Helper()
	folder := t.TempDir()
	answers = filepath.Join(folder, "answers")
	if err := errors.Join(os.MkdirAll(filepath.Join(folder, "data"), 0o700), os.Mkdir(answers, 0o755)); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(filepath.Join(folder, "data"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	desk, err = Open(root, answers, "")
	if err != nil {
		t.Fatal(err)
	}
	return desk, answers
}

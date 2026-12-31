package system

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/web"
)

// with returns the defaults with one edit.
func with(edit func(*Web)) Web {
	w := Defaults().Web
	edit(&w)
	return w
}

// The header is made from the three choices alone. A request from before it
// was a choice keeps the header that its release sent, a new installation
// gets one year without subdomains, and Disabled is max-age=0. Only a listed
// duration is accepted.
func TestHSTSHeaderOfTheChoices(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		what   string
		web    Web
		header string
		// earlier reports choices that are stored as a request without the
		// header, which an earlier release can read.
		earlier bool
	}{
		{"a request without the choice", Defaults().Web.Earlier(), "max-age=63072000; includeSubDomains", true},
		{"the defaults", Defaults().Web, "max-age=31536000", false},
		{"one day with subdomains", with(func(w *Web) { w.HSTSAge, w.HSTSSubdomains = 86400, true }), "max-age=86400; includeSubDomains", false},
		{"disabled", with(func(w *Web) { w.HSTS = HSTSOff }), "max-age=0", false},
		{"disabled, with the choices it had", with(func(w *Web) { w.HSTS, w.HSTSAge, w.HSTSSubdomains = HSTSOff, 3600, true }), "max-age=0", false},
		{"disabled, with no duration", with(func(w *Web) { w.HSTS, w.HSTSAge = HSTSOff, 0 }), "max-age=0", false},
		{"two years with subdomains", with(func(w *Web) { w.HSTSAge, w.HSTSSubdomains = 63072000, true }), "max-age=63072000; includeSubDomains", true},
		{"two years without subdomains", with(func(w *Web) { w.HSTSAge = 63072000 }), "max-age=63072000", false},
	} {
		clean, err := c.web.Clean()
		if err != nil {
			t.Errorf("%s: %v", c.what, err)
			continue
		}
		e, err := clean.Resolve(stock, nil)
		if err != nil {
			t.Errorf("%s: %v", c.what, err)
		}
		line := "\t\theader_up " + web.HSTSHeader + ` "` + c.header + `"` + "\n"
		if text := clean.Caddyfile(); clean.StrictTransport() != c.header || e.HSTS != c.header || strings.Count(text, line) != 1 || strings.Count(text, web.HSTSHeader) != 1 {
			t.Errorf("%s: the header is %q, in the policy %q, want %q there and once in the configuration", c.what, clean.StrictTransport(), e.HSTS, c.header)
		}
		if needs := (Request{Web: clean}).needs(); (needs == 0) != c.earlier || (clean.HSTS == "") != c.earlier {
			t.Errorf("%s: stored as %q in format %d, want a request an earlier release reads: %t", c.what, clean.HSTS, needs, c.earlier)
		}
	}
	for _, age := range HSTSAges {
		w := with(func(w *Web) { w.HSTSAge = age.Seconds })
		if _, err := w.Clean(); err != nil || age.Label == "" || age.Seconds < 3600 || age.Seconds > 63072000 {
			t.Errorf("the duration %+v: %v, want it accepted, labeled and between one hour and two years", age, err)
		}
	}
	for what, c := range map[string]struct {
		web     Web
		problem string
	}{
		"an unknown setting":                 {with(func(w *Web) { w.HSTS = "yes" }), "Unknown HSTS setting."},
		"a duration without the setting":     {with(func(w *Web) { w.HSTS = "" }), "Unknown HSTS setting."},
		"subdomains without the setting":     {with(func(w *Web) { w.HSTS, w.HSTSAge, w.HSTSSubdomains = "", 0, true }), "Unknown HSTS setting."},
		"enabled with no duration":           {with(func(w *Web) { w.HSTSAge = 0 }), "Max age must be one of the listed durations."},
		"a duration that is not listed":      {with(func(w *Web) { w.HSTSAge = 31536001 }), "Max age must be one of the listed durations."},
		"a negative duration":                {with(func(w *Web) { w.HSTSAge = -3600 }), "Max age must be one of the listed durations."},
		"a duration longer than every one":   {with(func(w *Web) { w.HSTSAge = 1 << 40 }), "Max age must be one of the listed durations."},
		"disabled with an unlisted duration": {with(func(w *Web) { w.HSTS, w.HSTSAge = HSTSOff, 5 }), "Max age must be one of the listed durations."},
	} {
		if _, err := c.web.Clean(); problem(err) != c.problem {
			t.Errorf("%s: %v, want the problem %q", what, err, c.problem)
		}
	}
}

// A page offers the header of an earlier release as three choices: they are
// that header and no other, the duration is one of the list, and they are
// stored as the earlier header again. Choices that were made are offered as
// they are, also two years without subdomains and a header that is disabled.
func TestChoicesOfTheEarlierHeader(t *testing.T) {
	t.Parallel()
	earlier := Defaults().Web.Earlier()
	offered := earlier.Explicit()
	if offered.HSTS != HSTSOn || offered.HSTSAge != 63072000 || !offered.HSTSSubdomains {
		t.Errorf("the earlier header is offered as %q, %d seconds, subdomains %t; want it enabled for two years with subdomains",
			offered.HSTS, offered.HSTSAge, offered.HSTSSubdomains)
	}
	const header = "max-age=63072000; includeSubDomains"
	if got := offered.StrictTransport(); got != header || earlier.StrictTransport() != header || web.EarlierHSTS != header {
		t.Errorf("the choices offered for the earlier header make %q, want the header itself, %q", got, earlier.StrictTransport())
	}
	if !slices.ContainsFunc(HSTSAges, func(a Age) bool { return a.Seconds == offered.HSTSAge }) {
		t.Errorf("the duration offered for the earlier header, %d, is not one of the list", offered.HSTSAge)
	}
	stored, err := offered.Clean()
	if err != nil || stored.HSTS != "" || stored.HSTSAge != 0 || stored.HSTSSubdomains || (Request{Web: stored}).needs() != 0 {
		t.Errorf("the choices offered for the earlier header are stored as %q, %d, %t (%v); want the earlier header, which an earlier release reads",
			stored.HSTS, stored.HSTSAge, stored.HSTSSubdomains, err)
	}
	for what, made := range map[string]Web{
		"the defaults":                 Defaults().Web,
		"two years without subdomains": with(func(w *Web) { w.HSTSAge = 63072000 }),
		"one day with subdomains":      with(func(w *Web) { w.HSTSAge, w.HSTSSubdomains = 86400, true }),
		"disabled":                     with(func(w *Web) { w.HSTS, w.HSTSAge = HSTSOff, 0 }),
	} {
		if got := made.Explicit(); got.HSTS != made.HSTS || got.HSTSAge != made.HSTSAge || got.HSTSSubdomains != made.HSTSSubdomains {
			t.Errorf("%s: offered as %q, %d, %t; want the choices as they were made", what, got.HSTS, got.HSTSAge, got.HSTSSubdomains)
		}
	}
}

// Port 80 redirects, answers only the path of HTTP-01 validation, or is not
// listened on. With host restrictions only a request for a listed name is
// redirected. The path of HTTP-01 validation is passed to the ACME client in
// both settings that listen.
func TestPort80Settings(t *testing.T) {
	t.Parallel()
	const challenge = "\thandle /.well-known/acme-challenge/* {\n\t\treverse_proxy " + Challenges + "\n\t}\n"
	listed := func(w *Web) { w.Restrict, w.Names = true, []string{"visitor.example.com", "192.0.2.5"} }
	for _, c := range []struct {
		what   string
		web    Web
		port   bool
		wants  []string
		absent []string
	}{
		{"redirect", Defaults().Web, true,
			[]string{"\nhttp:// {\n", challenge, "\thandle {\n\t\tredir https://{host}{uri} permanent\n\t}\n}\n"}, []string{"respond 404", "abort", "@listed"}},
		{"challenges only", with(func(w *Web) { w.HTTP = HTTPChallenges }), true,
			[]string{"\nhttp:// {\n", challenge, "\thandle {\n\t\trespond 404\n\t}\n}\n"}, []string{"redir https", "abort", "@listed"}},
		{"disabled", with(func(w *Web) { w.HTTP = HTTPOff }), false,
			[]string{"\n# A choice: nothing listens on port 80.\n"}, []string{"http://", "redir https", "respond 404", "acme-challenge", ":80"}},
		{"redirect, for listed names", with(listed), true,
			[]string{challenge, "\t@listed host visitor.example.com 192.0.2.5\n\thandle @listed {\n\t\tredir https://{host}{uri} permanent\n\t}\n\thandle {\n\t\tabort\n\t}\n}\n"},
			[]string{"respond 404"}},
		{"challenges only, with listed names", with(func(w *Web) { listed(w); w.HTTP = HTTPChallenges }), true,
			[]string{challenge, "\thandle {\n\t\trespond 404\n\t}\n}\n"}, []string{"redir https", "@listed"}},
	} {
		clean, err := c.web.Clean()
		if err != nil {
			t.Fatal(err)
		}
		// Everything after the site that every setting has.
		_, text, _ := strings.Cut(clean.Caddyfile(), "\t\theader_up ")
		for _, want := range c.wants {
			if !strings.Contains(text, want) {
				t.Errorf("%s: the configuration lacks %q:\n%s", c.what, want, text)
			}
		}
		for _, ban := range c.absent {
			if strings.Contains(text, ban) {
				t.Errorf("%s: the configuration holds %q:\n%s", c.what, ban, text)
			}
		}
		e, err := clean.Resolve(stock, nil)
		if err != nil || e.HTTP != clean.HTTP || slices.Contains(e.Ports, "80/tcp") != c.port {
			t.Errorf("%s: the policy is %+v, error %v; want the setting and port 80 listed: %t", c.what, e, err, c.port)
		}
	}
	if _, err := with(func(w *Web) { w.HTTP = "on" }).Clean(); problem(err) == "" {
		t.Errorf("a setting of port 80 that does not exist: %v, want a problem", err)
	}
}

// A matching server name is one line of the configuration, and cannot be
// required beside a listed address, for which a client names no server.
func TestStrictServerName(t *testing.T) {
	t.Parallel()
	const line = "\t\tstrict_sni_host on\n"
	strict, err := with(func(w *Web) { w.StrictSNI, w.Restrict, w.Names = true, true, []string{"visitor.example.com"} }).Clean()
	if err != nil {
		t.Fatal(err)
	}
	if e, err := strict.Resolve(stock, nil); err != nil || !e.StrictSNI || !e.Restrict || !slices.Equal(e.Names, []string{"visitor.example.com"}) ||
		strings.Count(strict.Caddyfile(), line) != 1 {
		t.Errorf("a server name required: policy %+v, error %v, in the configuration %d times", e, err, strings.Count(strict.Caddyfile(), line))
	}
	if strings.Contains(Defaults().Web.Caddyfile(), "strict_sni_host") || strings.Contains(Defaults().Web.Earlier().Caddyfile(), "strict_sni_host") {
		t.Error("the configuration of the defaults requires a server name")
	}
	for what, names := range map[string][]string{"an address": {"visitor.example.com", "192.0.2.5"}, "an address alone": {"192.0.2.5"}} {
		w := with(func(w *Web) { w.StrictSNI, w.Restrict, w.Names = true, true, names })
		if _, err := w.Clean(); problem(err) == "" || !strings.Contains(problem(err), "server name") {
			t.Errorf("a server name required beside %s: %v, want a problem that names the server name", what, err)
		}
	}
	// Without the restriction, the names are only kept, and any name is answered.
	if _, err := with(func(w *Web) { w.StrictSNI, w.Names = true, []string{"192.0.2.5"} }).Clean(); err != nil {
		t.Errorf("a server name required beside an address that is listed but not in force: %v", err)
	}
}

// A change that may shut out the browser that makes it waits for that
// browser's confirmation: a list of hostnames put in force, a name taken from
// it, and a server name that must match. What only lets more in does not.
func TestHostnameChangesThatNarrow(t *testing.T) {
	t.Parallel()
	open := Effective{Groups: []string{"x25519"}}
	two := Effective{Groups: []string{"x25519"}, Restrict: true, Names: []string{"a.example.com", "b.example.com"}}
	one := Effective{Groups: []string{"x25519"}, Restrict: true, Names: []string{"a.example.com"}}
	strict := Effective{Groups: []string{"x25519"}, StrictSNI: true}
	for _, c := range []struct {
		what     string
		from, to Effective
		lost     []string
	}{
		{"a list put in force", open, two, []string{"requests for a hostname or address that is not listed"}},
		{"a name removed", two, one, []string{"requests for b.example.com"}},
		{"a name added", one, two, nil},
		{"the list no longer in force", two, open, nil},
		{"a list kept beside it, and not in force", open, Effective{Groups: []string{"x25519"}, Names: []string{"a.example.com"}}, nil},
		{"a server name required", open, strict, []string{"requests whose Host header is not the TLS server name, and clients that connect by IP address"}},
		{"a server name no longer required", strict, open, nil},
		{"port 80 closed", open, Effective{Groups: []string{"x25519"}, HTTP: HTTPOff}, nil},
		{"the header disabled", open, Effective{Groups: []string{"x25519"}, HSTS: "max-age=0"}, nil},
	} {
		if lost := c.from.Lost(c.to); !slices.Equal(lost, c.lost) || c.from.Narrows(c.to) != (len(c.lost) > 0) {
			t.Errorf("%s: lost %q, narrows %t; want %q", c.what, lost, c.from.Narrows(c.to), c.lost)
		}
	}
}

// Let's Encrypt validates by HTTP-01 on port 80, so the service saves neither
// a closed port beside that method nor the method beside a closed port, and
// names both pages. A request that holds both, as an earlier release saved
// it, is still read.
func TestPort80AndHTTP01AreNotSavedTogether(t *testing.T) {
	t.Parallel()
	closed := with(func(w *Web) { w.HTTP = HTTPOff })
	challenges := with(func(w *Web) { w.HTTP = HTTPChallenges })
	http01 := ACME{Name: "kiosk.example.com", Method: MethodHTTP}

	desk := openDesk(t)
	if err := desk.SaveACME(http01); err != nil {
		t.Fatal(err)
	}
	if err := desk.SaveWeb(closed); err != PortClosed || desk.Request().Web.HTTP != "" {
		t.Errorf("port 80 disabled beside HTTP-01: %v, saved %q; want it refused for the method", err, desk.Request().Web.HTTP)
	}
	if err := desk.SaveWeb(challenges); err != nil {
		t.Errorf("challenges only beside HTTP-01: %v", err)
	}
	if err := desk.SaveACME(ACME{Name: "kiosk.example.com", Method: MethodPersist}); err != nil {
		t.Fatal(err)
	}
	if err := desk.SaveWeb(closed); err != nil {
		t.Errorf("port 80 disabled beside another method: %v", err)
	}
	serial := desk.Request().Serial
	if err := desk.SaveACME(http01); err != PortClosed || desk.Request().ACME.Method != MethodPersist {
		t.Errorf("HTTP-01 beside a disabled port: %v, saved %q; want it refused for the port", err, desk.Request().ACME.Method)
	}
	if desk.Request().Serial != serial {
		t.Errorf("a refused change moved the serial from %d to %d", serial, desk.Request().Serial)
	}
	for _, page := range []string{"Web Server page", "TLS Certificate page"} {
		if !strings.Contains(string(PortClosed), page) {
			t.Errorf("the refusal does not name the %s: %s", page, PortClosed)
		}
	}
	// No certificate from Let's Encrypt is set up without a hostname.
	if err := openDesk(t).SaveWeb(closed); err != nil {
		t.Errorf("port 80 disabled without Let's Encrypt: %v", err)
	}
	if _, err := ReadRequest([]byte(`{"version":1,"serial":2,"web":{"groups":["x25519"],"http":"off"},"acme":{"method":"http","name":"kiosk.example.com"}}`)); err != nil {
		t.Errorf("a request of an earlier release with both: %v, want it read", err)
	}
}

// HTTP/1.1 and HTTP/2 are choices of port 443, and never both taken away.
// Port 80 keeps HTTP/1.1 in a block of its own, named by an address that it
// listens on and with the same timeouts: Caddy opens no listener for a
// server without TLS that lacks HTTP/1.1.
func TestHTTPVersions(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		what      string
		web       Web
		protocols string
		port80    string
		versions  []string
	}{
		{"the defaults", Defaults().Web, "h1 h2", "", []string{HTTP1, HTTP2}},
		{"with HTTP/3", with(func(w *Web) { w.HTTP3 = true }), "h1 h2 h3", "", []string{HTTP1, HTTP2, HTTP3}},
		{"no HTTP/1.1", with(func(w *Web) { w.NoHTTP1 = true }), "h2", ":80", []string{HTTP2}},
		{"no HTTP/1.1, with HTTP/3", with(func(w *Web) { w.NoHTTP1, w.HTTP3 = true, true }), "h2 h3", ":80", []string{HTTP2, HTTP3}},
		{"no HTTP/1.1, challenges only", with(func(w *Web) { w.NoHTTP1, w.HTTP = true, HTTPChallenges }), "h2", ":80", []string{HTTP2}},
		{"no HTTP/1.1, port 80 disabled", with(func(w *Web) { w.NoHTTP1, w.HTTP = true, HTTPOff }), "h2", "", []string{HTTP2}},
		{"no HTTP/1.1, IPv4 only", with(func(w *Web) { w.NoHTTP1, w.Listen = true, ListenIPv4 }), "h2", "tcp4/0.0.0.0:80", []string{HTTP2}},
		{"no HTTP/1.1, IPv6 only", with(func(w *Web) { w.NoHTTP1, w.Listen = true, ListenIPv6 }), "h2", "tcp6/[::]:80", []string{HTTP2}},
		{"no HTTP/1.1, selected addresses", with(func(w *Web) { w.NoHTTP1, w.Listen, w.Addresses = true, ListenSelected, []string{"192.0.2.5"} }),
			"h2", "tcp4/127.0.0.1:80", []string{HTTP2}},
		{"no HTTP/2", with(func(w *Web) { w.NoHTTP2 = true }), "h1", "", []string{HTTP1}},
		{"no HTTP/2, with HTTP/3", with(func(w *Web) { w.NoHTTP2, w.HTTP3 = true, true }), "h1 h3", "", []string{HTTP1, HTTP3}},
	} {
		c.web.HeaderTimeout = 10
		clean, err := c.web.Clean()
		if err != nil {
			t.Fatalf("%s: %v", c.what, err)
		}
		text := clean.Caddyfile()
		const limits = "\n\t\ttimeouts {\n\t\t\tread_header 10s\n\t\t}\n\t}\n"
		if common := "\n\t\tprotocols " + c.protocols + "\n"; strings.Count(text, common) != 1 || strings.Count(text, "\n\tservers {\n") != 1 {
			t.Errorf("%s: the configuration lacks the block of every server with %q:\n%s", c.what, common, text)
		}
		// Port 80's block comes first: of two that apply, Caddy takes the first.
		own := "\n\tservers " + c.port80 + " {\n\t\tprotocols h1" + limits + "\tservers {\n"
		if blocks := strings.Count(text, "\n\tservers "); c.port80 == "" && blocks != 1 || c.port80 != "" && (blocks != 2 || !strings.Contains(text, own)) {
			t.Errorf("%s: %d blocks of servers, and one for port 80 alone exactly if this is its key: %q\n%s", c.what, blocks, c.port80, text)
		}
		if e, err := clean.Resolve(stock, nil); err != nil || !slices.Equal(e.Protocols, c.versions) {
			t.Errorf("%s: the policy's versions are %q, error %v; want %q", c.what, e.Protocols, err, c.versions)
		}
		// The configuration names the choice that took a version away.
		for comment, taken := range map[string]bool{
			"\t\t# A choice: no HTTP/1.1. A client that offers it alone connects and is\n\t\t# not answered.\n\t\tprotocols ": !slices.Contains(c.versions, HTTP1),
			"\t\t# A choice: no HTTP/2. A client that offers it alone cannot connect.\n\t\tprotocols ":                        !slices.Contains(c.versions, HTTP2),
		} {
			if strings.Contains(text, comment) != taken {
				t.Errorf("%s: the configuration holds %q: %t, want %t", c.what, comment, !taken, taken)
			}
		}
	}
	none := with(func(w *Web) { w.NoHTTP1, w.NoHTTP2, w.HTTP3 = true, true, true })
	if _, err := none.Clean(); !strings.Contains(problem(err), "HTTP/1.1 or HTTP/2 must be enabled.") {
		t.Errorf("HTTP/3 alone: %v, want a problem that names the two versions", err)
	}

	// A client that speaks one version alone is refused once the other is the
	// only one left. Without HTTP/3 a browser connects as it did first.
	all := Effective{Protocols: []string{HTTP1, HTTP2, HTTP3}}
	for _, c := range []struct {
		what     string
		from, to Effective
		lost     []string
	}{
		{"HTTP/1.1 taken away", all, Effective{Protocols: []string{HTTP2, HTTP3}}, []string{"clients without HTTP/2"}},
		{"HTTP/2 taken away", all, Effective{Protocols: []string{HTTP1, HTTP3}}, []string{"clients without HTTP/1.1"}},
		{"HTTP/3 taken away", all, Effective{Protocols: []string{HTTP1, HTTP2}}, nil},
		{"HTTP/1.1 given back", Effective{Protocols: []string{HTTP2}}, all, nil},
		{"one exchanged for the other", Effective{Protocols: []string{HTTP1}}, Effective{Protocols: []string{HTTP2}}, []string{"clients without HTTP/2"}},
	} {
		if lost := c.from.Lost(c.to); !slices.Equal(lost, c.lost) || c.from.Narrows(c.to) != (len(c.lost) > 0) {
			t.Errorf("%s: lost %q, narrows %t; want %q", c.what, lost, c.from.Narrows(c.to), c.lost)
		}
	}
}

// A version taken away puts a request in format 4, which the release before
// it refuses to read and so leaves in force what it had. A release that meets
// a later format does the same.
func TestRequestFormatOfTheHTTPVersions(t *testing.T) {
	t.Parallel()
	for what, edit := range map[string]func(*Request){
		"no HTTP/1.1": func(r *Request) { r.Web.NoHTTP1 = true },
		"no HTTP/2":   func(r *Request) { r.Web.NoHTTP2 = true },
	} {
		r := Defaults()
		r.Web = r.Web.Earlier()
		edit(&r)
		if r.needs() != 4 {
			t.Errorf("%s: format %d, want 4", what, r.needs())
		}
		r.Version = 3
		if _, err := r.Clean(); err == nil {
			t.Errorf("%s: read in format 3", what)
		}
		r.Version = 4
		text, _ := json.Marshal(r)
		if read, err := ReadRequest(text); err != nil || read.Web.NoHTTP1 != r.Web.NoHTTP1 || read.Web.NoHTTP2 != r.Web.NoHTTP2 {
			t.Errorf("%s: read as %+v, error %v\n%s", what, read.Web, err, text)
		}
	}
	// Both versions are in a request that names neither, as every earlier
	// release wrote it.
	if text, _ := json.Marshal(Defaults()); strings.Contains(string(text), "no_http") {
		t.Errorf("the defaults name a version: %s", text)
	}
	if Format != 4 {
		t.Errorf("the format is %d: a new one needs its own test of what an earlier release does with it", Format)
	}
	if _, err := ReadRequest([]byte(`{"version":5,"serial":1,"web":{"groups":["x25519"],"no_http1":true}}`)); !errors.Is(err, ErrNewer) {
		t.Errorf("a request in format 5: %v, want ErrNewer", err)
	}
	for _, bad := range []string{
		`{"version":4,"serial":1,"web":{"groups":["x25519"],"no_http1":true,"no_http2":true}}`,
		`{"version":4,"serial":1,"web":{"groups":["x25519"],"no_http1":"h1"}}`,
		`{"version":3,"serial":1,"web":{"groups":["x25519"],"no_http2":true}}`,
	} {
		if _, err := ReadRequest([]byte(bad)); err == nil {
			t.Errorf("the request %s was read", bad)
		}
	}
}

// What format 3 added to a request puts it there: a release before that
// format refuses to read it and so leaves in force what it had.
func TestRequestFormatOfTheHTTPChoices(t *testing.T) {
	t.Parallel()
	for what, edit := range map[string]func(*Request){
		"challenges only":        func(r *Request) { r.Web.HTTP = HTTPChallenges },
		"a server name required": func(r *Request) { r.Web.StrictSNI = true },
		"the header disabled":    func(r *Request) { r.Web.HSTS = HSTSOff },
		"the header's duration":  func(r *Request) { r.Web.HSTS, r.Web.HSTSAge = HSTSOn, 86400 },
		"a verification":         func(r *Request) { r.Serial, r.VerifyNow = 1, 1 },
		"a look at the program":  func(r *Request) { r.Serial, r.RefreshNow = 1, 1 },
		// Old fields with values that v0.34.0 refuses: it would take the
		// request for a damaged one and overwrite it with the next change.
		"a key algorithm":        func(r *Request) { r.ACME = ACME{Name: "kiosk.example.com", Key: "ec384"} },
		"the RSA key's new word": func(r *Request) { r.ACME = ACME{Name: "kiosk.example.com", Key: certs.KeyRSA} },
		"an IPv6 hostname":       func(r *Request) { r.Web.Restrict, r.Web.Names = true, []string{"kiosk.example.com", "2001:db8::10"} },
		"no agreement to accept": func(r *Request) { r.ACME = ACME{On: true, Name: "kiosk.example.com"} },
	} {
		r := Defaults()
		r.Web = r.Web.Earlier()
		edit(&r)
		if r.needs() != 3 {
			t.Errorf("%s: format %d, want 3", what, r.needs())
		}
		r.Version = 2
		if _, err := r.Clean(); err == nil {
			t.Errorf("%s: read in format 2", what)
		}
		r.Version = 3
		text, _ := json.Marshal(r)
		if _, err := ReadRequest(text); err != nil {
			t.Errorf("%s: %v\n%s", what, err, text)
		}
	}
	for _, bad := range []string{
		`{"version":3,"serial":1,"verify_now":2,"web":{"groups":["x25519"]}}`,
		`{"version":3,"serial":1,"refresh_now":-1,"web":{"groups":["x25519"]}}`,
		`{"version":3,"serial":1,"web":{"groups":["x25519"],"hsts":"on","hsts_age":"31536000"}}`,
		`{"version":3,"serial":1,"web":{"groups":["x25519"],"hsts":"on","hsts_age":31536000,"preload":true}}`,
		`{"version":3,"serial":1,"web":{"groups":["x25519"],"http":"acme; respond 200"}}`,
	} {
		if _, err := ReadRequest([]byte(bad)); err == nil {
			t.Errorf("the request %s was read", bad)
		}
	}
}

// A new installation gets this release's header. One whose root job reports
// choices in force that name no header was set up by an earlier release, and
// keeps the header it sends until an Administrator chooses another; Restore
// defaults is such a choice.
func TestDefaultHeaderOfAnInstallation(t *testing.T) {
	t.Parallel()
	fresh, upgraded := openDesk(t), earlierDesk(t)
	if w := fresh.Request().Web; w.HSTS != HSTSOn || w.StrictTransport() != "max-age=31536000" {
		t.Errorf("a new installation: %+v, want one year", w)
	}
	if w := upgraded.Request().Web; w.HSTS != "" || w.StrictTransport() != web.EarlierHSTS {
		t.Errorf("an upgraded installation: %+v, want the earlier header", w)
	}
	// A page's one reading of the two files says the same of each.
	if look := fresh.Look(); look.Request.Web.HSTS != HSTSOn || look.Unread {
		t.Errorf("a new installation, as a page reads it: %+v, want one year", look.Request.Web)
	}
	if look := upgraded.Look(); look.Request.Web.HSTS != "" || look.Request.Web.StrictTransport() != web.EarlierHSTS || look.Unread ||
		look.Status.Web.Active == nil || look.Status.Web.Active.HSTS != "" {
		t.Errorf("an upgraded installation, as a page reads it: %+v, want the earlier header beside the status that reports it", look.Request.Web)
	}
	// The request of an installation without one is read from the status that
	// its reader holds, asked once: a page's state shows that same status.
	asked := 0
	held := func() Status { asked++; return Status{Web: WebState{Active: &Web{}}} }
	if r, err := fresh.stored(held); err != nil || r.Web.StrictTransport() != web.EarlierHSTS || asked != 1 {
		t.Errorf("a request read beside a status that names no header: %+v after %d readings of the status and %v; want the earlier header after one", r.Web, asked, err)
	}
	// Another setting saved on it leaves the header.
	w := upgraded.Request().Web
	w.HTTP3 = true
	if err := upgraded.SaveWeb(w); err != nil {
		t.Fatal(err)
	}
	if r := upgraded.Request(); r.Web.StrictTransport() != web.EarlierHSTS || r.Version != 0 {
		t.Errorf("after another setting was saved: %q in format %d, want the earlier header in format 0", r.Web.StrictTransport(), r.Version)
	}
	if err := upgraded.SaveWeb(Defaults().Web); err != nil {
		t.Fatal(err)
	}
	if r := upgraded.Request(); r.Web.StrictTransport() != "max-age=31536000" || r.Version != 3 {
		t.Errorf("after Restore defaults: %q in format %d, want one year in format 3", r.Web.StrictTransport(), r.Version)
	}
	// A saved request says it all, and no status is read for it.
	if r, err := upgraded.stored(held); err != nil || r.Web.HSTS != HSTSOn || asked != 1 {
		t.Errorf("a saved request read beside a status: %+v after %d readings of the status and %v; want the saved header and no further reading", r.Web, asked, err)
	}
}

// A check asked for twice before the root job answered is one check, and
// each of the two kinds is counted apart. The configuration is shown as the
// root job copied it.
func TestDeskAsksForAVerificationOnce(t *testing.T) {
	t.Parallel()
	desk, answers := deskIn(t)
	for range 2 {
		if err := desk.VerifyNow(); err != nil {
			t.Fatal(err)
		}
	}
	if r := desk.Request(); r.Serial != 1 || r.VerifyNow != 1 || r.RefreshNow != 0 || r.Version != 3 {
		t.Errorf("after Verify now twice: %+v, want one request at serial 1", r)
	}
	if err := desk.RefreshNow(); err != nil {
		t.Fatal(err)
	}
	if r := desk.Request(); r.Serial != 2 || r.VerifyNow != 1 || r.RefreshNow != 2 {
		t.Errorf("after Refresh capabilities: %+v, want it at serial 2", r)
	}
	text, _ := json.Marshal(Status{Serial: 2})
	if err := os.WriteFile(filepath.Join(answers, StatusFile), text, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := desk.VerifyNow(); err != nil {
		t.Fatal(err)
	}
	if r := desk.Request(); r.Serial != 3 || r.VerifyNow != 3 || r.RefreshNow != 2 {
		t.Errorf("after the root job answered and Verify now: %+v, want it at serial 3", r)
	}
	if got := desk.Configuration(); got != "" {
		t.Errorf("the configuration before the root job copied it: %q", got)
	}
	if err := os.WriteFile(filepath.Join(answers, ConfigFile), []byte("https:// {\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := desk.Configuration(); got != "https:// {\n}\n" {
		t.Errorf("the configuration: %q", got)
	}
}

// What is known of the web server's program is unknown, stale or confirmed,
// and a choice about which the program gave no definite answer is refused
// with what to do, never taken as supported or as unsupported.
func TestCapabilitiesAreUnknownStaleOrConfirmed(t *testing.T) {
	t.Parallel()
	partly := stock
	partly.Unsure, partly.Problem = []string{"secp256r1mlkem768"}, "The web server gave no definite answer about secp256r1mlkem768. It is asked again within two minutes."
	for what, c := range map[string]struct {
		caps  Capabilities
		state string
	}{
		"nothing reported":    {Capabilities{}, CapabilitiesUnknown},
		"a failed first look": {Capabilities{Problem: "Failed to read the web server's capabilities: timeout."}, CapabilitiesUnknown},
		"an open answer":      {partly, CapabilitiesStale},
		"every answer":        {stock, CapabilitiesConfirmed},
	} {
		if got := c.caps.State(); got != c.state {
			t.Errorf("%s: %s, want %s", what, got, c.state)
		}
	}
	open := with(func(w *Web) { w.Groups = []string{"x25519mlkem768", "secp256r1mlkem768"} })
	if _, err := open.Resolve(partly, nil); !strings.Contains(problem(err), "is not determined yet. Select Refresh capabilities, then save again.") {
		t.Errorf("a group without a definite answer: %v, want it refused as not determined", err)
	}
	if _, err := open.Resolve(stock, nil); !strings.Contains(problem(err), "does not support") {
		t.Errorf("a group the web server refused: %v, want it refused as unsupported", err)
	}
	if _, err := Defaults().Web.Resolve(partly, nil); err != nil {
		t.Errorf("choices without the open group: %v", err)
	}
}

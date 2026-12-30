package apply

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/system"
)

// server is a web server that the prober can be pointed at: an HTTPS
// listener with the given TLS settings and a plain one that redirects as
// Caddy's does, or none.
type server struct {
	tls         *tls.Config
	h3, noPlain bool
	// answer is what the plain listener answers with, or nil for Caddy's
	// redirect. forwards makes it answer the path of HTTP-01 validation as
	// any other, which Caddy hands to the ACME client instead.
	answer   http.HandlerFunc
	forwards bool
	// hsts is every Strict-Transport-Security header the HTTPS listener
	// sends. old makes it speak HTTP/1.1 only and name no protocol, deaf
	// makes it agree on HTTP/2 and then close the connection, and down makes
	// the health route answer 503, as while the service is stopped.
	hsts            []string
	old, deaf, down bool
	// no1 and no2 make it a web server without HTTP/1.1 or without HTTP/2, as
	// Caddy is one: the first agrees on HTTP/2 alone and closes a connection
	// that agreed on nothing, the second agrees on HTTP/1.1 alone.
	no1, no2 bool
	// listed are the hostnames the server answers, as with host
	// restrictions: it closes the connection of a request for another, on
	// port 80 too unless open80. strict makes it refuse a Host header that
	// is not the connection's server name with 421.
	listed         []string
	open80, strict bool
	// denied are the paths that the HTTPS listener answers with 403, as for
	// a client outside the networks of their audience.
	denied []string
	// sites makes it answer each of these server names as a site of its
	// own, with its own client authentication and audience.
	sites        map[string]hosted
	https, plain string
}

// redirects answers as a web server that sends every request on with the
// given status: to the same host over HTTPS, as Caddy does, or to another
// address.
func redirects(status int, to string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		target := to
		if target == "" {
			target = "https://" + r.Host
		}
		http.Redirect(w, r, target+r.URL.RequestURI(), status)
	}
}

// hangsUp answers as a program that accepts a connection and closes it
// without a word of HTTP. Over HTTP/2, whose connection is not the handler's
// to close, it ends the request without an answer, as Caddy's abort does.
func hangsUp(w http.ResponseWriter, _ *http.Request) {
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		panic(http.ErrAbortHandler)
	}
	if conn, _, err := hijacker.Hijack(); err == nil {
		conn.Close()
	}
}

func (s *server) start(t *testing.T, bundle *certs.Bundle) {
	t.Helper()
	certificate, key, err := bundle.PEM()
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(certificate, key)
	if err != nil {
		t.Fatal(err)
	}
	s.tls.Certificates = []tls.Certificate{pair}
	listen := func(wrap func(net.Listener) net.Listener, handler http.HandlerFunc, secure bool) string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ErrorLog: log.New(io.Discard, "", 0)}
		if s.no1 && secure {
			srv.Protocols = new(http.Protocols)
			srv.Protocols.SetHTTP2(true)
		}
		if s.deaf {
			srv.TLSNextProto = map[string]func(*http.Server, *tls.Conn, http.Handler){
				"h2": func(_ *http.Server, conn *tls.Conn, _ http.Handler) { conn.Close() },
			}
		}
		go func() { _ = srv.Serve(wrap(ln)) }()
		t.Cleanup(func() { srv.Close() })
		return ln.Addr().String()
	}
	switch {
	case s.old:
	case s.no1:
		s.tls.NextProtos = []string{"h2"}
	case s.no2:
		s.tls.NextProtos = []string{"http/1.1"}
	default:
		s.tls.NextProtos = []string{"h2", "http/1.1"}
	}
	if s.sites != nil {
		s.tls.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			config := s.tls.Clone()
			config.GetConfigForClient, config.ClientAuth = nil, s.sites[hello.ServerName].clients
			if curves := s.sites[hello.ServerName].curves; curves != nil {
				config.CurvePreferences = curves
			}
			return config, nil
		}
	}
	s.https = listen(func(ln net.Listener) net.Listener { return tls.NewListener(ln, s.tls) }, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case s.strict && r.TLS.ServerName != r.Host:
			w.WriteHeader(http.StatusMisdirectedRequest)
			return
		case s.listed != nil && !slices.Contains(s.listed, r.Host):
			hangsUp(w, r)
			return
		case slices.Contains(s.denied, r.URL.Path):
			w.WriteHeader(http.StatusForbidden)
			return
		case s.sites != nil:
			site, known := s.sites[r.Host]
			staff := strings.HasPrefix(r.URL.Path, "/admin/")
			switch {
			case !known, site.health && r.URL.Path != "/healthz":
				hangsUp(w, r)
				return
			case r.URL.Path == "/healthz" && site.down:
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			case r.URL.Path == "/healthz":
			case staff && site.staff, !staff && site.kiosk:
				w.WriteHeader(http.StatusOK)
				return
			}
		}
		for _, value := range s.hsts {
			w.Header().Add("Strict-Transport-Security", value)
		}
		if s.h3 {
			w.Header().Set("Alt-Svc", `h3=":443"; ma=2592000`)
		}
		if r.URL.Path != "/healthz" {
			http.NotFound(w, r)
		} else if s.down {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}, true)
	if s.noPlain {
		// A socket bound and never listening refuses connections and keeps
		// its port, which a closed listener's port does not: another test
		// running beside this one could listen on it.
		fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { syscall.Close(fd) })
		if err := syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
			t.Fatal(err)
		}
		bound, err := syscall.Getsockname(fd)
		if err != nil {
			t.Fatal(err)
		}
		s.plain = net.JoinHostPort("127.0.0.1", strconv.Itoa(bound.(*syscall.SockaddrInet4).Port))
		return
	}
	answer := s.answer
	if answer == nil {
		answer = redirects(http.StatusMovedPermanently, "")
	}
	s.plain = listen(func(ln net.Listener) net.Listener { return ln }, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case !s.forwards && strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/"):
			// No ACME client is listening.
			w.WriteHeader(http.StatusBadGateway)
		case s.listed != nil && !s.open80 && !slices.Contains(s.listed, r.Host):
			hangsUp(w, r)
		default:
			answer(w, r)
		}
	}, false)
}

func TestIdentityChecksThatAPublicCertificateIsStillTrusted(t *testing.T) {
	t.Parallel()
	// Dated around the real time, which Verify checks against.
	now := time.Now()
	valid := func(c *x509.Certificate) *x509.Certificate {
		c.NotBefore, c.NotAfter = now.Add(-time.Hour), now.Add(time.Hour)
		return c
	}
	ca := &testCA{rootKey: ecKey(t), middleKey: ecKey(t)}
	ca.root = ca.sign(t, valid(&x509.Certificate{Subject: pkix.Name{CommonName: "Test Root"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}), nil, ca.rootKey, ca.rootKey.Public())
	ca.middle = ca.sign(t, valid(&x509.Certificate{Subject: pkix.Name{CommonName: "Test Intermediate"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}), ca.root, ca.rootKey, ca.middleKey.Public())
	leaf := ca.sign(t, valid(&x509.Certificate{DNSNames: []string{acmeName}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}), ca.middle, ca.middleKey, ecKey(t).Public())
	folder := t.TempDir()
	roots, others := filepath.Join(folder, "roots.pem"), filepath.Join(folder, "others.pem")
	other := newCA(t, "Other Intermediate")
	for path, root := range map[string]*x509.Certificate{roots: ca.root, others: other.root} {
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	installed := []*x509.Certificate{ca.middle}
	for _, c := range []struct {
		what, public, roots, problem string
		// chain is what the web server serves after the leaf.
		chain []*x509.Certificate
	}{
		{"a private certificate, pinned alone", "", "", "", installed},
		{"a private certificate served without its chain", "", "", "serves a certificate chain other than the installed one", nil},
		{"a private certificate served with another authority's chain", "", "", "serves a certificate chain other than the installed one",
			[]*x509.Certificate{other.middle}},
		{"a public certificate under the configured roots", acmeName, roots, "", installed},
		{"a public certificate for another name", "other.example.net", roots, "not trusted for other.example.net", installed},
		{"a public certificate under roots that do not hold its root", acmeName, others, "not trusted for " + acmeName, installed},
		{"a public certificate under the system's roots", acmeName, "", "not trusted for " + acmeName, installed},
		{"a file of roots that is gone", acmeName, filepath.Join(folder, "gone.pem"), "failed to read the trusted roots", installed},
	} {
		served := tls.ConnectionState{PeerCertificates: append([]*x509.Certificate{leaf}, c.chain...)}
		p := &prober{e: expect{Leaf: leaf.Raw, Chain: [][]byte{ca.middle.Raw}, Public: c.public, Roots: c.roots}}
		err := p.identity(served)
		if c.problem == "" && err != nil || c.problem != "" && (err == nil || !strings.Contains(err.Error(), c.problem)) {
			t.Errorf("%s: the identity check returned %v, want an error containing %q", c.what, err, c.problem)
		}
	}
}

// The second connection resumes the session of the first, or the check that
// a resumed session keeps to the policy would look at none. A session resumed
// with a group the policy leaves out is a web server that still accepts what
// the choices took away.
func TestVerifyResumesASession(t *testing.T) {
	t.Parallel()
	bundle, err := certs.SelfSigned([]string{"visitor.example.com"}, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var resumed atomic.Int32
	s := server{tls: &tls.Config{MinVersion: tls.VersionTLS13, VerifyConnection: func(cs tls.ConnectionState) error {
		if cs.DidResume {
			resumed.Add(1)
		}
		return nil
	}}}
	s.start(t, bundle)
	for _, c := range []struct {
		what    string
		groups  []string
		problem string
	}{
		{"a group the policy holds", []string{"x25519"}, ""},
		{"a group the policy leaves out", []string{"secp256r1"}, "A resumed session negotiated x25519, which the policy does not allow."},
	} {
		before := resumed.Load()
		p := &prober{ctx: t.Context(), e: expect{Host: "visitor.example.com", Address: s.https, Leaf: bundle.Leaf.Raw,
			Effective: system.Effective{Groups: c.groups}}}
		if problem := p.resumed([]tls.CurveID{tls.X25519}); problem != c.problem || resumed.Load()-before != 1 {
			t.Errorf("two connections with one session cache and %s: problem %q, %d resumed, want %q and 1", c.what, problem, resumed.Load()-before, c.problem)
		}
	}
}

func TestVerifyComparesWhatIsServedWithThePolicy(t *testing.T) {
	t.Parallel()
	bundle, err := certs.SelfSigned([]string{"visitor.example.com"}, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	other, _ := certs.SelfSigned([]string{"visitor.example.com"}, "", time.Now())
	defaults := []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}
	ecdsa := []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384}
	tls12 := system.Defaults().Web
	tls12.TLS12, tls12.Suites = true, []string{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"}
	// The RSA suite cannot be used with the ECDSA certificate served here.
	both := system.Defaults().Web
	both.TLS12, both.Suites = true, []string{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}
	off := system.Defaults().Web
	off.HTTP = system.HTTPOff
	h3 := system.Defaults().Web
	h3.HTTP3 = true
	no1, no2 := system.Defaults().Web, system.Defaults().Web
	no1.NoHTTP1, no2.NoHTTP2 = true, true
	for _, c := range []struct {
		what    string
		choices system.Web
		server  server
		served  *certs.Bundle
		problem string
	}{
		{"the defaults", system.Defaults().Web,
			server{tls: &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: defaults}}, nil, ""},
		{"TLS 1.2 accepted while it is off", system.Defaults().Web,
			server{tls: &tls.Config{MinVersion: tls.VersionTLS12, CurvePreferences: defaults}}, nil, "A TLS 1.2 client connected"},
		{"a group the policy leaves out", system.Defaults().Web,
			server{tls: &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: append(defaults, tls.CurveP521)}}, nil,
			"A client that offers only secp521r1 connected"},
		{"a group the policy holds and the server lacks", system.Defaults().Web,
			server{tls: &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: defaults[1:]}}, nil,
			"A client that supports a hybrid group negotiated"},
		{"another certificate", system.Defaults().Web,
			server{tls: &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: defaults}}, other,
			"serves a certificate other than the installed one"},
		{"TLS 1.2 with the chosen suite", tls12,
			server{tls: &tls.Config{MinVersion: tls.VersionTLS12, CurvePreferences: defaults, CipherSuites: ecdsa[:1]}}, nil, ""},
		{"TLS 1.2 with a suite left out", tls12,
			server{tls: &tls.Config{MinVersion: tls.VersionTLS12, CurvePreferences: defaults, CipherSuites: ecdsa}}, nil,
			"offers only TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 connected"},
		{"TLS 1.2 with a chosen suite that does not fit the certificate's key", both,
			server{tls: &tls.Config{MinVersion: tls.VersionTLS12, CurvePreferences: defaults, CipherSuites: ecdsa[:1]}}, nil, ""},
		{"port 80 off and closed", off,
			server{tls: &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: defaults}, noPlain: true}, nil, ""},
		{"port 80 off but open", off,
			server{tls: &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: defaults}}, nil, "Port 80 accepts connections"},
		{"port 80 on but closed", system.Defaults().Web,
			server{tls: &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: defaults}, noPlain: true}, nil, "Port 80 does not accept"},
		{"port 80 redirecting with 308", system.Defaults().Web,
			server{tls: &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: defaults}, answer: redirects(http.StatusPermanentRedirect, "")}, nil, ""},
		{"port 80 redirecting for now only", system.Defaults().Web,
			server{tls: &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: defaults}, answer: redirects(http.StatusFound, "")}, nil,
			"Port 80 does not redirect to HTTPS."},
		{"port 80 redirecting to another host", system.Defaults().Web,
			server{tls: &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: defaults},
				answer: redirects(http.StatusMovedPermanently, "https://other.example.com")}, nil, "Port 80 does not redirect to HTTPS."},
		{"port 80 answering no HTTP", system.Defaults().Web,
			server{tls: &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: defaults}, answer: hangsUp}, nil,
			"Port 80 does not redirect to HTTPS."},
		{"HTTP/3 on and advertised", h3,
			server{tls: &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: defaults}, h3: true}, nil, ""},
		{"HTTP/3 on but not advertised", h3,
			server{tls: &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: defaults}}, nil, "HTTP/3 is enabled, but not advertised."},
		{"no HTTP/1.1", no1,
			server{tls: &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: defaults}, no1: true}, nil, ""},
		{"no HTTP/1.1, but spoken", no1,
			server{tls: &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: defaults}}, nil, "HTTP/1.1 is disabled, but a client that offers it alone was answered with 200."},
		{"no HTTP/2", no2,
			server{tls: &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: defaults}, no2: true}, nil, ""},
	} {
		t.Run(c.what, func(t *testing.T) {
			t.Parallel()
			served := bundle
			if c.served != nil {
				served = c.served
			}
			choices, err := c.choices.Clean()
			if err != nil {
				t.Fatal(err)
			}
			c.server.hsts = []string{choices.StrictTransport()}
			c.server.start(t, served)
			next, err := choices.Resolve(system.Capabilities{}, bundle.Leaf)
			if err != nil {
				t.Fatal(err)
			}
			e := expected(choices, next, append(chainOf(Paths{}), bundle.Leaf))
			e.Host, e.Address, e.Plain = "visitor.example.com", c.server.https, c.server.plain
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			v := verify(ctx, e)
			if c.problem == "" && v.Problem != "" || !strings.Contains(v.Problem, c.problem) {
				t.Errorf("the problem is %q, want one that contains %q", v.Problem, c.problem)
			}
			if c.problem == "" && (v.Version != "TLS 1.3" || v.Group != "x25519mlkem768" || len(v.Fingerprint) != 64 || v.Checks < 10) {
				t.Errorf("the proof showed %+v, want TLS 1.3 with x25519mlkem768, the leaf's fingerprint and at least ten checks", v)
			}
		})
	}
}

// The proof makes real requests for what a handshake does not show: the
// Strict-Transport-Security header over HTTP/1.1 and HTTP/2, no answer over
// the one of them that is taken away, a hostname that is not listed, a Host
// header that is not the connection's server name, and port 80 in each of its
// settings. Without HTTP/1.1 the requests are made over HTTP/2. A web server
// that does otherwise than the choices say is reported, and requests are
// counted apart from handshakes.
func TestVerifyChecksHeadersHostnamesAndPort80(t *testing.T) {
	t.Parallel()
	bundle, err := certs.SelfSigned([]string{"visitor.example.com"}, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	with := func(edit func(*system.Web)) system.Web {
		w := system.Defaults().Web
		edit(&w)
		return w
	}
	plain := with(func(*system.Web) {})
	day := with(func(w *system.Web) { w.HSTSAge = 86400 })
	unset := with(func(w *system.Web) { w.HSTS = system.HSTSOff })
	listed := with(func(w *system.Web) { w.Restrict, w.Names = true, []string{"visitor.example.com"} })
	strict := with(func(w *system.Web) { w.StrictSNI = true })
	challenges := with(func(w *system.Web) { w.HTTP = system.HTTPChallenges })
	no1 := with(func(w *system.Web) { w.NoHTTP1 = true })
	no2 := with(func(w *system.Web) { w.NoHTTP2 = true })
	listed2 := with(func(w *system.Web) {
		w.NoHTTP1, w.StrictSNI, w.Restrict, w.Names = true, true, true, []string{"visitor.example.com"}
	})
	names := []string{"visitor.example.com"}
	located := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://"+r.Host+r.URL.RequestURI())
		w.WriteHeader(http.StatusNotFound)
	}
	pathOnly := func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://"+r.Host+r.URL.Path, http.StatusMovedPermanently)
	}
	for _, c := range []struct {
		what    string
		choices system.Web
		server  server
		// header is what the server sends in place of the choices' header,
		// and earlier makes the configuration an earlier release's.
		header   []string
		earlier  bool
		requests int
		checks   int
		problem  string
	}{
		{"the header of an installation set up by an earlier release", plain.Earlier(), server{}, nil, false, 5, 3, ""},
		{"a header of one day", day, server{}, nil, false, 5, 3, ""},
		{"HSTS off", unset, server{}, nil, false, 5, 3, ""},
		{"no header", plain, server{}, []string{}, false, 0, 0, `The Strict-Transport-Security header over HTTP/1.1 is "", not "max-age=31536000".`},
		{"the header twice", plain, server{}, []string{"max-age=31536000", "max-age=31536000"}, false, 0, 0,
			`The Strict-Transport-Security header over HTTP/1.1 is "max-age=31536000, max-age=31536000", not "max-age=31536000".`},
		{"the header of other choices", unset, server{}, []string{"max-age=31536000"}, false, 0, 0,
			`The Strict-Transport-Security header over HTTP/1.1 is "max-age=31536000", not "max-age=0".`},
		{"a server without HTTP/2", plain, server{old: true}, nil, false, 0, 0,
			"The health route could not be reached over HTTP/2 through the verified connection: the web server chose no protocol for a client that offers only HTTP/2"},
		{"a server that refuses HTTP/2", plain, server{no2: true}, nil, false, 0, 0,
			"The health route could not be reached over HTTP/2 through the verified connection: "},
		{"a service that is down", plain, server{down: true}, nil, false, 0, 0, "The health route answered 503 over HTTP/1.1 through the verified connection."},
		{"a server that does not answer over HTTP/2", plain, server{deaf: true}, nil, false, 0, 0,
			"The health route was not answered over HTTP/2 through the verified connection."},
		{"a server that does not answer over HTTP/1.1", plain, server{no1: true}, nil, false, 0, 0,
			"The health route was not answered over HTTP/1.1 through the verified connection."},
		// A connection that offers the version taken away is made, or tried,
		// and gets no answer.
		{"no HTTP/1.1", no1, server{no1: true}, nil, false, 5, 3, ""},
		{"no HTTP/1.1, but spoken", no1, server{}, nil, false, 0, 0, "HTTP/1.1 is disabled, but a client that offers it alone was answered with 200."},
		{"no HTTP/1.1, and no HTTP/2 either", no1, server{old: true}, nil, false, 0, 0, "HTTP/1.1 is disabled, but a client that offers it alone was answered with 200."},
		{"no HTTP/1.1, the service down", no1, server{no1: true, down: true}, nil, false, 0, 0, "The health route answered 503 over HTTP/2 through the verified connection."},
		{"no HTTP/1.1, the refusals over HTTP/2", listed2, server{no1: true, listed: names, strict: true}, nil, false, 7, 4, ""},
		{"no HTTP/1.1, a hostname that is not listed answered over HTTP/2", listed2, server{no1: true, strict: true}, nil, false, 0, 0,
			"A request for a hostname that is not listed was answered with 200."},
		{"no HTTP/2", no2, server{no2: true}, nil, false, 4, 3, ""},
		{"no HTTP/2, on a server that names no protocol", no2, server{old: true}, nil, false, 4, 3, ""},
		{"no HTTP/2, but spoken", no2, server{}, nil, false, 0, 0, "HTTP/2 is disabled, but a client that offers it alone was answered with 200."},
		{"listed hostnames only", listed, server{listed: names}, nil, false, 7, 4, ""},
		{"a hostname that is not listed, answered", listed, server{}, nil, false, 0, 0, "A request for a hostname that is not listed was answered with 200."},
		{"a matching server name required", strict, server{strict: true}, nil, false, 5, 3, ""},
		{"a server name that does not match, answered", strict, server{}, nil, false, 0, 0,
			"A request whose Host header is not its TLS server name was answered with 200, not refused with 421."},
		{"a server name required that the choices do not require", plain, server{strict: true}, nil, false, 0, 0,
			"A request whose Host header is not its TLS server name was answered with 421, although a matching server name is not required."},
		{"challenges only", challenges, server{answer: http.NotFound}, nil, false, 5, 3, ""},
		{"challenges only, but redirecting", challenges, server{}, nil, false, 0, 0, "Port 80 answers challenges only, but another request was answered with 301."},
		{"challenges only, but naming another address", challenges, server{answer: located}, nil, false, 0, 0,
			"Port 80 answers challenges only, but another request was answered with 404."},
		{"a redirect that drops the query", plain, server{answer: pathOnly}, nil, false, 0, 0,
			"Port 80 redirects to HTTPS without the path and the query of the request."},
		{"a redirect to another path", plain, server{answer: redirects(http.StatusMovedPermanently, "https://visitor.example.com/elsewhere")}, nil, true, 0, 0,
			"Port 80 does not redirect to HTTPS."},
		{"what an earlier release's proof required of port 80", plain.Earlier(), server{answer: pathOnly, forwards: true, strict: true}, nil, true, 4, 3, ""},
		{"the path of HTTP-01 validation redirected", plain, server{forwards: true}, nil, false, 0, 0,
			"Port 80 redirects the path of HTTP-01 validation, which the ACME client must answer."},
		{"a redirect for a hostname that is not listed", listed, server{listed: names, open80: true}, nil, false, 0, 0,
			"Port 80 answered a request for a hostname that is not listed with 301."},
		{"the same redirect by an earlier release's configuration", listed, server{listed: names, open80: true}, nil, true, 5, 4, ""},
	} {
		t.Run(c.what, func(t *testing.T) {
			t.Parallel()
			choices, err := c.choices.Clean()
			if err != nil {
				t.Fatal(err)
			}
			if c.server.hsts = c.header; c.header == nil {
				c.server.hsts = []string{choices.StrictTransport()}
			}
			c.server.tls = &tls.Config{MinVersion: tls.VersionTLS13}
			c.server.start(t, bundle)
			next, err := choices.Resolve(system.Capabilities{}, bundle.Leaf)
			if err != nil {
				t.Fatal(err)
			}
			e := expected(choices, next, append(chainOf(Paths{}), bundle.Leaf))
			e.Host, e.Address, e.Plain, e.Current = "visitor.example.com", c.server.https, c.server.plain, !c.earlier
			p := &prober{ctx: t.Context(), e: e}
			// A problem that ends in a colon goes on with the client's own
			// words.
			if problem := p.http(); problem != c.problem && (!strings.HasSuffix(c.problem, ": ") || !strings.HasPrefix(problem, c.problem)) {
				t.Errorf("the problem is %q, want %q", problem, c.problem)
			}
			if c.problem == "" && (p.requests != c.requests || p.checks != c.checks) {
				t.Errorf("the proof made %d requests on %d connections of its own over TLS, want %d on %d", p.requests, p.checks, c.requests, c.checks)
			}
		})
	}
}

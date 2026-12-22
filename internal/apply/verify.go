package apply

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/agentoranger/belvedere/internal/system"
)

// expect is what the web server must show to a client: the certificate
// files as root installed them, and the policy that the choices put in
// force.
type expect struct {
	// Host is the name the client asks for (SNI). Address is the web
	// server's HTTPS address and Plain its HTTP address, on the loopback
	// interface in a container.
	Host, Address, Plain string
	// Leaf and Chain are the installed certificate and the chain served
	// with it, in DER.
	Leaf  []byte
	Chain [][]byte
	// Public is the name a publicly trusted certificate must be valid for,
	// checked against Roots, a PEM file of trusted roots, or the system's
	// without one; empty for a certificate from a private authority, which
	// the pinned leaf identifies instead.
	Public, Roots string
	Effective     system.Effective
	HTTP3         bool
	HTTPOff       bool
}

// goGroups maps the configuration's group names to Go's identifiers. Every
// group Go implements is here, the ones no Caddy accepts included, so that
// a group the policy leaves out is tried and must be refused.
var goGroups = map[string]tls.CurveID{
	"x25519mlkem768": tls.X25519MLKEM768, "secp256r1mlkem768": tls.SecP256r1MLKEM768,
	"secp384r1mlkem1024": tls.SecP384r1MLKEM1024, "mlkem1024": tls.MLKEM1024,
	"x25519": tls.X25519, "secp256r1": tls.CurveP256, "secp384r1": tls.CurveP384, "secp521r1": tls.CurveP521,
}

// groupName returns the configuration's name for a group Go negotiated.
func groupName(id tls.CurveID) string {
	for name, known := range goGroups {
		if known == id {
			return name
		}
	}
	return id.String()
}

func suiteID(name string) (uint16, bool) {
	for _, suite := range tls.CipherSuites() {
		if suite.Name == name {
			return suite.ID, true
		}
	}
	return 0, false
}

// prober makes the verification's connections and counts them.
type prober struct {
	ctx    context.Context
	e      expect
	checks int
}

// dial makes one TLS connection with the given settings and returns its
// state. The certificate is not checked against a pool here: the identity
// check compares it with the files root installed, byte for byte, which a
// private authority's certificate passes and anything else fails.
func (p *prober) dial(adjust func(*tls.Config)) (tls.ConnectionState, error) {
	p.checks++
	config := &tls.Config{
		ServerName: p.e.Host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"}, VerifyConnection: p.identity,
	}
	adjust(config)
	ctx, cancel := context.WithTimeout(p.ctx, 5*time.Second)
	defer cancel()
	conn, err := (&tls.Dialer{Config: config}).DialContext(ctx, "tcp", p.e.Address)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close()
	if config.ClientSessionCache != nil {
		// TLS 1.3 sends the session to resume after the handshake, so it
		// arrives with a read, ahead of what the server says first.
		_ = conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
		_, _ = conn.Read(make([]byte, 1))
	}
	return conn.(*tls.Conn).ConnectionState(), nil
}

// identity checks that the web server serves exactly the installed leaf and
// chain, and, for a public certificate, that the chain leads to a root the
// system trusts for the expected name.
func (p *prober) identity(cs tls.ConnectionState) error {
	served := cs.PeerCertificates
	if len(served) == 0 || !bytes.Equal(served[0].Raw, p.e.Leaf) {
		return errors.New("the web server serves a certificate other than the installed one")
	}
	if len(served)-1 != len(p.e.Chain) || slices.ContainsFunc(served[1:], func(c *x509.Certificate) bool {
		return !slices.ContainsFunc(p.e.Chain, func(der []byte) bool { return bytes.Equal(der, c.Raw) })
	}) {
		return errors.New("the web server serves a certificate chain other than the installed one")
	}
	if p.e.Public == "" {
		return nil
	}
	if err := trusted(served[0], served[1:], p.e.Public, p.e.Roots, time.Now()); err != nil {
		return fmt.Errorf("the certificate is not trusted for %s: %w", p.e.Public, err)
	}
	return nil
}

// trusted checks that a certificate for a server of that name chains to one
// of the authorities in the PEM file roots or, without one, to one the
// system trusts.
func trusted(leaf *x509.Certificate, chain []*x509.Certificate, name, roots string, now time.Time) error {
	options := x509.VerifyOptions{DNSName: name, CurrentTime: now, Intermediates: x509.NewCertPool()}
	for _, cert := range chain {
		options.Intermediates.AddCert(cert)
	}
	if roots != "" {
		text, err := os.ReadFile(roots)
		if err != nil {
			return fmt.Errorf("failed to read the trusted roots: %w", err)
		}
		options.Roots = x509.NewCertPool()
		options.Roots.AppendCertsFromPEM(text)
	}
	_, err := leaf.Verify(options)
	return err
}

// verify connects to the web server as clients of each kind would, and
// returns what it saw. The first check that fails ends it, and its reason
// is the result's Problem. A refusal the policy requires counts as passed.
func verify(ctx context.Context, e expect) system.Verification {
	p := &prober{ctx: ctx, e: e}
	v := system.Verification{At: time.Now()}
	v.Problem = p.run(&v)
	v.Checks = p.checks
	return v
}

func (p *prober) run(v *system.Verification) string {
	e := p.e.Effective
	all := make([]tls.CurveID, 0, len(goGroups))
	for _, id := range goGroups {
		all = append(all, id)
	}
	// A client that offers everything: what a current browser does.
	cs, err := p.dial(func(c *tls.Config) { c.CurvePreferences = all })
	if err != nil {
		return "A client that offers every key exchange group could not connect: " + err.Error()
	}
	sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
	v.Version, v.Group, v.Suite = tls.VersionName(cs.Version), groupName(cs.CurveID), tls.CipherSuiteName(cs.CipherSuite)
	v.Fingerprint = fmt.Sprintf("%X", sum[:])
	if cs.Version != tls.VersionTLS13 {
		return "A client that offers TLS 1.3 negotiated " + v.Version + "."
	}
	if e.Mode != system.PQCOff && slices.ContainsFunc(e.Groups, func(g string) bool { return strings.Contains(g, "mlkem") }) && !strings.Contains(v.Group, "mlkem") {
		return "A client that supports a hybrid group negotiated " + v.Group + "."
	}
	for _, name := range slices.Sorted(maps.Keys(goGroups)) {
		id := goGroups[name]
		cs, err := p.dial(func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{id} })
		switch on := slices.Contains(e.Groups, name); {
		case on && err != nil:
			return "A client that offers only " + name + " could not connect: " + err.Error()
		case on && cs.CurveID != id:
			return "A client that offers only " + name + " negotiated " + groupName(cs.CurveID) + "."
		case !on && err == nil:
			return "A client that offers only " + name + " connected, which the policy does not allow."
		}
	}
	if problem := p.tls12(); problem != "" {
		return problem
	}
	if problem := p.resumed(all); problem != "" {
		return problem
	}
	return p.http(all)
}

// tls12 checks TLS 1.2: refused when it is off, and when it is on, accepted
// with each enabled suite that fits the certificate and refused with each
// suite that is not enabled.
func (p *prober) tls12() string {
	e := p.e.Effective
	classical := []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}
	_, err := p.dial(func(c *tls.Config) { c.MaxVersion, c.CurvePreferences = tls.VersionTLS12, classical })
	if !e.TLS12 {
		if err == nil {
			return "A TLS 1.2 client connected, which the policy does not allow."
		}
		return ""
	}
	if err != nil {
		return "A TLS 1.2 client could not connect: " + err.Error()
	}
	leaf, err := x509.ParseCertificate(p.e.Leaf)
	if err != nil {
		return "The installed certificate cannot be read."
	}
	for _, suite := range system.Values(system.Suites) {
		id, known := suiteID(suite)
		if !known || !system.SuiteFits(suite, leaf) {
			continue
		}
		_, err := p.dial(func(c *tls.Config) {
			c.MaxVersion, c.CurvePreferences, c.CipherSuites = tls.VersionTLS12, classical, []uint16{id}
		})
		switch on := slices.Contains(e.Suites, suite); {
		case on && err != nil:
			return "A TLS 1.2 client that offers only " + suite + " could not connect: " + err.Error()
		case !on && err == nil:
			return "A TLS 1.2 client that offers only " + suite + " connected, which the policy does not allow."
		}
	}
	return ""
}

// resumed connects twice with one session cache. Whether the web server
// resumes is its own choice, but a resumed session must keep to the policy.
func (p *prober) resumed(all []tls.CurveID) string {
	cache := tls.NewLRUClientSessionCache(1)
	for range 2 {
		cs, err := p.dial(func(c *tls.Config) { c.CurvePreferences, c.ClientSessionCache = all, cache })
		if err != nil {
			return "A client resuming its session could not connect: " + err.Error()
		}
		if cs.DidResume && cs.CurveID != 0 && !slices.Contains(p.e.Effective.Groups, groupName(cs.CurveID)) {
			return "A resumed session negotiated " + groupName(cs.CurveID) + ", which the policy does not allow."
		}
	}
	return ""
}

// http checks what the HTTP side shows: the health route answered through
// the verified connection, HTTP/3 advertised exactly when it is on, and port
// 80 redirecting or closed.
func (p *prober) http(all []tls.CurveID) string {
	config := &tls.Config{ServerName: p.e.Host, InsecureSkipVerify: true, VerifyConnection: p.identity, CurvePreferences: all}
	address := p.e.Address
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: config, DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, address)
		}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()
	get := func(url string) (*http.Response, error) {
		p.checks++
		request, err := http.NewRequestWithContext(p.ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		response, err := client.Do(request)
		if err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
			response.Body.Close()
		}
		return response, err
	}
	response, err := get("https://" + p.e.Host + "/healthz")
	if err != nil {
		return "The health route could not be reached through the verified connection: " + err.Error()
	}
	if response.StatusCode != http.StatusOK {
		return fmt.Sprintf("The health route answered %d through the verified connection.", response.StatusCode)
	}
	if h3 := strings.Contains(response.Header.Get("Alt-Svc"), "h3="); h3 != p.e.HTTP3 {
		return map[bool]string{true: "HTTP/3 is advertised, but it is off.", false: "HTTP/3 is on, but not advertised."}[h3]
	}
	p.checks++
	dialer := net.Dialer{Timeout: 2 * time.Second}
	conn, err := dialer.DialContext(p.ctx, "tcp", p.e.Plain)
	if p.e.HTTPOff {
		if err == nil {
			conn.Close()
			return "Port 80 accepts connections, but it is off."
		}
		return ""
	}
	if err != nil {
		return "Port 80 does not accept connections: " + err.Error()
	}
	conn.Close()
	client.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, network, p.e.Plain)
	}
	response, err = get("http://" + p.e.Host + "/healthz")
	// Caddy's permanent redirect is 301, and 308 says the same.
	if err != nil || response.StatusCode != http.StatusMovedPermanently && response.StatusCode != http.StatusPermanentRedirect ||
		!strings.HasPrefix(response.Header.Get("Location"), "https://"+p.e.Host+"/") {
		return "Port 80 does not redirect to HTTPS."
	}
	return ""
}

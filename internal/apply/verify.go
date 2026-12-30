package apply

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/agentoranger/belvedere/internal/system"
)

// expect is what the web server must show to a client: the certificate
// files as root installed them, and the policy that the choices put in
// force.
type expect struct {
	// Host is the name the client asks the health route under (SNI): a
	// hostname of the first site, or system.HealthHost while a site requires
	// client certificates. Address is the web server's HTTPS address and
	// Plain its HTTP address, on the loopback interface in a container.
	Host, Address, Plain string
	// Sites are the groups of hostnames that the choices make, each asked
	// under one of its names.
	Sites []site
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
	// HTTP3 reports that HTTP/3 is on, and NoHTTP1 and NoHTTP2 that the
	// version is taken away from port 443.
	HTTP3, NoHTTP1, NoHTTP2 bool
	// Current reports that the configuration in force is the text that this
	// release writes for the choices. What only that text does is not expected
	// of an earlier release's, which serves until the root job's next run.
	Current bool
	// Open and Shut are addresses of the container itself, with port 443,
	// that must accept a connection and that must refuse one. Missing is a
	// selected address that the container does not have, with which the web
	// server cannot start.
	Open, Shut []string
	Missing    string
}

// site is one group of hostnames as the proof asks for it.
type site struct {
	// Host is a hostname of the group, or the name that every site answers
	// while no list restricts them.
	Host string
	// Staff and Kiosk report which audience's paths the hostnames serve, and
	// Clients is their client authentication.
	Staff, Kiosk bool
	Clients      string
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

// prober makes the verification's connections and requests and counts them.
type prober struct {
	ctx context.Context
	e   expect
	// host is the name that the checks of the TLS policy ask for, while it
	// is another than the expected Host.
	host             string
	checks, requests int
}

// dial makes one TLS connection with the given settings and returns its
// state. The certificate is not checked against a pool here: the identity
// check compares it with the files root installed, byte for byte, which a
// private authority's certificate passes and anything else fails.
func (p *prober) dial(adjust func(*tls.Config)) (tls.ConnectionState, error) {
	p.checks++
	config := &tls.Config{
		ServerName: bare(cmp.Or(p.host, p.e.Host)), InsecureSkipVerify: true, MinVersion: tls.VersionTLS12,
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
	v.Checks, v.Requests = p.checks, p.requests
	return v
}

func (p *prober) run(v *system.Verification) string {
	if p.e.Missing != "" {
		return "The selected address " + p.e.Missing + " is not an address of this server, and the web server does not start with it. " +
			"Give the server this address again, or restore the defaults as the operator reference describes for a web server lockout."
	}
	if problem := p.policy(v); problem != "" {
		return problem
	}
	// Every site has a TLS block of its own in the configuration, so each is
	// held to the policy under a name of its own. A site that requires a
	// client certificate completes the handshake of TLS 1.3 all the same,
	// and refuses afterwards.
	for _, s := range p.e.Sites {
		if s.Host == p.e.Host {
			continue
		}
		p.host = s.Host
		problem := p.policy(&system.Verification{})
		if p.host = ""; problem != "" {
			return "Under the hostname " + s.Host + ": " + problem
		}
	}
	return p.http()
}

// policy checks the TLS policy under the prober's host: the version, each
// key exchange group, TLS 1.2 and its suites, and a resumed session. It
// records in v what a client that offers everything negotiated.
func (p *prober) policy(v *system.Verification) string {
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
	if slices.ContainsFunc(e.Groups, system.Hybrid) && !system.Hybrid(v.Group) {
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
	return p.resumed(all)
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

// The names of the two requests that must be refused: one for a hostname
// that no list holds, and one whose Host header is not its connection's
// server name. The top-level domain is reserved, so neither is ever listed.
const (
	strangerHost = "stranger.invalid"
	mismatchHost = "mismatch.invalid"
)

// exchange sends one HTTP/1.1 request on a connection and returns the status
// code and headers of the answer, or 0 when the connection ended without one,
// which is how the web server refuses a request it does not answer.
func (p *prober) exchange(conn net.Conn, host, path string) (int, http.Header) {
	p.requests++
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, "GET "+path+" HTTP/1.1\r\nHost: "+host+"\r\nConnection: close\r\n\r\n"); err != nil {
		return 0, nil
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return 0, nil
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
	response.Body.Close()
	return response.StatusCode, response.Header
}

// secure makes one request on a TLS connection of its own, with a server name
// and a Host header that can differ, over HTTP/1.1 or, where that is taken
// away, over HTTP/2. The error is the connection's: without one, the web
// server's listener works, whatever it then answered.
func (p *prober) secure(name, host, path string) (int, http.Header, error) {
	return p.present(name, host, path, nil)
}

// present is secure for a client that presents a certificate, if it is given
// one. In TLS 1.3 the client's handshake ends before the web server judges
// the certificate, so a refusal is a connection that was made and a request
// that got no answer.
func (p *prober) present(name, host, path string, certificate *tls.Certificate) (int, http.Header, error) {
	return p.over(p.e.NoHTTP1, name, host, path, certificate)
}

// over is present on a connection that offers one HTTP version alone: HTTP/2
// if second, HTTP/1.1 otherwise. A web server without HTTP/1.1 completes the
// handshake of a client that offers it alone and names no protocol, as it
// does for a client that offers none, and then answers nothing. One without
// HTTP/2 refuses the handshake of a client that offers HTTP/2 alone.
func (p *prober) over(second bool, name, host, path string, certificate *tls.Certificate) (int, http.Header, error) {
	p.checks++
	offered, version := "http/1.1", system.HTTP1
	if second {
		offered, version = "h2", system.HTTP2
	}
	config := &tls.Config{ServerName: bare(name), InsecureSkipVerify: true, VerifyConnection: p.identity, NextProtos: []string{offered}}
	if certificate != nil {
		// Asked this way, the client presents the certificate whichever
		// authorities the web server names as acceptable.
		config.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return certificate, nil }
	}
	ctx, cancel := context.WithTimeout(p.ctx, 5*time.Second)
	defer cancel()
	conn, err := (&tls.Dialer{Config: config}).DialContext(ctx, "tcp", p.e.Address)
	if err != nil {
		return 0, nil, err
	}
	defer conn.Close()
	if protocol := conn.(*tls.Conn).ConnectionState().NegotiatedProtocol; protocol != offered && (second || protocol != "") {
		return 0, nil, fmt.Errorf("the web server chose %s for a client that offers only %s", cmp.Or(protocol, "no protocol"), version)
	}
	if !second {
		code, header := p.exchange(conn, host, path)
		return code, header, nil
	}
	// The transport speaks HTTP/2 on the connection that it is handed, which
	// has negotiated it.
	p.requests++
	transport := &http.Transport{ForceAttemptHTTP2: true, DisableKeepAlives: true,
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) { return conn, nil }}
	defer transport.CloseIdleConnections()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+path, nil)
	if err != nil {
		return 0, nil, err
	}
	response, err := transport.RoundTrip(request)
	if err != nil {
		return 0, nil, nil
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
	response.Body.Close()
	return response.StatusCode, response.Header, nil
}

// plain makes one request on port 80.
func (p *prober) plain(host, path string) (int, http.Header, error) {
	conn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(p.ctx, "tcp", p.e.Plain)
	if err != nil {
		p.requests++
		return 0, nil, err
	}
	defer conn.Close()
	code, header := p.exchange(conn, host, path)
	return code, header, nil
}

// healthy judges an answer of the health route through the web server: 200,
// with exactly the Strict-Transport-Security header in force, and HTTP/3
// advertised exactly when it is on.
func (p *prober) healthy(over string, code int, header http.Header) string {
	if code == 0 {
		return "The health route was not answered over " + over + " through the verified connection."
	}
	if code != http.StatusOK {
		return fmt.Sprintf("The health route answered %d over %s through the verified connection.", code, over)
	}
	if sent := header.Values("Strict-Transport-Security"); len(sent) != 1 || sent[0] != p.e.Effective.HSTS {
		return "The Strict-Transport-Security header over " + over + " is " + strconv.Quote(strings.Join(sent, ", ")) + ", not " + strconv.Quote(p.e.Effective.HSTS) + "."
	}
	if h3 := strings.Contains(header.Get("Alt-Svc"), "h3="); h3 != p.e.HTTP3 {
		return map[bool]string{true: "HTTP/3 is advertised, but it is disabled.", false: "HTTP/3 is enabled, but not advertised."}[h3]
	}
	return ""
}

// The sample paths of the two audiences that a network policy can refuse:
// the staff sign-in page and the kiosk's page. Both answer anyone the policy
// lets through, signed in or not. enrollPath is a path of the kiosk that a
// hostname of the staff pages does not redirect.
const (
	staffPath  = "/admin/login"
	kioskPath  = "/"
	enrollPath = "/enroll"
)

// audiences checks what a site answers to each audience's sample path. A
// site that does not serve an audience must answer 404. One that serves it
// is checked for the audience's networks with the one address that the root
// job has, the loopback address: where a list does not hold it, the path must
// answer 403, and where a list holds it, or there is none, it must not; that
// asks nothing while neither audience is restricted. A site that requires a
// client certificate shows none of this to the root job, which holds none.
func (p *prober) audiences(s site) string {
	e := p.e.Effective
	if s.Clients == system.ClientsRequired {
		return ""
	}
	loopback := netip.MustParseAddr(system.Loopback)
	for _, audience := range []struct {
		what, path, other string
		served            bool
		list              []string
	}{{"the staff pages", staffPath, staffPath, s.Staff, e.Staff}, {"the kiosk", kioskPath, enrollPath, s.Kiosk, e.Guests}} {
		if !audience.served {
			switch code, _, err := p.secure(s.Host, s.Host, audience.other); {
			case err != nil:
				return "The hostnames of " + audience.what + " were not verified: " + err.Error()
			case code != http.StatusNotFound:
				return fmt.Sprintf("A request to %s under the hostname %s, which serves the other audience alone, was answered with %d, not with 404.", audience.what, s.Host, code)
			}
			continue
		}
		if e.Staff == nil && e.Guests == nil {
			continue
		}
		refused := audience.list != nil && !system.Covers(audience.list, loopback)
		switch code, _, err := p.secure(s.Host, s.Host, audience.path); {
		case err != nil:
			return "The networks of " + audience.what + " were not verified: " + err.Error()
		case refused && code != http.StatusForbidden:
			return fmt.Sprintf("A request to %s from an address that is not listed was answered with %d, not refused with 403.", audience.what, code)
		case !refused && (code == http.StatusForbidden || code == 0):
			return fmt.Sprintf("A request to %s from an address that its networks hold, or that no list restricts, was refused.", audience.what)
		}
	}
	return ""
}

// stranger returns a certificate for a client that no authority issued: the
// root job holds no certificate that the web server trusts, so that nothing
// on the container opens a site to it.
func stranger() (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "verification"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// clients checks a site's client authentication from the outside of its
// trust: a client without a certificate is answered exactly where one is
// optional, and a client with a certificate that no trusted authority issued
// is never answered. That a trusted certificate is accepted is not checked
// here: a browser that holds one confirms the change.
func (p *prober) clients(s site) string {
	if s.Clients == "" {
		return ""
	}
	unknown, err := stranger()
	if err != nil {
		return "The client certificates of " + s.Host + " were not verified: " + err.Error()
	}
	for _, client := range []struct {
		what        string
		certificate *tls.Certificate
	}{{"without a certificate", nil}, {"with a certificate that no trusted authority issued", unknown}} {
		code, _, err := p.present(s.Host, s.Host, "/healthz", client.certificate)
		refused := s.Clients == system.ClientsRequired || client.certificate != nil
		switch {
		case err != nil:
			return "A client " + client.what + " could not connect to " + s.Host + ", so its refusal was not seen: " + err.Error()
		case refused && code != 0:
			return fmt.Sprintf("A client %s was answered with %d under the hostname %s, not refused.", client.what, code, s.Host)
		case !refused && code == 0:
			return "A client " + client.what + " was refused under the hostname " + s.Host + ", where a certificate is optional."
		case !refused && code != http.StatusOK:
			return fmt.Sprintf("A client %s was answered with %d under the hostname %s, where a certificate is optional.", client.what, code, s.Host)
		}
	}
	return ""
}

// listed returns a hostname that the web server answers as a site, which
// the health route's own name is not while a site requires client
// certificates.
func (p *prober) listed() string {
	if len(p.e.Sites) > 0 {
		return p.e.Sites[0].Host
	}
	return p.e.Host
}

// sockets checks where the web server listens, at the container's own
// addresses alone: each that the choices select accepts a connection, and
// each that they leave out refuses one.
func (p *prober) sockets() string {
	reach := func(address string) bool {
		conn, err := (&net.Dialer{Timeout: 2 * time.Second}).DialContext(p.ctx, "tcp", address)
		if err == nil {
			conn.Close()
		}
		return err == nil
	}
	for _, address := range p.e.Open {
		if !reach(address) {
			return "The web server does not listen on " + address + ", which is among its listening addresses."
		}
	}
	for _, address := range p.e.Shut {
		if reach(address) {
			return "The web server listens on " + address + ", which is not among its listening addresses."
		}
	}
	return ""
}

// http checks what the HTTP side shows: the health route over HTTP/1.1 and
// over HTTP/2, each on a connection that offers only that, and no answer over
// one that is taken away; a request for a hostname that is not listed; a
// request whose Host header is not its connection's server name; and port 80.
func (p *prober) http() string {
	e := p.e.Effective
	for _, version := range []struct {
		name        string
		second, off bool
	}{{system.HTTP1, false, p.e.NoHTTP1}, {system.HTTP2, true, p.e.NoHTTP2}} {
		code, header, err := p.over(version.second, p.e.Host, p.e.Host, "/healthz", nil)
		switch {
		case version.off && code != 0:
			return fmt.Sprintf("%s is disabled, but a client that offers it alone was answered with %d.", version.name, code)
		case version.off:
		case err != nil:
			return "The health route could not be reached over " + version.name + " through the verified connection: " + err.Error()
		default:
			if problem := p.healthy(version.name, code, header); problem != "" {
				return problem
			}
		}
	}
	if e.Restrict {
		// A refusal is seen only on a connection that was made: one that
		// fails says that the listener is broken, not that it refuses.
		if code, _, err := p.secure(strangerHost, strangerHost, "/healthz"); err != nil {
			return "A client that names a hostname that is not listed could not connect, so the refusal was not seen: " + err.Error()
		} else if code != 0 {
			return fmt.Sprintf("A request for a hostname that is not listed was answered with %d.", code)
		}
	}
	switch code, _, err := p.secure(p.e.Host, mismatchHost, "/healthz"); {
	case err != nil:
		return "A client whose Host header is not its TLS server name could not connect, so the answer was not seen: " + err.Error()
	case e.StrictSNI && code != http.StatusMisdirectedRequest:
		return fmt.Sprintf("A request whose Host header is not its TLS server name was answered with %d, not refused with 421.", code)
	case !e.StrictSNI && !e.Restrict && p.e.Current && code != http.StatusOK:
		return fmt.Sprintf("A request whose Host header is not its TLS server name was answered with %d, although a matching server name is not required.", code)
	}
	for _, s := range p.e.Sites {
		if problem := cmp.Or(p.clients(s), p.audiences(s)); problem != "" {
			return problem
		}
	}
	// The name kept for the container's own checks opens no page: it would
	// be a way around the certificate that the hostnames require.
	if slices.ContainsFunc(p.e.Sites, func(s site) bool { return s.Clients == system.ClientsRequired }) {
		for _, path := range []string{staffPath, kioskPath} {
			if code, _, err := p.secure(p.e.Host, p.e.Host, path); err != nil {
				return "The hostname of the health check was not verified: " + err.Error()
			} else if code != 0 {
				return fmt.Sprintf("The hostname of the health check, %s, answered a request for %s with %d. It must answer the health route alone.", p.e.Host, path, code)
			}
		}
	}
	if problem := p.sockets(); problem != "" {
		return problem
	}
	return p.port80()
}

// port80 checks port 80 in each of its settings: closed; answering only the
// challenge path; or redirecting to HTTPS with the path and the query, and
// with host restrictions only a request for a listed name.
func (p *prober) port80() string {
	e := p.e.Effective
	host := p.listed()
	code, header, err := p.plain(host, "/healthz?probe=1")
	if e.HTTP == system.HTTPOff {
		if err == nil {
			return "Port 80 accepts connections, but it is disabled."
		}
		return ""
	}
	if err != nil {
		return "Port 80 does not accept connections: " + err.Error()
	}
	// Caddy's permanent redirect is 301, and 308 says the same.
	moved := code == http.StatusMovedPermanently || code == http.StatusPermanentRedirect
	to, secure := header.Get("Location"), "https://"+host+"/healthz"
	switch {
	case e.HTTP == system.HTTPChallenges && (code != http.StatusNotFound || to != ""):
		return fmt.Sprintf("Port 80 answers challenges only, but another request was answered with %d.", code)
	case e.HTTP == "" && (!moved || !strings.HasPrefix(to, secure)):
		return "Port 80 does not redirect to HTTPS."
	case e.HTTP == "" && p.e.Current && to != secure+"?probe=1":
		return "Port 80 redirects to HTTPS without the path and the query of the request."
	}
	// An earlier release's configuration is held to what that release's own
	// proof required of port 80, which is the redirect alone.
	if !p.e.Current {
		return ""
	}
	if _, header, _ := p.plain(host, "/.well-known/acme-challenge/probe"); header.Get("Location") != "" {
		return "Port 80 redirects the path of HTTP-01 validation, which the ACME client must answer."
	}
	if e.HTTP == "" && e.Restrict {
		if code, _, _ := p.plain(strangerHost, "/healthz"); code != 0 {
			return fmt.Sprintf("Port 80 answered a request for a hostname that is not listed with %d.", code)
		}
	}
	return ""
}

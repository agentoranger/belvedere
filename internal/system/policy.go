package system

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/web"
)

// The modes of post-quantum key exchange. A request saved before the mode
// existed holds no mode, and its groups apply exactly as they were chosen.
const (
	PQCOff     = "off"
	PQCPrefer  = "prefer"
	PQCRequire = "require"
)

// FIPSRequired is the one value of Web.FIPS besides off, which is empty.
const FIPSRequired = "required"

// ConfirmWithin is how long a change that may shut out the browser that
// asked for it waits for a browser's confirmation over the new settings,
// before the root job restores the settings before it.
const ConfirmWithin = 3 * time.Minute

// The settings of port 80 besides the default, empty, which redirects every
// request to HTTPS. HTTPOff opens no listener. HTTPChallenges answers only
// the HTTP-01 validation of certificates from Let's Encrypt, and every other
// request with 404.
const (
	HTTPOff        = "off"
	HTTPChallenges = "acme"
)

// The values of Web.HSTS. The empty value is neither: a request saved before
// the header was a choice sends the header its release sent, web.EarlierHSTS.
const (
	HSTSOn  = "on"
	HSTSOff = "off"
)

// Age is one choice for how long a browser keeps the HSTS policy.
type Age struct {
	Seconds int
	Label   string
}

// HSTSAges are the choices for the header's max-age. A month is 30 days, six
// months are 180, and a year is 365.
var HSTSAges = []Age{
	{3600, "1 hour"}, {86400, "1 day"}, {604800, "7 days"}, {2592000, "30 days"},
	{15552000, "6 months"}, {31536000, "1 year"}, {63072000, "2 years"},
}

// StrictTransport returns the value of the Strict-Transport-Security header
// that the choices put in force. Disabled is max-age=0, which makes a
// browser forget the policy.
func (w Web) StrictTransport() string {
	switch w.HSTS {
	case HSTSOff:
		return "max-age=0"
	case HSTSOn:
		if w.HSTSSubdomains {
			return "max-age=" + strconv.Itoa(w.HSTSAge) + "; includeSubDomains"
		}
		return "max-age=" + strconv.Itoa(w.HSTSAge)
	}
	return web.EarlierHSTS
}

// Earlier returns the choices with the header of an installation that an
// earlier release set up and on which nobody has chosen one.
func (w Web) Earlier() Web {
	w.HSTS, w.HSTSAge, w.HSTSSubdomains = "", 0, false
	return w
}

// Explicit returns the choices with the header of Earlier written out as the
// three choices that amount to it, as a page offers them. Clean stores those
// three as the header of Earlier again.
func (w Web) Explicit() Web {
	if w.HSTS == "" {
		w.HSTS, w.HSTSAge, w.HSTSSubdomains = HSTSOn, 63072000, true
	}
	return w
}

// Modes lists the modes of post-quantum key exchange with their labels.
var Modes = []Option{
	{PQCOff, "Disabled", "Classical key exchange only."},
	{PQCPrefer, "Preferred", "Use hybrid key exchange when supported."},
	{PQCRequire, "Required", "Require TLS 1.3 and hybrid key exchange."},
}

// HeaderTimeouts and IdleTimeouts are the choices, in seconds, for how long
// the web server waits for a request's headers and keeps an idle connection
// open. Zero leaves Caddy's own default. Neither limits a request's body or
// its response, so uploads, the export and a backup's download keep their
// own limits.
var (
	HeaderTimeouts = []int{0, 10, 30, 60}
	IdleTimeouts   = []int{0, 30, 120, 300}
)

// Hybrid reports whether a group is a post-quantum hybrid. Go 1.27
// implements all three; whether the installed Caddy accepts a name is a
// capability the root job finds out (Capabilities).
func Hybrid(group string) bool {
	return strings.Contains(group, "mlkem")
}

// fipsGroups and fipsSuites are the key exchange groups and TLS 1.2 cipher
// suites that Go's TLS stack allows in FIPS 140-3 mode (crypto/tls,
// defaults_fips140.go): every hybrid that has ML-KEM as its approved part,
// the NIST curves, and the suites with AES-GCM. X25519 alone and
// ChaCha20-Poly1305 are not approved.
var (
	fipsGroups = []string{"x25519mlkem768", "secp256r1mlkem768", "secp384r1mlkem1024", "secp256r1", "secp384r1", "secp521r1"}
	fipsSuites = []string{
		"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
		"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
	}
)

// FIPSAllows reports whether FIPS 140-3 mode allows a key exchange group or
// TLS 1.2 cipher suite, so the page explains what Resolve refuses.
func FIPSAllows(value string) bool {
	return slices.Contains(fipsGroups, value) || slices.Contains(fipsSuites, value)
}

// Capabilities is what the root job found that the installed web server
// can do. The page offers, and the root job writes, only what is in it.
type Capabilities struct {
	// Caddy is the program's version, and Go the version of Go that built
	// it, as `caddy build-info` reports.
	Caddy string `json:"caddy,omitempty"`
	Go    string `json:"go,omitempty"`
	// Build is the name the update run gave its build of the program, or
	// empty for Alpine's, and SHA256 the digest of the program's file.
	Build  string `json:"build,omitempty"`
	SHA256 string `json:"sha256,omitempty"`
	// Groups and Suites are the values of the lists above that `caddy
	// validate` accepted, in list order.
	Groups []string `json:"groups"`
	Suites []string `json:"suites"`
	// Module is the version of the Go Cryptographic Module that Caddy was
	// built with (GOFIPS140), or empty for Go's development module, which no
	// certificate covers.
	Module string `json:"module,omitempty"`
	// At is when the program last answered every question. Unsure are the
	// values of the two lists about which it gave no definite answer: its
	// validation neither accepted the name nor refused it by name. Problem is
	// why the last attempt to ask did not finish; with it, the rest is what
	// an earlier attempt found for the same program, or nothing.
	At      time.Time `json:"at,omitzero"`
	Unsure  []string  `json:"unsure,omitempty"`
	Problem string    `json:"problem,omitempty"`
}

// The three states of what is known of the web server's program.
const (
	// CapabilitiesUnknown: the program has not answered, and the lists of
	// Caddy 2.11 are assumed.
	CapabilitiesUnknown = "unknown"
	// CapabilitiesStale: the program answered, and a later attempt to ask it
	// again did not finish.
	CapabilitiesStale = "stale"
	// CapabilitiesConfirmed: the program answered every question when it was
	// last asked.
	CapabilitiesConfirmed = "confirmed"
)

// State returns which of the three states the capabilities are in.
func (c Capabilities) State() string {
	switch {
	case !c.Known():
		return CapabilitiesUnknown
	case c.Problem != "":
		return CapabilitiesStale
	}
	return CapabilitiesConfirmed
}

// Known reports whether the root job has reported the capabilities. Until
// it has, the static lists of Caddy 2.11 apply.
func (c Capabilities) Known() bool { return len(c.Groups) > 0 }

// staticCapabilities are the groups and suites that Caddy 2.11.9 accepts,
// verified in the lab with `caddy validate`.
var staticCapabilities = Capabilities{
	Groups: []string{"x25519mlkem768", "x25519", "secp256r1", "secp384r1", "secp521r1"},
	Suites: Values(Suites),
}

// Assumed returns the capabilities, or those of Caddy 2.11 until they are
// known.
func (c Capabilities) Assumed() Capabilities {
	if c.Known() {
		return c
	}
	return staticCapabilities
}

// Module is a version of the Go Cryptographic Module that NIST's
// Cryptographic Module Validation Program has validated.
type Module struct {
	// Version is the version as a build records it (GOFIPS140), exactly. It
	// also names the archive in Go's lib/fips140 that a build takes the
	// module from, and Archive is that archive's SHA-256 digest.
	Version, Archive string
	// Certificate is the number of the CMVP certificate.
	Certificate string
}

// Validated lists the validated modules, newest first, with the digest that
// section 11.1 of each certificate's security policy states (read
// 2026-12-25). It is maintained by hand, after reading a new certificate's
// status and policy: nothing found at run time is trusted. The web server is
// built with the first one that the installed Go carries.
var Validated = []Module{
	{"v1.26.0-cd900eea", "9d85129ac28dfceee1634777673d2f712557d16da31534e608dd36a507be2912", "5581"},
	{"v1.0.0-c2097c7c", "daf3614e0406f67ae6323c902db3f953a1effb199142362a039e7526dfb9368b", "5247"},
}

// FIPSReady returns why FIPS mode cannot be required with these
// capabilities, or "" if it can: with a Caddy whose build records a
// validated module. The root job checks after a restart that the module runs
// in its approved mode; that the platform is one the module's security
// policy names stays the operator's attestation.
func (c Capabilities) FIPSReady() string {
	switch {
	case !c.Known():
		return "Caddy's capabilities are not known yet."
	case c.Module == "":
		return "Caddy has no validated FIPS module."
	case c.Certificate() == "":
		return "FIPS module " + c.Module + " is not validated."
	}
	return ""
}

// Certificate returns the CMVP certificate number of the module the
// capabilities name, or "" if it has none. The whole version must match: one
// without its suffix, or with another, can be an earlier iteration.
func (c Capabilities) Certificate() string {
	for _, m := range Validated {
		if m.Version == c.Module {
			return m.Certificate
		}
	}
	return ""
}

// The HTTP versions, as the page, the policy in force and the proof name
// them.
const (
	HTTP1 = "HTTP/1.1"
	HTTP2 = "HTTP/2"
	HTTP3 = "HTTP/3"
)

// Effective is the policy that a set of choices puts in force, as the page
// shows it and the web server's configuration states it.
type Effective struct {
	// Mode is the post-quantum mode in force: the chosen one, or for a
	// request saved before the mode existed, the one its groups amount to.
	Mode   string
	FIPS   bool
	TLS12  bool
	Groups []string
	// Suites are the TLS 1.2 cipher suites, and TLS13 the suites of TLS
	// 1.3, which Go chooses itself and no setting changes.
	Suites []string
	TLS13  []string
	// Protocols are the HTTP versions, and Ports the ports the web server
	// listens on.
	Protocols []string
	Ports     []string
	// HTTP is the setting of port 80, and HSTS the value of the
	// Strict-Transport-Security header.
	HTTP, HSTS string
	// Restrict limits the hostnames answered to Names, and StrictSNI refuses
	// a request whose Host header is not the TLS server name.
	Restrict  bool
	Names     []string
	StrictSNI bool
	// Staff and Guests are the networks that each audience is restricted
	// to, or nil for all networks. Proxies are the proxies whose
	// X-Forwarded-For header names the client, and Binds the addresses
	// listened on (Web.Binds), or nil for every address.
	Staff, Guests, Proxies, Binds []string
	// Listen is the choice of listening addresses, and Addresses the
	// selected ones, for the page.
	Listen    string
	Addresses []string
	// Split reports that each hostname serves one audience: StaffNames the
	// staff pages and KioskNames the kiosk.
	Split                  bool
	StaffNames, KioskNames []string
	// StaffClients and KioskClients are the client authentication of the
	// hostnames that serve each audience, the same for both while they share
	// their hostnames. StaffTrust and KioskTrust are the authorities that a
	// client's certificate is verified against there, by fingerprint.
	StaffClients, KioskClients string
	StaffTrust, KioskTrust     []string
}

// RequireFIPS returns the choices with FIPS mode required, without the groups
// and suites that the mode does not allow.
func (w Web) RequireFIPS() Web {
	refused := func(value string) bool { return !FIPSAllows(value) }
	w.FIPS = FIPSRequired
	w.Groups = slices.DeleteFunc(slices.Clone(w.Groups), refused)
	w.Suites = slices.DeleteFunc(slices.Clone(w.Suites), refused)
	return w
}

// mode returns the post-quantum mode that a list of groups amounts to.
func mode(groups []string) string {
	switch n := len(slices.DeleteFunc(slices.Clone(groups), Hybrid)); {
	case n == len(groups):
		return PQCOff
	case n == 0:
		return PQCRequire
	}
	return PQCPrefer
}

// Mode returns the post-quantum mode of the choices: the chosen one, or the
// one their groups amount to.
func (w Web) Mode() string {
	if w.PQC != "" {
		return w.PQC
	}
	return mode(w.Groups)
}

// checkModes rejects contradictory choices, which no capability of the web
// server changes. It names what to change.
func (w Web) checkModes() error {
	if w.PQC != "" && !slices.ContainsFunc(Modes, func(o Option) bool { return o.Value == w.PQC }) {
		return web.Problem("Unknown post-quantum mode.")
	}
	if w.FIPS != "" && w.FIPS != FIPSRequired {
		return web.Problem("Unknown FIPS mode.")
	}
	if w.HTTP != "" && w.HTTP != HTTPOff && w.HTTP != HTTPChallenges {
		return web.Problem("Unknown HTTP listener setting.")
	}
	if w.NoHTTP1 && w.NoHTTP2 {
		return web.Problem("HTTP/1.1 or HTTP/2 must be enabled. A browser connects over HTTP/3 only after one of them advertised it.")
	}
	listed := slices.ContainsFunc(HSTSAges, func(a Age) bool { return a.Seconds == w.HSTSAge })
	switch {
	case w.HSTS != "" && w.HSTS != HSTSOn && w.HSTS != HSTSOff, w.HSTS == "" && (w.HSTSAge != 0 || w.HSTSSubdomains):
		return web.Problem("Unknown HSTS setting.")
	case w.HSTS == HSTSOn && !listed, w.HSTS == HSTSOff && w.HSTSAge != 0 && !listed:
		return web.Problem("Max age must be one of the listed durations.")
	}
	if !slices.Contains(HeaderTimeouts, w.HeaderTimeout) || !slices.Contains(IdleTimeouts, w.IdleTimeout) {
		return web.Problem("Unknown timeout.")
	}
	hybrids := slices.ContainsFunc(w.Groups, Hybrid)
	classical := slices.ContainsFunc(w.Groups, func(g string) bool { return !Hybrid(g) })
	switch w.PQC {
	case PQCOff:
		if hybrids {
			return web.Problem("Post-quantum key exchange is Disabled, but a hybrid group is selected. Clear the hybrid group, or select Preferred or Required.")
		}
	case PQCPrefer:
		if !hybrids {
			return web.Problem("Post-quantum key exchange is Preferred, but no hybrid group is selected. Select one, or select Disabled.")
		}
		if !classical {
			return web.Problem("Post-quantum key exchange is Preferred, but no classical group is selected for clients without a hybrid group. Select one, or select Required.")
		}
	case PQCRequire:
		if classical {
			return web.Problem("Post-quantum key exchange is Required, but a classical group is selected. Clear the classical groups, or select Preferred.")
		}
		if w.TLS12 {
			return web.Problem("Post-quantum key exchange is Required, but TLS 1.2 is enabled. Select TLS 1.3 only: TLS 1.2 has no hybrid key exchange.")
		}
	}
	return nil
}

// Resolve returns the policy these choices put in force on a web server
// with the given capabilities and serving the given certificate, or why it
// cannot. The choices must already be clean. The page's save and preview and
// the root job, before it writes anything, all go through it. A selection
// the web server cannot honour is an error that names it, never dropped.
func (w Web) Resolve(caps Capabilities, leaf *x509.Certificate) (Effective, error) {
	caps = caps.Assumed()
	e := Effective{Mode: w.Mode(), FIPS: w.FIPS == FIPSRequired, TLS12: w.TLS12, Groups: w.Groups,
		HTTP: w.HTTP, HSTS: w.StrictTransport(), Restrict: w.Restrict, StrictSNI: w.StrictSNI}
	if w.Restrict {
		e.Names = w.Names
	}
	if w.AdminRestrict {
		e.Staff = w.AdminNetworks
	}
	if w.KioskRestrict {
		e.Guests = w.KioskNetworks
	}
	if w.TrustProxies {
		e.Proxies = w.Proxies
	}
	if e.Binds, e.Listen = w.Binds(), w.Listen; w.Listen == ListenSelected {
		e.Addresses = w.Addresses
	}
	if e.Split = w.Split; w.Split {
		e.StaffNames, e.KioskNames = w.AdminNames, w.KioskNames
	}
	for _, site := range w.Sites() {
		var trust []string
		if site.Clients != "" {
			for _, certificate := range site.Trusted {
				trust = append(trust, Print(certificate))
			}
		}
		if site.Staff {
			e.StaffClients, e.StaffTrust = site.Clients, trust
		}
		if site.Kiosk {
			e.KioskClients, e.KioskTrust = site.Clients, trust
		}
	}
	// One certificate serves every hostname, so a hostname that it does not
	// cover would meet a warning that the other audience's never shows.
	if bare := w.Uncovered(leaf); len(bare) > 0 {
		return e, web.Problem("The certificate does not cover " + strings.Join(bare, ", ") + ". Separate hostnames require one certificate that covers every listed hostname. " +
			"On the TLS Certificate page, import such a certificate or create a signing request for all of them, then save again.")
	}
	for _, group := range w.Groups {
		if slices.Contains(caps.Unsure, group) {
			return e, web.Problem("Caddy's support for the key exchange group " + label(Groups, group) + " is not determined yet. Select Refresh capabilities, then save again.")
		}
		if !slices.Contains(caps.Groups, group) {
			return e, web.Problem("Caddy does not support the key exchange group " + label(Groups, group) + ".")
		}
	}
	if w.TLS12 {
		e.Suites = w.Suites
		for _, suite := range w.Suites {
			if slices.Contains(caps.Unsure, suite) {
				return e, web.Problem("Caddy's support for the cipher suite " + suite + " is not determined yet. Select Refresh capabilities, then save again.")
			}
			if !slices.Contains(caps.Suites, suite) {
				return e, web.Problem("Caddy does not support the cipher suite " + suite + ".")
			}
		}
	}
	if e.FIPS {
		if why := caps.FIPSReady(); why != "" {
			return e, web.Problem("FIPS mode is unavailable: " + why)
		}
		for _, group := range w.Groups {
			if !FIPSAllows(group) {
				return e, web.Problem("FIPS mode does not allow the key exchange group " + label(Groups, group) + ".")
			}
		}
		for _, suite := range e.Suites {
			if !FIPSAllows(suite) {
				return e, web.Problem("FIPS mode does not allow the cipher suite " + suite + ".")
			}
		}
		if leaf != nil && !fipsKey(leaf) {
			return e, web.Problem("FIPS mode does not allow the certificate's key. It requires " + certs.AcceptedKeys + ".")
		}
	}
	if w.TLS12 && leaf != nil && !slices.ContainsFunc(e.Suites, func(s string) bool { return SuiteFits(s, leaf) }) {
		return e, web.Problem("None of the selected TLS 1.2 cipher suites works with the certificate's " + keyKind(leaf) + " key. Select a suite named " + keyKind(leaf) + ".")
	}
	e.TLS13 = []string{"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"}
	if !e.FIPS {
		e.TLS13 = append(e.TLS13, "TLS_CHACHA20_POLY1305_SHA256")
	}
	e.Ports = []string{"443/tcp"}
	if !w.NoHTTP1 {
		e.Protocols = append(e.Protocols, HTTP1)
	}
	if !w.NoHTTP2 {
		e.Protocols = append(e.Protocols, HTTP2)
	}
	if w.HTTP3 {
		e.Protocols, e.Ports = append(e.Protocols, HTTP3), append(e.Ports, "443/udp")
	}
	// Ports are in numeric order, as a reader looks them up.
	if w.HTTP != HTTPOff {
		e.Ports = append([]string{"80/tcp"}, e.Ports...)
	}
	return e, nil
}

// Moves reports whether n gives a hostname to one audience that e gives to
// both, or to the other one: a session and a tablet's cookie stay with their
// hostname, and no longer reach what they reached.
func (e Effective) Moves(n Effective) bool {
	return n.Split && (!e.Split || !slices.Equal(e.StaffNames, n.StaffNames) || !slices.Equal(e.KioskNames, n.KioskNames))
}

// Lost lists what the policy e accepts and n refuses, each as the end of the
// sentence "These settings refuse ...": a TLS version, a group or a suite
// taken away, FIPS mode turned on, a hostname no longer answered, a server
// name that must match, networks that an audience is restricted to,
// addresses no longer listened on, hostnames given to one audience, and
// client certificates asked for or no longer trusted, and HTTP/1.1 or HTTP/2
// taken away. Port 80 is not among them: the browser that asks for a change
// is connected to port 443. Neither is HTTP/3, without which a browser
// connects as it did first.
func (e Effective) Lost(n Effective) []string {
	var lost []string
	if e.TLS12 && !n.TLS12 {
		lost = append(lost, "TLS 1.2 connections")
	}
	if !e.FIPS && n.FIPS {
		lost = append(lost, "clients without an algorithm that FIPS 140-3 mode allows")
	}
	for _, group := range e.Groups {
		if !slices.Contains(n.Groups, group) {
			lost = append(lost, "the key exchange group "+label(Groups, group))
		}
	}
	if n.TLS12 {
		for _, suite := range e.Suites {
			if !slices.Contains(n.Suites, suite) {
				lost = append(lost, "the TLS 1.2 cipher suite "+suite)
			}
		}
	}
	switch {
	case n.Restrict && !e.Restrict:
		lost = append(lost, "requests for a hostname or address that is not listed")
	case n.Restrict:
		for _, name := range e.Names {
			if !slices.Contains(n.Names, name) {
				lost = append(lost, "requests for "+name)
			}
		}
	}
	if !e.StrictSNI && n.StrictSNI {
		lost = append(lost, "requests whose Host header is not the TLS server name, and clients that connect by IP address")
	}
	// A list that changed can refuse an address that the earlier one held,
	// and so can the same list once other proxies name the client.
	moved := !slices.Equal(e.Proxies, n.Proxies)
	for _, audience := range []struct {
		was, next []string
		what      string
	}{{e.Staff, n.Staff, "the staff pages"}, {e.Guests, n.Guests, "the kiosk"}} {
		switch {
		case audience.next == nil:
		case !slices.Equal(audience.was, audience.next):
			lost = append(lost, "requests to "+audience.what+" from networks that are not listed")
		case moved:
			lost = append(lost, "requests to "+audience.what+" from clients whose address the trusted proxies name differently")
		}
	}
	// Any other set of addresses can be without the one that the browser
	// connects to.
	if n.Binds != nil && !slices.Equal(e.Binds, n.Binds) {
		lost = append(lost, "connections to addresses of this server that are not selected")
	}
	if e.Moves(n) {
		lost = append(lost, "requests to the staff pages under a Kiosk hostname, and to the kiosk under an Admin hostname")
	}
	for _, audience := range []struct {
		was, next   string
		had, trusts []string
		what        string
	}{{e.StaffClients, n.StaffClients, e.StaffTrust, n.StaffTrust, "the staff pages"}, {e.KioskClients, n.KioskClients, e.KioskTrust, n.KioskTrust, "the kiosk"}} {
		// An authority that is no longer trusted refuses the certificates
		// that it issued, which were accepted.
		gone := slices.ContainsFunc(audience.had, func(print string) bool { return !slices.Contains(audience.trusts, print) })
		switch {
		case audience.next == ClientsRequired && (audience.was != ClientsRequired || gone):
			lost = append(lost, "connections to "+audience.what+" without a certificate from a trusted CA")
		case audience.next == ClientsOptional && (audience.was == "" || gone):
			lost = append(lost, "connections to "+audience.what+" that present a certificate from no trusted CA")
		}
	}
	// A client that speaks one of the two alone is refused once the other is
	// the only one left.
	for at, version := range []string{HTTP1, HTTP2} {
		if slices.Contains(e.Protocols, version) && !slices.Contains(n.Protocols, version) {
			lost = append(lost, "clients without "+[]string{HTTP2, HTTP1}[at])
		}
	}
	return lost
}

// Narrows reports whether the policy e accepts a connection or a request
// that n refuses. A browser that connected under e may then be shut out, so
// such a change waits for a browser to confirm it over a new connection.
func (e Effective) Narrows(n Effective) bool {
	return len(e.Lost(n)) > 0
}

// label returns an option's label, or its value if it has none.
func label(options []Option, value string) string {
	for _, option := range options {
		if option.Value == value {
			return option.Label
		}
	}
	return value
}

// keyKind names a certificate's key as the TLS 1.2 suites name it.
func keyKind(leaf *x509.Certificate) string {
	if _, ok := leaf.PublicKey.(*ecdsa.PublicKey); ok {
		return "ECDSA"
	}
	return "RSA"
}

// SuiteFits reports whether a TLS 1.2 suite can be used with the
// certificate: an ECDHE-ECDSA suite needs an ECDSA key, and an ECDHE-RSA
// suite an RSA key.
func SuiteFits(suite string, leaf *x509.Certificate) bool {
	return strings.Contains(suite, "_"+keyKind(leaf)+"_")
}

// fipsKey reports whether FIPS mode allows the certificate's key, among the
// keys a certificate may have here at all.
func fipsKey(leaf *x509.Certificate) bool {
	switch key := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		return key.N.BitLen() >= 2048
	case *ecdsa.PublicKey:
		return key.Curve == elliptic.P256() || key.Curve == elliptic.P384()
	}
	return false
}

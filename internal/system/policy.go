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
// asked for it waits for that browser's confirmation, before the root job
// restores the settings before it.
const ConfirmWithin = 3 * time.Minute

// HTTPOff turns off the listener on port 80. The default, empty, redirects
// every request on port 80 to HTTPS.
const HTTPOff = "off"

// Modes lists the modes of post-quantum key exchange with their labels.
var Modes = []Option{
	{PQCOff, "Off", "Classical key exchange only."},
	{PQCPrefer, "Prefer post-quantum", "A client that supports a hybrid group uses it. Others use a classical group."},
	{PQCRequire, "Require post-quantum", "TLS 1.3 with a hybrid group only. Clients without one cannot connect."},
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

// hybrid reports whether a group is a post-quantum hybrid. Go 1.27
// implements all three; whether the installed Caddy accepts a name is a
// capability the root job finds out (Capabilities).
func hybrid(group string) bool {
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

// Capabilities is what the root job found that the installed web server
// can do. The page offers, and the root job writes, only what is in it.
type Capabilities struct {
	// Caddy is the program's version, and Go the version of Go that built
	// it, as `caddy build-info` reports.
	Caddy string `json:"caddy,omitempty"`
	Go    string `json:"go,omitempty"`
	// Groups and Suites are the values of the lists above that `caddy
	// validate` accepted, in list order.
	Groups []string `json:"groups"`
	Suites []string `json:"suites"`
	// Module is the Go Cryptographic Module version that Caddy was built
	// with (GOFIPS140), or empty for Go's development module, which no
	// certificate covers.
	Module string `json:"module,omitempty"`
}

// Known reports whether the root job has reported the capabilities. Until
// it has, the static lists of Caddy 2.11 apply, which is what every release
// before the inventory offered.
func (c Capabilities) Known() bool { return len(c.Groups) > 0 }

// staticCapabilities are the groups and suites that Caddy 2.11.9 accepts,
// verified in the lab with `caddy validate`.
var staticCapabilities = Capabilities{
	Groups: []string{"x25519mlkem768", "x25519", "secp256r1", "secp384r1", "secp521r1"},
	Suites: values(Suites),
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
	Version     string
	Certificate string
	// Go lists, for each line of Go releases, the first release that
	// carries the validated build of the module; every line after the last
	// one listed carries it too. An earlier release of a listed line has an
	// earlier, unvalidated iteration of the same version.
	Go []string
}

// Validated holds the validated module versions, as go.dev/doc/security/fips140
// and the CMVP certificates state them (checked 2026-12-19). A module that is
// not here is not offered as FIPS mode, whatever else is true.
var Validated = []Module{
	{"v1.0.0", "5247", []string{"go1.24.8", "go1.25.2", "go1.26"}},
	{"v1.26.0", "5581", []string{"go1.26.12", "go1.27.5", "go1.28"}},
}

// goRelease splits a Go version such as go1.27.4 into its line (27) and
// release (4).
func goRelease(version string) (line, release int, ok bool) {
	parts := strings.Split(strings.TrimPrefix(version, "go"), ".")
	if len(parts) < 2 || parts[0] != "1" {
		return 0, 0, false
	}
	line, err := strconv.Atoi(parts[1])
	if err == nil && len(parts) > 2 {
		release, err = strconv.Atoi(parts[2])
	}
	return line, release, err == nil
}

// carries reports whether a Go release carries the validated build of m.
func (m Module) carries(goVersion string) bool {
	line, release, ok := goRelease(goVersion)
	if !ok {
		return false
	}
	for i, first := range m.Go {
		l, r, _ := goRelease(first)
		if line == l {
			return release >= r
		}
		if i == len(m.Go)-1 {
			return line > l
		}
	}
	return false
}

// FIPSReady returns why FIPS mode cannot be required with these
// capabilities, or "" if it can. The answer rests on verified facts only: a
// Caddy built with a module version that has a validation certificate, by
// a Go release that carries the validated build of it. That the module runs
// in its approved mode is checked by the root job after a restart, and that
// the platform is one the module's security policy names stays the
// operator's attestation.
func (c Capabilities) FIPSReady() string {
	if !c.Known() {
		return "the web server's capabilities have not been read yet. Try again in a minute."
	}
	if c.Module == "" {
		return "the installed Caddy " + c.Caddy + " was built with " + c.Go + " and Go's development cryptographic module, which no FIPS 140-3 certificate covers. FIPS mode requires a Caddy package built with a validated Go Cryptographic Module (GOFIPS140=v1.0.0 or v1.26.0)."
	}
	// A build may name the module with a suffix after its version.
	version, _, _ := strings.Cut(c.Module, "-")
	for _, m := range Validated {
		if m.Version == version {
			if !m.carries(c.Go) {
				return "the installed Caddy was built with " + c.Go + ", which carries an earlier, unvalidated iteration of Go Cryptographic Module " + version + ". The validated one needs " + strings.Join(m.Go, ", ") + " or later."
			}
			return ""
		}
	}
	return "the installed Caddy was built with Go Cryptographic Module " + c.Module + ", which has no FIPS 140-3 certificate."
}

// Certificate returns the CMVP certificate number of the module the
// capabilities name, or "" if it has none.
func (c Capabilities) Certificate() string {
	version, _, _ := strings.Cut(c.Module, "-")
	for _, m := range Validated {
		if m.Version == version && c.FIPSReady() == "" {
			return m.Certificate
		}
	}
	return ""
}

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
}

// mode returns the post-quantum mode that a list of groups amounts to.
func mode(groups []string) string {
	switch n := len(slices.DeleteFunc(slices.Clone(groups), hybrid)); {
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
	if w.HTTP != "" && w.HTTP != HTTPOff {
		return web.Problem("Unknown HTTP listener setting.")
	}
	if !slices.Contains(HeaderTimeouts, w.HeaderTimeout) || !slices.Contains(IdleTimeouts, w.IdleTimeout) {
		return web.Problem("Unknown timeout.")
	}
	hybrids := slices.ContainsFunc(w.Groups, hybrid)
	classical := slices.ContainsFunc(w.Groups, func(g string) bool { return !hybrid(g) })
	switch w.PQC {
	case PQCOff:
		if hybrids {
			return web.Problem("Post-quantum key exchange is off, but a hybrid group is selected. Clear the hybrid group, or choose Prefer or Require.")
		}
	case PQCPrefer:
		if !hybrids {
			return web.Problem("Prefer post-quantum needs at least one hybrid group.")
		}
		if !classical {
			return web.Problem("Prefer post-quantum needs at least one classical group for clients without a hybrid group. Select one, or choose Require.")
		}
	case PQCRequire:
		if classical {
			return web.Problem("Require post-quantum allows hybrid groups only. Clear the classical groups, or choose Prefer.")
		}
		if w.TLS12 {
			return web.Problem("Require post-quantum needs TLS 1.3 only: TLS 1.2 has no hybrid key exchange.")
		}
	}
	return nil
}

// Resolve returns the policy these choices put in force on a web server
// with the given capabilities and serving the given certificate, or why it
// cannot. The choices must already be clean. Every caller goes through it:
// the page's save and preview, and the root job before it writes anything.
// A selection the web server cannot honour is an error that names it,
// never dropped.
func (w Web) Resolve(caps Capabilities, leaf *x509.Certificate) (Effective, error) {
	caps = caps.Assumed()
	e := Effective{Mode: w.Mode(), FIPS: w.FIPS == FIPSRequired, TLS12: w.TLS12, Groups: w.Groups}
	for _, group := range w.Groups {
		if !slices.Contains(caps.Groups, group) {
			return e, web.Problem("The installed web server does not support the key exchange group " + label(Groups, group) + ".")
		}
	}
	if w.TLS12 {
		e.Suites = w.Suites
		for _, suite := range w.Suites {
			if !slices.Contains(caps.Suites, suite) {
				return e, web.Problem("The installed web server does not support the cipher suite " + suite + ".")
			}
		}
	}
	if e.FIPS {
		if why := caps.FIPSReady(); why != "" {
			return e, web.Problem("FIPS mode is unavailable: " + why)
		}
		for _, group := range w.Groups {
			if !slices.Contains(fipsGroups, group) {
				return e, web.Problem("FIPS mode does not allow the key exchange group " + label(Groups, group) + ".")
			}
		}
		for _, suite := range e.Suites {
			if !slices.Contains(fipsSuites, suite) {
				return e, web.Problem("FIPS mode does not allow the cipher suite " + suite + ".")
			}
		}
		if leaf != nil && !fipsKey(leaf) {
			return e, web.Problem("FIPS mode does not allow the certificate's key. It requires RSA of 2,048 bits or more, or ECDSA on P-256 or P-384.")
		}
	}
	if w.TLS12 && leaf != nil && !slices.ContainsFunc(e.Suites, func(s string) bool { return SuiteFits(s, leaf) }) {
		return e, web.Problem("None of the selected TLS 1.2 cipher suites works with the certificate's " + keyKind(leaf) + " key. Select a suite named " + keyKind(leaf) + ".")
	}
	e.TLS13 = []string{"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"}
	if !e.FIPS {
		e.TLS13 = append(e.TLS13, "TLS_CHACHA20_POLY1305_SHA256")
	}
	e.Protocols, e.Ports = []string{"HTTP/1.1", "HTTP/2"}, []string{"443/tcp"}
	if w.HTTP3 {
		e.Protocols, e.Ports = append(e.Protocols, "HTTP/3"), append(e.Ports, "443/udp")
	}
	if w.HTTP != HTTPOff {
		e.Ports = append(e.Ports, "80/tcp")
	}
	return e, nil
}

// Narrows reports whether the policy e accepts a handshake that n refuses:
// a TLS version, a group or a suite taken away, or FIPS mode turned on. A
// browser that connected under e may then be shut out, so such a change
// waits for a browser to confirm it over a new connection.
func (e Effective) Narrows(n Effective) bool {
	if e.TLS12 && !n.TLS12 || !e.FIPS && n.FIPS {
		return true
	}
	if slices.ContainsFunc(e.Groups, func(g string) bool { return !slices.Contains(n.Groups, g) }) {
		return true
	}
	return n.TLS12 && slices.ContainsFunc(e.Suites, func(s string) bool { return !slices.Contains(n.Suites, s) })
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

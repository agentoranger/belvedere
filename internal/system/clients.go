package system

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"

	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/web"
)

// The client authentication of a hostname besides none, which is empty: a
// certificate is verified if the client presents one, or every client must
// present one.
const (
	ClientsOptional = "optional"
	ClientsRequired = "required"
)

// ClientModes lists the choices of client authentication with their labels.
var ClientModes = []Option{
	{"", "Disabled (default)", ""},
	{ClientsOptional, "Optional", ""},
	{ClientsRequired, "Required", ""},
}

// maxAuthorities is the maximum number of CA certificates that client
// certificates are verified against. Two per scope cover a rotation.
const maxAuthorities = 8

// HealthHost is the name under which the web server answers its health
// route, to the container itself alone, while a hostname requires client
// certificates: the container's own checks hold none.
const HealthHost = "localhost"

// Authority is a CA certificate that client certificates are verified
// against, and where it is trusted. One that is trusted nowhere is kept, for
// a rotation that has not begun.
type Authority struct {
	// Certificate is the certificate in DER, in standard base64, which is how
	// the web server's configuration takes it.
	Certificate string `json:"certificate"`
	// Shared trusts it on hostnames that serve both audiences. Admin and
	// Kiosk trust it on the hostnames of each audience while they are
	// separate (Web.Split).
	Shared bool `json:"shared,omitempty"`
	Admin  bool `json:"admin,omitempty"`
	Kiosk  bool `json:"kiosk,omitempty"`
}

// Trust returns a certificate as an authority that is trusted nowhere yet.
func Trust(cert *x509.Certificate) Authority {
	return Authority{Certificate: base64.StdEncoding.EncodeToString(cert.Raw)}
}

// Parsed returns the authority's certificate, checked as certs.Anchor
// checks it, or the problem with it.
func (a Authority) Parsed() (*x509.Certificate, error) {
	der, err := base64.StdEncoding.Strict().DecodeString(a.Certificate)
	if err != nil {
		return nil, web.Problem("A trusted CA certificate cannot be read.")
	}
	return certs.Anchor(der)
}

// Print returns the SHA-256 fingerprint of a certificate in base64, in hex
// without separators, by which a form names an authority. It is empty for
// text that is no base64.
func Print(certificate string) string {
	der, err := base64.StdEncoding.DecodeString(certificate)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%X", sha256.Sum256(der))
}

// Site is a group of hostnames that the web server answers under one TLS
// policy.
type Site struct {
	// Names are the hostnames, or nil for every name that reaches the server.
	Names []string
	// Staff and Kiosk report which audience's paths the hostnames serve.
	Staff, Kiosk bool
	// Clients is the client authentication of a connection for one of the
	// hostnames, and Trusted the certificates, as Authority.Certificate, that
	// a client's certificate is verified against.
	Clients string
	Trusted []string
}

// Scope names the site in a sentence: "all hostnames", or the hostnames of
// its audience.
func (s Site) Scope() string {
	switch {
	case s.Staff && s.Kiosk:
		return "all hostnames"
	case s.Staff:
		return "the Administration hostnames"
	}
	return "the Kiosk hostnames"
}

// Sites returns the groups of hostnames of the choices: one that serves both
// audiences, or one for each while they are separate.
func (w Web) Sites() []Site {
	trusted := func(in func(Authority) bool) []string {
		var list []string
		for _, a := range w.Authorities {
			if in(a) {
				list = append(list, a.Certificate)
			}
		}
		return list
	}
	if !w.Split {
		shared := Site{Staff: true, Kiosk: true, Clients: w.Clients, Trusted: trusted(func(a Authority) bool { return a.Shared })}
		if w.Restrict {
			shared.Names = w.Names
		}
		return []Site{shared}
	}
	return []Site{
		{Names: w.AdminNames, Staff: true, Clients: w.AdminClients, Trusted: trusted(func(a Authority) bool { return a.Admin })},
		{Names: w.KioskNames, Kiosk: true, Clients: w.KioskClients, Trusted: trusted(func(a Authority) bool { return a.Kiosk })},
	}
}

// Guarded reports whether a hostname requires client certificates, so that
// the container's own checks ask under HealthHost.
func (w Web) Guarded() bool {
	return slices.ContainsFunc(w.Sites(), func(s Site) bool { return s.Clients == ClientsRequired })
}

// cleanHosts checks the choices about separate hostnames and client
// certificates. Lists and modes that are not in use are checked for their
// form and kept, so that turning a choice off and on again loses nothing.
func (w Web) cleanHosts() (Web, error) {
	var err error
	if w.AdminNames, err = hostnames("Administration hostnames", w.AdminNames); err != nil {
		return w, err
	}
	if w.KioskNames, err = hostnames("Kiosk hostnames", w.KioskNames); err != nil {
		return w, err
	}
	for _, mode := range []string{w.Clients, w.AdminClients, w.KioskClients} {
		if mode != "" && mode != ClientsOptional && mode != ClientsRequired {
			return w, web.Problem("Unknown choice of client certificates.")
		}
	}
	if len(w.Authorities) > maxAuthorities {
		return w, web.Problem(fmt.Sprintf("A maximum of %d CA certificates is allowed. Remove one first.", maxAuthorities))
	}
	// Only the text that this code writes for a parsed certificate is kept,
	// and with it reaches the web server's configuration.
	kept := make([]Authority, 0, len(w.Authorities))
	for _, a := range w.Authorities {
		cert, err := a.Parsed()
		if err != nil {
			return w, err
		}
		a.Certificate = Trust(cert).Certificate
		if slices.ContainsFunc(kept, func(k Authority) bool { return k.Certificate == a.Certificate }) {
			return w, web.Problem("The CA certificate " + certs.Describe(cert, nil).Subject + " is listed already.")
		}
		kept = append(kept, a)
	}
	if w.Authorities = kept; len(kept) == 0 {
		w.Authorities = nil
	}
	if w.Split {
		if err := w.checkSplit(); err != nil {
			return w, err
		}
	}
	for _, site := range w.Sites() {
		if site.Clients == "" {
			continue
		}
		switch {
		case !w.Restrict:
			return w, web.Problem("Client certificates require Restrict to listed hostnames: a client certificate is asked for under a listed hostname.")
		case !w.StrictSNI:
			return w, web.Problem("Client certificates require Require matching TLS server name (SNI): otherwise a connection made for one hostname could carry a request for another.")
		case w.TLS12:
			return w, web.Problem("Client certificates require TLS 1.3 only: TLS 1.2 sends a client's certificate unencrypted.")
		case w.TrustProxies:
			return w, web.Problem("Client certificates cannot be combined with trusted proxies: a proxy that terminates TLS presents its own connection, never the client's certificate. Disable one of the two.")
		case len(site.Trusted) == 0:
			return w, web.Problem("Client certificates for " + site.Scope() + " require at least one CA certificate that is trusted there.")
		}
	}
	if w.Guarded() && slices.Contains(w.Names, HealthHost) {
		return w, web.Problem("The hostname " + HealthHost + " cannot be listed while client certificates are Required: under that name the server answers its own health checks.")
	}
	return w, nil
}

// checkSplit checks that every listed hostname belongs to exactly one
// audience, which the web server's configuration then holds it to.
func (w Web) checkSplit() error {
	switch {
	case !w.Restrict:
		return web.Problem("Separate hostnames require Restrict to listed hostnames.")
	case !w.StrictSNI:
		return web.Problem("Separate hostnames require Require matching TLS server name (SNI): otherwise a connection made for one hostname could carry a request for the other.")
	case len(w.AdminNames) == 0:
		return web.Problem("Administration hostnames: at least one hostname is required.")
	case len(w.KioskNames) == 0:
		return web.Problem("Kiosk hostnames: at least one hostname is required.")
	}
	for _, name := range w.AdminNames {
		if slices.Contains(w.KioskNames, name) {
			return web.Problem("The hostname " + name + " is assigned to both Administration and Kiosk. Assign it to one of them.")
		}
	}
	for _, name := range w.Names {
		if !slices.Contains(w.AdminNames, name) && !slices.Contains(w.KioskNames, name) {
			return web.Problem("The hostname " + name + " is listed, but assigned to neither Administration nor Kiosk. Assign it, or remove it from the list.")
		}
	}
	for _, name := range slices.Concat(w.AdminNames, w.KioskNames) {
		if !slices.Contains(w.Names, name) {
			return web.Problem("The hostname " + name + " is assigned, but it is not in the list of hostnames. Add it to the list.")
		}
	}
	return nil
}

// Uncovered returns the hostnames of the choices that the certificate is
// not valid for, while the hostnames are separate: one certificate then
// serves every one of them, and a browser that met a warning under one
// would be told nothing of the other.
func (w Web) Uncovered(leaf *x509.Certificate) []string {
	var bare []string
	if w.Split && leaf != nil {
		for _, name := range w.Names {
			if !certs.Covers(leaf, name) {
				bare = append(bare, name)
			}
		}
	}
	return bare
}

// SplitOrdered is why separate hostnames and certificates from Let's Encrypt
// cannot both be saved: an order here names one hostname. Each of the two
// pages names the other.
const SplitOrdered = web.Problem("Separate administration and kiosk hostnames require one certificate that covers every listed hostname, and a certificate from Let's Encrypt is ordered here for one hostname. " +
	"To separate the hostnames, first disable Let's Encrypt on the TLS Certificate page, then import a certificate for all of them or create a signing request there. " +
	"To use Let's Encrypt, first clear Separate administration and kiosk hostnames on the Web Server page.")

// clientAuth returns the lines of a site's TLS block that have the web
// server verify client certificates, or nothing. The pool is always written,
// even empty, which Caddy refuses: without one it would verify against the
// system's roots.
func (s Site) clientAuth() string {
	if s.Clients == "" {
		return ""
	}
	mode, what := "verify_if_given", "A client that presents a certificate must\n\t\t# present one that these authorities issued."
	if s.Clients == ClientsRequired {
		mode, what = "require_and_verify", "Every client must present a certificate that\n\t\t# these authorities issued."
	}
	var b strings.Builder
	b.WriteString("\t\t# A choice: client certificates. " + what + "\n\t\tclient_auth {\n\t\t\tmode " + mode + "\n\t\t\ttrust_pool inline {\n")
	for _, certificate := range s.Trusted {
		b.WriteString("\t\t\t\ttrust_der " + certificate + "\n")
	}
	b.WriteString("\t\t\t}\n\t\t}\n")
	return b.String()
}

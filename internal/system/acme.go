package system

import (
	"maps"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/visit"
	"github.com/agentoranger/belvedere/internal/web"
)

// ACME holds an Administrator's choices for certificates from Let's Encrypt,
// issued over the ACME protocol. The credentials of a DNS provider are not
// among them: the service keeps those in a file of its own (Credentials), so
// that no request holds a secret. An account binding is root's file in
// /etc/visitor/acme.
type ACME struct {
	// Method is how the CA validates the hostname: empty for DNS-01 through
	// Provider, MethodHTTP or MethodPersist.
	Method string `json:"method,omitempty"`
	// Provider is the DNS-01 provider's code as lego names it, or empty for
	// DefaultProvider; only DNS-01 has one.
	Provider string `json:"provider,omitempty"`
	// On asks for production certificates for Name, issued and renewed by
	// the root job. It takes effect only once a test for the same name and
	// key passed.
	On bool `json:"on,omitempty"`
	// Name is the one public DNS name the certificate is for.
	Name string `json:"name,omitempty"`
	// Contact is an optional email address the account is registered with.
	Contact string `json:"contact,omitempty"`
	// Terms is the address of the CA's subscriber agreement that the
	// Administrator accepted, or empty for a CA that names none. The root job
	// orders nothing while the CA names another agreement.
	Terms string `json:"terms,omitempty"`
	// Key is the certificate key's algorithm, as the Value of one of
	// certs.Keys: empty for the default.
	Key string `json:"key,omitempty"`
	// Paused turns automatic renewal off. Renew when due still works.
	Paused bool `json:"paused,omitempty"`
	// Test and Renew are the serials at which an Administrator last asked
	// for a test of the configuration, which orders from the CA's staging
	// environment and installs nothing, and for a renewal that the CA's
	// schedule says is due.
	Test  int64 `json:"test,omitempty"`
	Renew int64 `json:"renew,omitempty"`
}

// The validation methods besides DNS-01, which is the empty Method. TLS-ALPN-01
// is not offered: the CA would have to reach port 443, which Caddy holds.
const (
	MethodHTTP    = "http"
	MethodPersist = "persist"
)

// DefaultProvider is the DNS-01 provider of an empty ACME.Provider: an
// RFC 2136 update signed with a TSIG key, which any standard name server
// accepts.
const DefaultProvider = "dnsupdate"

// manualProvider is lego's provider that asks a person at a terminal to
// create the record, which an unattended run cannot answer. execProvider
// runs a program that one of its variables names, and nothing entered on a
// page may name a program.
const (
	manualProvider = "manual"
	execProvider   = "exec"
)

// EarlierRSA is the word of v0.34.0 for its one RSA key, of 3,072 bits. A
// request that holds it is read as certs.KeyRSA and stays in its format.
const EarlierRSA = "rsa"

// DNSProvider returns the DNS-01 provider's code, or nothing for the other
// methods.
func (a ACME) DNSProvider() string {
	switch {
	case a.Method != "":
		return ""
	case a.Provider == "":
		return DefaultProvider
	}
	return a.Provider
}

// ProviderCode reports whether code can be a DNS provider's code: lower-case
// letters, digits, dots, hyphens and underscores, as lego's codes are, and
// neither the provider that needs a person at a terminal nor the one that
// runs a program.
func ProviderCode(code string) bool {
	return code != "" && len(code) <= 64 && code != manualProvider && code != execProvider && code[0] != '.' && code[0] != '-' &&
		!strings.ContainsFunc(code, func(c rune) bool {
			return !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("._-", c))
		})
}

// Internal suffixes name networks that no public CA issues for: special-use
// names (RFC 6761, RFC 6762, RFC 8375, RFC 9476) and the suffixes private
// networks use by convention.
var internalSuffixes = []string{"local", "localhost", "localdomain", "internal", "intranet", "lan", "home", "corp", "private",
	"home.arpa", "test", "invalid", "example", "onion", "alt", "arpa"}

// Clean checks the choices and returns them normalized. Choices that are
// off keep their name and contact, so that the page can show them again.
func (a ACME) Clean() (ACME, error) {
	a.Name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(a.Name)), ".")
	a.Contact = strings.TrimSpace(a.Contact)
	if a.Key == EarlierRSA {
		a.Key = certs.KeyRSA
	}
	if _, known := certs.KeyFor(a.Key); !known {
		return a, web.Problem("Unknown key type.")
	}
	if a.Method != "" && a.Method != MethodHTTP && a.Method != MethodPersist {
		return a, web.Problem("Unknown validation method.")
	}
	if a.Method != "" || a.Provider == DefaultProvider {
		a.Provider = ""
	}
	// v0.34.0 offered the provider that runs a program, and a request that
	// names it is still a request: refused here, every other choice in it
	// would be lost with it. The root job orders nothing through it.
	if a.Provider != "" && a.Provider != execProvider && !ProviderCode(a.Provider) {
		return a, web.Problem("Unknown DNS provider.")
	}
	if a.Name == "" {
		if a.On || a.Test != 0 || a.Renew != 0 {
			return a, web.Problem("Hostname is required.")
		}
	} else if why := PublicName(a.Name); why != "" {
		return a, web.Problem(why)
	}
	// The contact becomes an argument of the ACME client, which must not read
	// it as an option.
	if contact, ok := visit.Email(a.Contact); a.Contact != "" && (!ok || contact[0] == '-') {
		return a, web.Problem("Contact email must be a single email address, for example it@example.com.")
	}
	// Whether an agreement must be accepted is the CA's to say: the page asks
	// for the one that the CA names, and every run stops at one that is not
	// the accepted one.
	if a.Terms != "" && !Agreement(a.Terms) {
		return a, web.Problem("Unknown subscriber agreement.")
	}
	return a, nil
}

// PublicName returns why name cannot be in a certificate from a public CA,
// or nothing if it can: a DNS name of two labels or more, not an address,
// not a wildcard, and not under a suffix that only private networks use.
func PublicName(name string) string {
	if len(name) > 253 {
		return "The hostname is too long."
	}
	if strings.HasPrefix(name, "*.") {
		return "A wildcard name is not supported. Enter the one hostname the kiosk is reached by."
	}
	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		return "Enter a fully qualified hostname, such as kiosk.example.com."
	}
	if !certs.ValidName(name) {
		return "The hostname may contain only letters, digits, and hyphens, in labels separated by dots."
	}
	// A top-level label of digits only would make an IPv4 address valid.
	if strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		return "Hostname must be a DNS name, not an IP address."
	}
	for _, suffix := range internalSuffixes {
		if name == suffix || strings.HasSuffix(name, "."+suffix) {
			return "The hostname ends in ." + suffix + ", which only private networks use. A public CA does not issue certificates for it."
		}
	}
	return ""
}

// ACMEState is the root job's report on certificates from Let's Encrypt.
type ACMEState struct {
	// Ready is why the root job cannot order certificates with the method
	// chosen, or empty: a provider's credentials that are not entered or
	// cannot be used, a file in /etc/visitor/acme it cannot use, port 80
	// closed for HTTP-01, or an ACME client it cannot install.
	Ready string `json:"ready,omitempty"`
	// Client is the ACME client's version. Its DNS providers are in a file
	// of their own, ProvidersFile.
	Client string `json:"client,omitempty"`
	// Binding marks an external account binding that root provisioned, which
	// some CAs require.
	Binding bool `json:"binding,omitempty"`
	// Terms is the address of the subscriber agreement that the CA names,
	// once a run has asked it. NoTerms marks a CA that a run asked and that
	// names none, as RFC 8555 allows: there is none to accept.
	Terms   string `json:"terms,omitempty"`
	NoTerms bool   `json:"no_terms,omitempty"`
	// Running marks a test or an order that has not finished, and Started
	// is when the last one was started: the page shows for how long it has
	// run.
	Running bool      `json:"running,omitempty"`
	Started time.Time `json:"started,omitzero"`
	// Next is when the root job next asks whether a renewal is due.
	Next time.Time `json:"next,omitzero"`
	// Tested is the last test, and Ordered the last production run.
	Tested  *ACMERun `json:"tested,omitempty"`
	Ordered *ACMERun `json:"ordered,omitempty"`
	// Succeeded is when a production run last ended without a problem, and
	// Installed when it last installed a certificate.
	Succeeded time.Time `json:"succeeded,omitzero"`
	Installed time.Time `json:"installed,omitzero"`
	// Failing is set while production runs fail, from the first failure.
	Failing time.Time `json:"failing,omitzero"`
	// Held is set while the client is turned on and nothing can be ordered,
	// from the first minute of it.
	Held time.Time `json:"held,omitzero"`
	// Uninstalled is why the last certificate issued was not installed.
	Uninstalled string `json:"uninstalled,omitempty"`
	// Certificate is the SHA-256 fingerprint of the certificate last
	// installed, so that a page can tell whether it is the one served.
	Certificate string `json:"certificate,omitempty"`
}

// ACMERun is what one test or production run found.
type ACMERun struct {
	At time.Time `json:"at"`
	// Serial is the request's serial the run was started for, or 0 once the
	// requests started their count again; Name, Key, Method and Provider are
	// what it ordered for, and how.
	Serial   int64  `json:"serial"`
	Name     string `json:"name"`
	Key      string `json:"key,omitempty"`
	Method   string `json:"method,omitempty"`
	Provider string `json:"provider,omitempty"`
	// Record is the DNS record DNS-PERSIST-01 asked to be published, as the
	// client gave it, when the run stopped for it.
	Record string `json:"record,omitempty"`
	// Steps are the checks in order, each with its problem if it failed. A
	// run stops at the first that fails.
	Steps []Step `json:"steps,omitempty"`
	// Problem is why the run failed, or empty.
	Problem string `json:"problem,omitempty"`
}

// Step is one check of a run.
type Step struct {
	Name    string `json:"name"`
	Problem string `json:"problem,omitempty"`
}

// Passed reports whether a run for the choices a ended without a problem.
func (r *ACMERun) Passed(a ACME) bool {
	return r.SameCertificate(a) && r.Problem == "" && r.Method == a.Method && r.Provider == a.Provider
}

// SameCertificate reports whether a run was for the certificate that the
// choices a ask for. The hostname and the key type make a certificate; the
// validation method and the DNS provider are how it is ordered.
func (r *ACMERun) SameCertificate(a ACME) bool {
	return r != nil && r.Name == a.Name && r.Key == a.Key
}

// For returns an empty run of the choices a: what a run is started for.
func (a ACME) For(at time.Time, serial int64) ACMERun {
	return ACMERun{At: at, Serial: serial, Name: a.Name, Key: a.Key, Method: a.Method, Provider: a.Provider}
}

// Failed reports whether an Administrator should be told: production runs
// have failed for a day, none could be started for a day, or a certificate
// was issued and not installed.
func (s ACMEState) Failed(now time.Time) bool {
	late := func(since time.Time) bool { return !since.IsZero() && now.Sub(since) >= 24*time.Hour }
	return late(s.Failing) || late(s.Held) || s.Uninstalled != ""
}

// ProvidersFile is root's answer that lists every DNS provider of the
// installed ACME client, as JSON: a list of Provider in the client's order.
// The root job writes it once for each program of the client, so the TLS
// Certificate page offers the providers and their fields before anything is
// saved.
const ProvidersFile = "acme-providers.json"

// Provider is one DNS provider of the ACME client: its code, its name as the
// client gives it, and the variables that an Administrator can set for it.
type Provider struct {
	Code      string     `json:"code"`
	Name      string     `json:"name,omitempty"`
	Variables []Variable `json:"variables,omitempty"`
}

// Variable is one environment variable that the ACME client lists for a DNS
// provider.
type Variable struct {
	Name string `json:"name"`
	// About is the client's own description of it.
	About string `json:"about,omitempty"`
	// Optional marks one that the client lists as additional configuration,
	// not as a credential.
	Optional bool `json:"optional,omitempty"`
}

// Settable reports whether a variable that the client lists is one an
// Administrator can set: a name that the ACME client's run takes from its
// file (internal/acme refuses PATH, HOME, LD_* and LEGO_*, which change what
// runs), and not one that names a file, which a page cannot provide.
func Settable(name string) bool {
	return name != "" && len(name) <= 64 && name[0] >= 'A' && name[0] <= 'Z' &&
		name != "PATH" && name != "HOME" && !strings.HasPrefix(name, "LD_") && !strings.HasPrefix(name, "LEGO_") &&
		!strings.HasSuffix(name, "_FILE") && !strings.HasSuffix(name, "_PATH") &&
		!strings.ContainsFunc(name, func(c rune) bool { return !(c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_') })
}

// CredentialsFile is the service's file in Folder that holds the Credentials.
// MaxValue is the longest value of a variable, in bytes, and MaxCredentials
// the largest file of them that the ACME client's run reads.
const (
	CredentialsFile = "acme-credentials.json"
	MaxValue        = 4096
	MaxCredentials  = 16 << 10
)

// Credentials are the values that an Administrator entered for the variables
// of one DNS provider. The service keeps them and the root job hands them to
// the ACME client; no page, request, status or log line holds a value.
type Credentials struct {
	Provider string            `json:"provider"`
	Values   map[string]string `json:"values"`
}

// Check reports why the credentials cannot be used, worded for the page and
// without any value. The service asks before it stores them, and the root
// job again before it hands them on, each against the variables that the
// client declared for the provider. A value is one line, so that it cannot
// add a line of its own to the file that the root job writes.
func (c Credentials) Check(declared []Variable) error {
	if !ProviderCode(c.Provider) {
		return web.Problem("Unknown DNS provider.")
	}
	for _, name := range slices.Sorted(maps.Keys(c.Values)) {
		value := c.Values[name]
		switch {
		case !Settable(name):
			// A name of any other form is not shown again: it is no
			// variable's, and whoever sent it chose its text.
			return web.Problem("Unknown variable of the DNS provider " + c.Provider + ".")
		case !slices.ContainsFunc(declared, func(v Variable) bool { return v.Name == name }):
			return web.Problem(name + " is not a variable of the DNS provider " + c.Provider + ".")
		case value == "":
			return web.Problem(name + " must not be empty.")
		case len(value) > MaxValue:
			return web.Problem(name + " must be at most 4,096 bytes.")
		case !utf8.ValidString(value) || strings.ContainsFunc(value, unicode.IsControl):
			return web.Problem(name + " must be a single line without tabs or other control characters.")
		case value != strings.TrimSpace(value):
			return web.Problem(name + " must not begin or end with a space.")
		}
	}
	if len(c.File()) > MaxCredentials {
		return web.Problem("The values of a DNS provider's variables must be at most 16 KB in total.")
	}
	return nil
}

// File returns the credentials as the file that the ACME client's run reads:
// a line NAME="value" for each variable, sorted. The reader takes exactly one
// pair of quotes off a value, so one that itself begins and ends with a quote
// arrives whole only because every value is written in quotes.
func (c Credentials) File() []byte {
	var lines strings.Builder
	for _, name := range slices.Sorted(maps.Keys(c.Values)) {
		lines.WriteString(name + `="` + c.Values[name] + "\"\n")
	}
	return []byte(lines.String())
}

// on reports whether any choice is set, which needs request format 1.
func (a ACME) on() bool {
	return a != ACME{}
}

// Unaccepted is what a run reports when it stops at a subscriber agreement
// that is not the accepted one. Every first run stops there, so the page
// tells this stop from a failure by its text.
func Unaccepted(terms string) string {
	return "The certificate authority's subscriber agreement is " + terms + ". Read it, and accept it on the TLS Certificate page."
}

// Agreement reports whether text can be the address of a CA's subscriber
// agreement: an https address, as Let's Encrypt names it, or a data address,
// as a test CA such as Pebble does, of at most 512 characters, with no space
// or control character.
func Agreement(text string) bool {
	return len(text) <= 512 && (strings.HasPrefix(text, "https://") || strings.HasPrefix(text, "data:")) &&
		!strings.ContainsFunc(text, func(c rune) bool { return c <= ' ' || c == 0x7f || c == '"' })
}

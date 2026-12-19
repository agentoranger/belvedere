package system

import (
	"net/mail"
	"strings"
	"time"

	"github.com/agentoranger/belvedere/internal/web"
)

// ACME holds an Administrator's choices for certificates from Let's Encrypt,
// issued over the ACME protocol with the DNS-01 challenge. The DNS server,
// the validation zone and the key that may write to it are not among them:
// root provisions those in /etc/visitor/acme, so that no credential passes
// through the service.
type ACME struct {
	// On asks for production certificates for Name, issued and renewed by
	// the root job. It takes effect only once a test for the same name and
	// key passed.
	On bool `json:"on,omitempty"`
	// Name is the one public DNS name the certificate is for.
	Name string `json:"name,omitempty"`
	// Contact is an optional email address the account is registered with.
	Contact string `json:"contact,omitempty"`
	// Terms is the address of the CA's subscriber agreement that the
	// Administrator accepted. The root job orders nothing while the CA names
	// another agreement.
	Terms string `json:"terms,omitempty"`
	// Key is the certificate key's type: empty for ECDSA P-256, or RSA.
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

// KeyRSA is ACME.Key for an RSA key of 3,072 bits.
const KeyRSA = "rsa"

// Issuer is the domain by which a CAA record names Let's Encrypt.
const Issuer = "letsencrypt.org"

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
	if a.Key != "" && a.Key != KeyRSA {
		return a, web.Problem("Unknown key type.")
	}
	if a.Name == "" {
		if a.On || a.Test != 0 || a.Renew != 0 {
			return a, web.Problem("Enter the hostname the certificate is for.")
		}
	} else if why := PublicName(a.Name); why != "" {
		return a, web.Problem(why)
	}
	if a.Contact != "" {
		if address, err := mail.ParseAddress(a.Contact); err != nil || address.Address != a.Contact || address.Name != "" ||
			len(a.Contact) > 254 || !strings.Contains(a.Contact[strings.LastIndexByte(a.Contact, '@'):], ".") {
			return a, web.Problem("The contact must be a single email address, such as it@example.com.")
		}
	}
	if a.Terms != "" && !Agreement(a.Terms) {
		return a, web.Problem("Unknown subscriber agreement.")
	}
	if a.On && a.Terms == "" {
		return a, web.Problem("Accept the subscriber agreement first.")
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
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' ||
			strings.ContainsFunc(label, func(c rune) bool { return !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') }) {
			return "The hostname may contain only letters, digits and hyphens, in labels separated by dots."
		}
	}
	// A top-level label of digits only would make an IPv4 address valid.
	if strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		return "Enter a hostname, not an address. Let's Encrypt does not issue certificates for addresses."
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
	// Ready is why the root job cannot order certificates, or empty: no
	// configuration in /etc/visitor/acme, a file it cannot use, or an ACME
	// client it cannot install.
	Ready string `json:"ready,omitempty"`
	// Zone is the delegated validation zone, and Nameserver the server that
	// accepts its updates; neither is a secret.
	Zone       string `json:"zone,omitempty"`
	Nameserver string `json:"nameserver,omitempty"`
	// Client is the ACME client's version.
	Client string `json:"client,omitempty"`
	// Terms is the address of the subscriber agreement that the CA names,
	// once a run has asked it.
	Terms string `json:"terms,omitempty"`
	// Running marks a test or an order that has not finished.
	Running bool `json:"running,omitempty"`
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
	// Uninstalled is why the last certificate issued was not installed.
	Uninstalled string `json:"uninstalled,omitempty"`
	// Certificate is the SHA-256 fingerprint of the certificate last
	// installed, so that a page can tell whether it is the one served.
	Certificate string `json:"certificate,omitempty"`
}

// ACMERun is what one test or production run found.
type ACMERun struct {
	At time.Time `json:"at"`
	// Serial is the request's serial the run was started for, Name and Key
	// what it ordered for.
	Serial int64  `json:"serial"`
	Name   string `json:"name"`
	Key    string `json:"key,omitempty"`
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
	return r != nil && r.Problem == "" && r.Name == a.Name && r.Key == a.Key
}

// Failed reports whether an Administrator should be told: production runs
// have failed for a day, or a certificate was issued and not installed.
func (s ACMEState) Failed(now time.Time) bool {
	return !s.Failing.IsZero() && now.Sub(s.Failing) >= 24*time.Hour || s.Uninstalled != ""
}

// on reports whether any choice is set, which needs request format 1.
func (a ACME) on() bool {
	return a != ACME{}
}

// Agreement reports whether text can be the address of a CA's subscriber
// agreement: an https address, as Let's Encrypt names it, or a data address,
// as a test CA such as Pebble does, of at most 512 characters, with no space
// or control character.
func Agreement(text string) bool {
	return len(text) <= 512 && (strings.HasPrefix(text, "https://") || strings.HasPrefix(text, "data:")) &&
		!strings.ContainsFunc(text, func(c rune) bool { return c <= ' ' || c == 0x7f || c == '"' })
}

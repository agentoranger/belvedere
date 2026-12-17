package certs

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"strings"
	"testing"
	"time"
)

// A pasted CA is the only one trusted for the connection, and without one
// the system's CAs are. Either way the server is verified by its name, over
// TLS 1.2 or later.
func TestClientTLSTrustsOnlyThePastedCA(t *testing.T) {
	t.Parallel()
	p, other := newPKI(t), newPKI(t)
	secure, err := ClientTLS("visitor.example.com", string(certPEM(p.root)), now)
	if err != nil {
		t.Fatal(err)
	}
	if secure.ServerName != "visitor.example.com" || secure.MinVersion != tls.VersionTLS12 || secure.InsecureSkipVerify || secure.RootCAs == nil {
		t.Fatalf("configuration with a pasted CA: server name %q, minimum version %x, verification skipped %v, pool %v; want visitor.example.com, TLS 1.2, verification and a pool of its own",
			secure.ServerName, secure.MinVersion, secure.InsecureSkipVerify, secure.RootCAs)
	}
	// verify checks a server's certificate as the handshake does.
	verify := func(server pki) error {
		between := x509.NewCertPool()
		between.AddCert(server.authority)
		_, err := server.leaf.Verify(x509.VerifyOptions{Roots: secure.RootCAs, Intermediates: between, DNSName: secure.ServerName, CurrentTime: now})
		return err
	}
	if err := verify(p); err != nil {
		t.Errorf("a server certificate under the pasted CA: error %v, want it accepted", err)
	}
	if err := verify(other); err == nil {
		t.Error("a server certificate under another CA was accepted, want it rejected: the pasted CA is the only one trusted")
	}

	// Without a pasted CA, the pool is left to the system's CAs.
	for _, blank := range []string{"", " \r\n"} {
		secure, err := ClientTLS("mail.example.com", blank, now)
		if err != nil || secure.RootCAs != nil || secure.ServerName != "mail.example.com" || secure.MinVersion != tls.VersionTLS12 {
			t.Errorf("configuration for the pasted text %q: %+v, error %v; want no error, no pool of its own, the server name and TLS 1.2", blank, secure, err)
		}
	}
}

// A pasted CA that cannot be used fails the connection with its reason,
// and never falls back to the system's CAs.
func TestClientTLSRefusesAPastedCAItCannotUse(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	old := issue(t, func(c *x509.Certificate) {
		c.Subject, c.IsCA, c.NotAfter = pkix.Name{CommonName: "Old Root"}, true, now.Add(-time.Hour)
	}, nil, nil, ecKey(t))
	for want, text := range map[string]string{
		"is not a CA certificate": string(certPEM(p.leaf)),
		"is not PEM":              "mail.example.com",
		"Old Root expired on":     string(certPEM(old)),
	} {
		secure, err := ClientTLS("mail.example.com", text, now)
		if secure != nil || !strings.Contains(problem(err), want) {
			t.Errorf("configuration %+v, error %v; want no configuration and a Problem that contains %q", secure, err, want)
		}
	}
	// The same CA an hour before it expired.
	if _, err := ClientTLS("mail.example.com", string(certPEM(old)), now.Add(-2*time.Hour)); err != nil {
		t.Errorf("a CA certificate that has not expired yet: error %v, want none", err)
	}
}

// A CA is stored as plain PEM, each certificate once, whatever a tool put
// around it.
func TestCleanCAStoresPlainPEM(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	want := strings.TrimSpace(string(certPEM(p.root, p.authority)))
	pasted := "\r\n subject=CN = Example Root\r\n" + strings.ReplaceAll(string(certPEM(p.root, p.authority, p.root)), "\n", "\r\n") + "\r\n\r\n"
	if clean, err := CleanCA(pasted, now); err != nil || clean != want {
		t.Errorf("two CA certificates pasted with CR LF line endings, a subject line and one of them twice: error %v, cleaned to\n%s\nwant\n%s", err, clean, want)
	}
	if clean, err := CleanCA(" \n", now); err != nil || clean != "" {
		t.Errorf("blank text: error %v, cleaned to %q; want no error and no text", err, clean)
	}
	if clean, err := CleanCA(string(certPEM(p.leaf)), now); clean != "" || !strings.Contains(problem(err), "is not a CA certificate") {
		t.Errorf("a server certificate: error %v, cleaned to %q; want no text and the Problem \"is not a CA certificate\"", err, clean)
	}
	// What was cleaned is what ClientTLS reads.
	if _, err := ClientTLS("visitor.example.com", want, now); err != nil {
		t.Errorf("ClientTLS on the cleaned text: error %v, want none", err)
	}
}

package certs

import (
	"crypto/tls"
	"crypto/x509"
	"strings"
	"time"
)

// ClientTLS returns the TLS configuration for a connection to a server
// that an Administrator named: TLS 1.2 or later, and a certificate that is
// valid for host. ca holds the CA certificates that the Administrator
// pasted for that server. If it is not empty, those are the only CAs
// trusted; otherwise the system's CAs are trusted. A caller that must never
// trust the system's CAs refuses an empty ca itself.
//
// Pasted text that holds no certificate, a certificate that is not a CA
// certificate and a CA certificate that has expired are errors, in the
// words of Authorities, so that such a connection fails with its reason
// before anything is sent.
func ClientTLS(host, ca string, now time.Time) (*tls.Config, error) {
	_, authorities, err := Authorities([]byte(ca), now)
	if err != nil {
		return nil, err
	}
	secure := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	if len(authorities) > 0 {
		secure.RootCAs = x509.NewCertPool()
		for _, authority := range authorities {
			secure.RootCAs.AddCert(authority)
		}
	}
	return secure, nil
}

// CleanCA returns the CA certificates that an Administrator pasted, in
// whatever form a tool exported them, as the plain PEM that a settings
// file stores. Empty text stays empty. Its errors are those of Authorities.
func CleanCA(pasted string, now time.Time) (string, error) {
	clean, _, err := Authorities([]byte(pasted), now)
	return strings.TrimSpace(clean), err
}

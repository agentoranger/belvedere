package certs

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"strings"
	"time"
)

// ClientTLS returns the configuration for a connection to a server an
// Administrator named: TLS 1.2 or later, verified for host. A non-empty ca
// (pasted CA certificates) is the only trust, otherwise the system's CAs;
// a caller that must never trust the system's CAs refuses an empty ca
// itself. A ca that Authorities rejects fails before anything is sent.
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

// Metered is a connection that refuses to read more than Left bytes and
// sets Over when it does, because the libraries that read a reply keep all
// of it in memory.
type Metered struct {
	net.Conn
	Left int
	Over bool
}

func (m *Metered) Read(p []byte) (int, error) {
	if m.Left <= 0 {
		m.Over = true
		return 0, errors.New("the server sent more than the connection reads")
	}
	n, err := m.Conn.Read(p[:min(len(p), m.Left)])
	m.Left -= n
	return n, err
}

// Untrusted reports whether a connection failed because the server's
// certificate was not accepted.
func Untrusted(err error) bool {
	_, rejected := errors.AsType[*tls.CertificateVerificationError](err)
	return rejected
}

// CleanCA returns pasted CA certificates as the plain PEM a settings file
// stores, with the errors of Authorities. When used is false (no connection
// reads them), rejected text is stored trimmed instead: a page posts every
// field, so an expired CA of a transport that is off would refuse every
// save on its page.
func CleanCA(pasted string, used bool, now time.Time) (string, error) {
	clean, _, err := Authorities([]byte(pasted), now)
	if err != nil && !used {
		return strings.TrimSpace(pasted), nil
	}
	return strings.TrimSpace(clean), err
}

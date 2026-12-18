package certs

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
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
// Pasted text that Authorities rejects is an error in its words, so the
// connection fails with its reason before anything is sent.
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

// Metered is a connection to a server that an Administrator named. It
// refuses to read more than Left bytes, and records in Over that it did:
// the libraries that read a reply keep all of it in memory, whatever its
// length.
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

// CleanCA returns the CA certificates that an Administrator pasted, in
// whatever form a tool exported them, as the plain PEM that a settings
// file stores. Empty text stays empty. Its errors are those of Authorities.
//
// used reports whether the settings being saved connect with these
// certificates. Text that no connection reads is stored as it was entered
// if Authorities rejects it: a page posts every field with every save, so
// a certificate that expired while its transport is off would otherwise
// refuse the save of each other setting on its page.
func CleanCA(pasted string, used bool, now time.Time) (string, error) {
	clean, _, err := Authorities([]byte(pasted), now)
	if err != nil && !used {
		return strings.TrimSpace(pasted), nil
	}
	return strings.TrimSpace(clean), err
}

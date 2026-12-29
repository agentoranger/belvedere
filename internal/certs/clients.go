package certs

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"slices"
	"time"

	"github.com/agentoranger/belvedere/internal/web"
)

// The limits of a CA certificate that the web server verifies client
// certificates against: MaxAnchor for the certificate in DER, and
// MaxAnchorText for the PEM text it is pasted as.
const (
	MaxAnchor     = 8 << 10
	MaxAnchorText = 16 << 10
)

// Anchor parses a CA certificate, in DER, that the web server verifies
// client certificates against. It returns the problem with one that cannot
// be that: a certificate that is no CA's, that may not sign certificates,
// that is limited to purposes other than client authentication, or whose key
// no current client certificate chains to.
func Anchor(der []byte) (*x509.Certificate, error) {
	if len(der) > MaxAnchor {
		return nil, web.Problem("The CA certificate is too large.")
	}
	// The parser refuses data behind the certificate, so what it returns is
	// all of what was given.
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, web.Problem("The CA certificate cannot be read.")
	}
	purposes := len(cert.ExtKeyUsage)+len(cert.UnknownExtKeyUsage) > 0
	switch {
	case !cert.BasicConstraintsValid || !cert.IsCA:
		return nil, web.Problem(name(cert) + " is not a CA certificate. Paste the certificate of the authority that issues the client certificates, not a client's certificate.")
	case cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageCertSign == 0:
		return nil, web.Problem("The CA certificate " + name(cert) + " may not sign certificates: its key usage lacks certificate signing.")
	case purposes && !slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageClientAuth) && !slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageAny):
		return nil, web.Problem("The CA certificate " + name(cert) + " is limited to purposes other than client authentication.")
	case !anchorKey(cert):
		return nil, web.Problem("The key of the CA certificate " + name(cert) + " is not supported. Use ECDSA on a NIST curve, Ed25519, or RSA with 2048 bits or more.")
	}
	return cert, nil
}

// anchorKey reports whether a CA's key is one that Go's TLS stack verifies a
// chain with, in a strength that is still accepted.
func anchorKey(cert *x509.Certificate) bool {
	switch key := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return key.N.BitLen() >= minRSABits
	case *ecdsa.PublicKey, ed25519.PublicKey:
		return true
	}
	return false
}

// ClientAuthority reads the one CA certificate that an Administrator pasted
// as PEM, to verify client certificates against. Unlike Authorities it takes
// nothing else: no second certificate, no key, no other block, and no text
// before or behind the certificate. A certificate outside its validity period
// is refused, because the web server would verify no client with it.
func ClientAuthority(text []byte, now time.Time) (*x509.Certificate, error) {
	if len(text) > MaxAnchorText {
		return nil, web.Problem("The text is too large to be a certificate.")
	}
	text = bytes.TrimSpace(bytes.TrimPrefix(text, []byte("\xef\xbb\xbf")))
	block, rest := pem.Decode(text)
	switch {
	case bytes.Contains(text, []byte("PRIVATE KEY-----")):
		return nil, web.Problem("The text holds a private key. Paste the CA's certificate alone: its key stays with the authority.")
	case block == nil || !bytes.HasPrefix(text, []byte("-----BEGIN ")):
		return nil, web.Problem("No complete certificate was found. Paste PEM text, from BEGIN CERTIFICATE to END CERTIFICATE, and nothing else.")
	case block.Type != "CERTIFICATE" || len(block.Headers) > 0:
		return nil, web.Problem("The text is not a certificate. Paste PEM text, from BEGIN CERTIFICATE to END CERTIFICATE.")
	case bytes.Contains(rest, []byte("-----BEGIN ")):
		return nil, web.Problem("The text holds more than one certificate. Paste one CA certificate, and add each further one in a save of its own.")
	case len(rest) > 0:
		return nil, web.Problem("Text follows the certificate. Paste the certificate alone, from BEGIN CERTIFICATE to END CERTIFICATE.")
	}
	cert, err := Anchor(block.Bytes)
	switch {
	case err != nil:
		return nil, err
	case now.Before(cert.NotBefore):
		return nil, web.Problem("The CA certificate " + name(cert) + " is not valid before " + cert.NotBefore.In(now.Location()).Format(dayLayout) + ".")
	case now.After(cert.NotAfter):
		return nil, web.Problem("The CA certificate " + name(cert) + " expired on " + cert.NotAfter.In(now.Location()).Format(dayLayout) + ".")
	}
	return cert, nil
}

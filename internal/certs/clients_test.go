package certs

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

// anchorPEM returns a self-signed certificate, as PEM and in DER, made from
// a template that the adjustment changes, with an ECDSA key unless it is
// given another.
func anchorPEM(t *testing.T, key crypto.Signer, adjust func(*x509.Certificate)) (string, []byte) {
	t.Helper()
	if key == nil {
		var err error
		if key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Example Client CA"},
		NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	if adjust != nil {
		adjust(template)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), der
}

func TestClientAuthorityIsOneCACertificate(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	good, der := anchorPEM(t, nil, nil)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}))
	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	strong, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	of := func(key crypto.Signer, adjust func(*x509.Certificate)) string {
		text, _ := anchorPEM(t, key, adjust)
		return text
	}
	for _, c := range []struct {
		what, text, problem string
	}{
		{"a CA certificate", good, ""},
		{"with space and a byte order mark around it", "\xef\xbb\xbf\r\n" + good + "\n\n", ""},
		{"with an RSA key of 2048 bits", of(strong, nil), ""},
		{"without a key usage", of(nil, func(c *x509.Certificate) { c.KeyUsage = 0 }), ""},
		{"for client authentication by name", of(nil, func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} }), ""},
		{"nothing", "", "No complete certificate was found."},
		{"text that is no PEM", "Example Client CA", "No complete certificate was found."},
		{"half a certificate", good[:len(good)/2], "No complete certificate was found."},
		{"text before the certificate", "subject=Example Client CA\n" + good, "No complete certificate was found."},
		{"text behind the certificate", good + "trailing", "Text follows the certificate"},
		{"two certificates", good + good, "more than one certificate"},
		{"a certificate and its key", good + keyPEM, "holds a private key"},
		{"a key alone", keyPEM, "holds a private key"},
		{"a block of another type", strings.ReplaceAll(good, "CERTIFICATE", "X509 CRL"), "is not a certificate"},
		{"a block with headers", strings.Replace(good, "-----\n", "-----\nProc-Type: 4,ENCRYPTED\n\n", 1), "is not a certificate"},
		{"a block that is no certificate", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der[:len(der)-3]})), "cannot be read"},
		{"a block with data behind the certificate", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: append(der[:len(der):len(der)], 0)})), "cannot be read"},
		{"a client's certificate", of(nil, func(c *x509.Certificate) { c.IsCA, c.KeyUsage = false, x509.KeyUsageDigitalSignature }), "is not a CA certificate"},
		{"a certificate without basic constraints", of(nil, func(c *x509.Certificate) { c.IsCA, c.BasicConstraintsValid = false, false }), "is not a CA certificate"},
		{"a CA that may not sign certificates", of(nil, func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageDigitalSignature }), "may not sign certificates"},
		{"a CA for servers alone", of(nil, func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} }), "purposes other than client authentication"},
		{"a CA with an RSA key of 1024 bits", of(weak, nil), "is not supported"},
		{"an expired CA", of(nil, func(c *x509.Certificate) { c.NotAfter = now.Add(-time.Minute) }), "expired on Jun 1, 2026"},
		{"a CA that is not valid yet", of(nil, func(c *x509.Certificate) { c.NotBefore = now.Add(time.Minute) }), "is not valid before Jun 1, 2026"},
		{"text over the limit", good + strings.Repeat("\n", MaxAnchorText), "too large"},
	} {
		cert, err := ClientAuthority([]byte(c.text), now)
		switch {
		case c.problem == "" && (err != nil || cert == nil || !cert.IsCA):
			t.Errorf("%s: %v, want it taken", c.what, err)
		case c.problem != "" && (err == nil || cert != nil || !strings.Contains(err.Error(), c.problem)):
			t.Errorf("%s: %v, want a problem with %q", c.what, err, c.problem)
		}
	}
	// The limit of the certificate itself, which the text's limit does not
	// reach for one whose names are long.
	_, large := anchorPEM(t, nil, func(c *x509.Certificate) { c.Subject.Organization = []string{strings.Repeat("x", MaxAnchor)} })
	if _, err := Anchor(large); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("a certificate of %d bytes: %v, want it refused as too large", len(large), err)
	}
	if cert, err := Anchor(der); err != nil || cert.Subject.CommonName != "Example Client CA" {
		t.Errorf("the certificate in DER: %v", err)
	}
}

// The limits hold at their last byte: a certificate and a text of exactly
// the largest size are taken, and one byte more is not.
func TestClientAuthoritySizeLimits(t *testing.T) {
	t.Parallel()
	// An Ed25519 signature has one length, so the size follows from the
	// padding alone.
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sized := func(size int) (string, []byte) {
		t.Helper()
		pad := 0
		for range 8 {
			text, der := anchorPEM(t, key, func(c *x509.Certificate) {
				c.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 55555, 1}, Value: make([]byte, pad)}}
			})
			if len(der) == size {
				return text, der
			}
			pad += size - len(der)
		}
		t.Fatalf("no certificate of %d bytes was made", size)
		return "", nil
	}
	text, der := sized(MaxAnchor)
	if _, err := Anchor(der); err != nil {
		t.Errorf("a certificate of the largest size: %v", err)
	}
	if _, over := sized(MaxAnchor + 1); true {
		if _, err := Anchor(over); err == nil || !strings.Contains(err.Error(), "The CA certificate is too large.") {
			t.Errorf("a certificate one byte over the largest size: %v, want it refused for its size", err)
		}
	}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	full := text + strings.Repeat("\n", MaxAnchorText-len(text))
	if _, err := ClientAuthority([]byte(full), now); err != nil {
		t.Errorf("a text of the largest size: %v", err)
	}
	if _, err := ClientAuthority([]byte(full+"\n"), now); err == nil || !strings.Contains(err.Error(), "The text is too large to be a certificate.") {
		t.Errorf("a text one byte over the largest size: %v, want it refused for its size", err)
	}
}

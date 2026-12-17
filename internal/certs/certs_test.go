package certs

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/brand"
	"software.sslmate.com/src/go-pkcs12"
)

var now = time.Date(2026, 12, 10, 17, 0, 0, 0, time.UTC)

// issue creates a certificate. With a nil parent, it creates a root.
func issue(t *testing.T, edit func(*x509.Certificate), parent *x509.Certificate, parentKey crypto.Signer, key crypto.Signer) *x509.Certificate {
	t.Helper()
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	template := &x509.Certificate{
		SerialNumber: serial, NotBefore: now.Add(-24 * time.Hour), NotAfter: now.AddDate(1, 0, 0),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	edit(template)
	if parent == nil {
		parent, parentKey = template, key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func ecKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// pki is a root CA, an issuing CA under it, and a server certificate issued
// by that CA, with its key.
type pki struct {
	root, authority, leaf *x509.Certificate
	authorityKey, key     *ecdsa.PrivateKey
}

func newPKI(t *testing.T) pki {
	t.Helper()
	rootKey, authorityKey, key := ecKey(t), ecKey(t), ecKey(t)
	ca := func(name string) func(*x509.Certificate) {
		return func(c *x509.Certificate) {
			c.Subject, c.IsCA, c.KeyUsage = pkix.Name{CommonName: name}, true, x509.KeyUsageCertSign
		}
	}
	root := issue(t, ca("Example Root"), nil, nil, rootKey)
	authority := issue(t, ca("Example Issuing"), root, rootKey, authorityKey)
	leaf := issue(t, func(c *x509.Certificate) {
		c.Subject = pkix.Name{CommonName: "visitor.example.com"}
		c.DNSNames, c.IPAddresses = []string{"visitor.example.com"}, []net.IP{net.ParseIP("192.0.2.5")}
		c.ExtKeyUsage, c.OCSPServer = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, []string{"http://ocsp.example.com"}
	}, authority, authorityKey, key)
	return pki{root: root, authority: authority, leaf: leaf, authorityKey: authorityKey, key: key}
}

func certPEM(certs ...*x509.Certificate) []byte {
	var out bytes.Buffer
	for _, cert := range certs {
		pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	}
	return out.Bytes()
}

func pkcs8(t *testing.T, key crypto.Signer) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// wrap encrypts a key with a password the way OpenSSL does: PBES2, PBKDF2
// with HMAC-SHA256, AES-256-CBC.
func wrap(t *testing.T, key crypto.Signer, password string) []byte {
	t.Helper()
	plain := pkcs8(t, key)
	pad := aes.BlockSize - len(plain)%aes.BlockSize
	plain = append(plain, bytes.Repeat([]byte{byte(pad)}, pad)...)
	salt, iv := make([]byte, 16), make([]byte, aes.BlockSize)
	rand.Read(salt)
	rand.Read(iv)
	derived, err := pbkdf2.Key(sha256.New, password, salt, 2048, 32)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := aes.NewCipher(derived)
	data := make([]byte, len(plain))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(data, plain)
	raw := func(v any) asn1.RawValue {
		der, err := asn1.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return asn1.RawValue{FullBytes: der}
	}
	der, err := asn1.Marshal(encryptedKey{
		Algorithm: algorithm{ID: oidPBES2, Params: raw(pbes2Params{
			Derivation: algorithm{ID: oidPBKDF2, Params: raw(pbkdf2Params{Salt: salt, Iterations: 2048,
				PRF: algorithm{ID: asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}, Params: asn1.NullRawValue}})},
			Scheme: algorithm{ID: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}, Params: raw(iv)},
		})},
		Data: data,
	})
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: der})
}

func problem(err error) string {
	var p Problem
	if errors.As(err, &p) {
		return string(p)
	}
	return ""
}

func TestParseAcceptsEveryUploadFormat(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8(t, p.key)})
	sec1, _ := x509.MarshalECPrivateKey(p.key)
	modern, err := pkcs12.Modern.Encode(p.key, p.leaf, []*x509.Certificate{p.authority, p.root}, "s3cret")
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := pkcs12.Legacy.Encode(p.key, p.leaf, []*x509.Certificate{p.authority}, "s3cret")
	if err != nil {
		t.Fatal(err)
	}
	open, err := pkcs12.Passwordless.Encode(p.key, p.leaf, []*x509.Certificate{p.authority}, "")
	if err != nil {
		t.Fatal(err)
	}
	empty, err := pkcs12.Modern.Encode(p.key, p.leaf, []*x509.Certificate{p.authority}, "")
	if err != nil {
		t.Fatal(err)
	}
	//lint:ignore SA1019 the test makes what older tools wrote
	old, err := x509.EncryptPEMBlock(rand.Reader, "EC PRIVATE KEY", sec1, []byte("s3cret"), x509.PEMCipherAES256)
	if err != nil {
		t.Fatal(err)
	}
	// A Windows export through OpenSSL: bag attributes around every block,
	// the chain before the certificate, and Windows line endings.
	windows := "\xef\xbb\xbfBag Attributes\r\n    localKeyID: 01 00 00 00\r\n    friendlyName: visitor\r\nsubject=CN = Example Issuing\r\nissuer=CN = Example Root\r\n" +
		strings.ReplaceAll(string(certPEM(p.authority)), "\n", "\r\n") +
		"Bag Attributes\r\n    localKeyID: 01 00 00 00\r\nsubject=CN = visitor.example.com\r\n" +
		strings.ReplaceAll(string(certPEM(p.leaf)), "\n", "\r\n") +
		"Bag Attributes\r\n    Microsoft Local Key set: <No Values>\r\nKey Attributes\r\n    X509v3 Key Usage: 80\r\n" +
		strings.ReplaceAll(string(keyPEM), "\n", "\r\n") + "\r\n\r\n"
	oldMac := strings.ReplaceAll(string(certPEM(p.leaf, p.authority))+string(keyPEM), "\n", "\r")

	tests := []struct {
		name     string
		files    [][]byte
		password string
		chain    int
	}{
		{"three PEM files", [][]byte{certPEM(p.leaf), keyPEM, certPEM(p.authority, p.root)}, "", 1},
		{"the key first, the chain in reverse order", [][]byte{keyPEM, certPEM(p.root, p.authority, p.leaf)}, "", 1},
		{"one PEM file with the certificate, the chain and the key", [][]byte{append(certPEM(p.leaf, p.authority), keyPEM...)}, "", 1},
		{"no chain", [][]byte{certPEM(p.leaf), keyPEM}, "", 0},
		{"an export with bag attributes and Windows line endings", [][]byte{[]byte(windows)}, "", 1},
		{"CR-only line endings", [][]byte{[]byte(oldMac)}, "", 1},
		{"an EC key in SEC 1 format", [][]byte{certPEM(p.leaf), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: sec1})}, "", 0},
		{"a key with legacy PEM encryption", [][]byte{certPEM(p.leaf, p.authority), pem.EncodeToMemory(old)}, "s3cret", 1},
		{"a key encrypted as PKCS #8", [][]byte{certPEM(p.leaf, p.authority), wrap(t, p.key, "s3cret")}, "s3cret", 1},
		{"DER files", [][]byte{p.leaf.Raw, pkcs8(t, p.key), p.authority.Raw}, "", 1},
		{"base64 without the BEGIN and END lines", [][]byte{[]byte(base64.StdEncoding.EncodeToString(p.leaf.Raw)), keyPEM}, "", 0},
		{"a PFX with modern encryption", [][]byte{modern}, "s3cret", 1},
		{"a PFX with legacy encryption", [][]byte{legacy}, "s3cret", 1},
		{"a PFX without a password", [][]byte{open}, "", 1},
		{"a PFX with an empty password", [][]byte{empty}, "", 1},
		{"a PFX and a separate chain file", [][]byte{open, certPEM(p.root)}, "", 1},
		{"every certificate twice", [][]byte{certPEM(p.leaf, p.leaf, p.authority, p.authority), keyPEM}, "", 1},
	}
	for _, test := range tests {
		bundle, _, err := Parse(test.files, test.password, now)
		if err != nil {
			t.Errorf("%s: Parse returned %v", test.name, err)
			continue
		}
		if !bundle.Leaf.Equal(p.leaf) || len(bundle.Chain) != test.chain || (test.chain == 1 && !bundle.Chain[0].Equal(p.authority)) || !p.key.Equal(bundle.Key) {
			t.Errorf("%s: Parse returned the certificate %s with a chain of %d; want the server certificate, its key and the expected chain", test.name, name(bundle.Leaf), len(bundle.Chain))
		}
		// The web server gets the same two files, whatever the input.
		cert, key, err := bundle.PEM()
		if err != nil || !bytes.Equal(cert, certPEM(append([]*x509.Certificate{p.leaf}, bundle.Chain...)...)) || !bytes.Equal(key, keyPEM) || bytes.Contains(cert, []byte("\r")) {
			t.Errorf("%s: the PEM output is\n%s%s, error %v; want the server certificate with its chain, then the key as PKCS #8, with LF line endings", test.name, cert, key, err)
		}
	}

	// The key and the chain read back unchanged.
	cert, key, _ := (&Bundle{Leaf: p.leaf, Chain: []*x509.Certificate{p.authority}, Key: p.key}).PEM()
	if back, err := ReadKey(key); err != nil || !p.key.Equal(back) {
		t.Errorf("ReadKey on the PEM output: error %v; want no error and the same key", err)
	}
	if back, err := ReadChain(cert); err != nil || len(back) != 2 || !back[0].Equal(p.leaf) {
		t.Errorf("ReadChain on the PEM output: error %v; want no error and 2 certificates, the server certificate first", err)
	}
}

func TestParseNotesDescribeAndCovers(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8(t, p.key)})
	notes := func(files ...[]byte) string {
		t.Helper()
		_, notes, err := Parse(files, "", now)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(notes, "\n")
	}
	if got := notes(certPEM(p.leaf, p.authority), keyPEM); got != "" {
		t.Errorf("notes for a certificate with its complete chain: %s, want none", got)
	}
	if got := notes(certPEM(p.leaf), keyPEM); !strings.Contains(got, "Example Issuing, was not included") || !strings.Contains(got, "stapling") {
		t.Errorf("notes for a certificate without its chain: %s, want \"Example Issuing, was not included\" and a note about stapling", got)
	}
	if got := notes(certPEM(p.leaf, p.authority, p.root), keyPEM); !strings.Contains(got, "The root certificate Example Root was omitted") {
		t.Errorf("notes for a chain that includes the root: %s, want \"The root certificate Example Root was omitted\"", got)
	}
	stray := issue(t, func(c *x509.Certificate) { c.Subject, c.IsCA = pkix.Name{CommonName: "Another"}, true }, nil, nil, ecKey(t))
	if got := notes(certPEM(p.leaf, p.authority, stray), keyPEM); !strings.Contains(got, "1 of the certificates are not part") {
		t.Errorf("notes for a chain with an unrelated certificate: %s, want \"1 of the certificates are not part\"", got)
	}
	soon := issue(t, func(c *x509.Certificate) {
		c.Subject, c.DNSNames, c.NotAfter = pkix.Name{CommonName: "soon"}, []string{"soon.example.com"}, now.Add(10*24*time.Hour)
	}, p.authority, p.authorityKey, p.key)
	if got := notes(certPEM(soon, p.authority), keyPEM); !strings.Contains(got, "within 30 days") {
		t.Errorf("notes for a certificate that expires in 10 days: %s, want \"within 30 days\"", got)
	}
	// A root that issued the certificate directly is kept as its chain.
	rootKey := ecKey(t)
	root := issue(t, func(c *x509.Certificate) {
		c.Subject, c.IsCA, c.KeyUsage = pkix.Name{CommonName: "Small Root"}, true, x509.KeyUsageCertSign
	}, nil, nil, rootKey)
	direct := issue(t, func(c *x509.Certificate) {
		c.Subject, c.DNSNames = pkix.Name{CommonName: "direct"}, []string{"direct.example.com"}
	}, root, rootKey, p.key)
	bundle, said, err := Parse([][]byte{certPEM(direct, root), keyPEM}, "", now)
	if err != nil {
		t.Errorf("a certificate issued directly by a root: Parse returned the error %v; want a chain of 1, no notes and no error", err)
	} else if len(bundle.Chain) != 1 || len(said) != 0 {
		t.Errorf("a certificate issued directly by a root: chain of %d, notes %v; want a chain of 1 and no notes", len(bundle.Chain), said)
	}

	info := Describe(p.leaf, []*x509.Certificate{p.authority})
	if info.Subject != "visitor.example.com" || info.Issuer != "Example Issuing" || strings.Join(info.Names, " ") != "visitor.example.com 192.0.2.5" ||
		info.Key != "ECDSA (P-256)" || info.SelfSigned || !info.Stapling || len(info.Fingerprint) != 95 || strings.Join(info.Chain, "") != "Example Issuing" {
		t.Errorf("Describe returned %+v; want the subject, issuer, names, key type, fingerprint and chain of the server certificate, not self-signed, with stapling", info)
	}
	if Describe(p.leaf, nil).Stapling {
		t.Error("Describe reports stapling without the issuer's certificate")
	}
	if !Covers(p.leaf, "visitor.example.com") || !Covers(p.leaf, "192.0.2.5") || Covers(p.leaf, "other.example.com") || Covers(p.leaf, "192.0.2.6") {
		t.Error("Covers is wrong: want true for visitor.example.com and 192.0.2.5, false for other.example.com and 192.0.2.6")
	}
}

func TestParseRejectsInvalidUploadsWithReason(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8(t, p.key)})
	otherKey := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8(t, ecKey(t))})
	pfx, _ := pkcs12.Modern.Encode(p.key, p.leaf, nil, "s3cret")
	leafOf := func(edit func(*x509.Certificate)) []byte {
		return certPEM(issue(t, func(c *x509.Certificate) {
			c.Subject, c.DNSNames = pkix.Name{CommonName: "visitor.example.com"}, []string{"visitor.example.com"}
			edit(c)
		}, p.authority, p.authorityKey, p.key))
	}
	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	weakCert := issue(t, func(c *x509.Certificate) {
		c.Subject, c.DNSNames = pkix.Name{CommonName: "weak"}, []string{"weak.example.com"}
	}, p.authority, p.authorityKey, weak)
	cut := certPEM(p.leaf)
	cut = cut[:len(cut)/2]

	tests := []struct {
		name     string
		files    [][]byte
		password string
		want     string
	}{
		{"no files", nil, "", "No certificate or private key was found"},
		{"plain text", [][]byte{[]byte("Dear administrator, please find attached")}, "", "is not PEM, DER"},
		{"a certificate without a key", [][]byte{certPEM(p.leaf, p.authority)}, "", "but no private key"},
		{"a key without a certificate", [][]byte{keyPEM}, "", "but no certificate"},
		{"a key that does not match the certificate", [][]byte{certPEM(p.leaf), otherKey}, "", "The private key does not match any of the certificates"},
		{"the CA certificate with the server's key", [][]byte{certPEM(p.authority), keyPEM}, "", "The private key does not match"},
		{"a truncated PEM file", [][]byte{cut, keyPEM}, "", "A PEM file is incomplete"},
		{"a damaged certificate", [][]byte{pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.leaf.Raw[:100]}), keyPEM}, "", "damaged or incomplete"},
		{"a PFX without its password", [][]byte{pfx}, "", "password-protected"},
		{"a PFX with a wrong password", [][]byte{pfx}, "wrong", "Incorrect password for the PFX file."},
		{"an encrypted key without its password", [][]byte{certPEM(p.leaf), wrap(t, p.key, "s3cret")}, "", "The private key is password-protected."},
		{"an encrypted key with a wrong password", [][]byte{certPEM(p.leaf), wrap(t, p.key, "s3cret")}, "wrong", "Incorrect password for the private key."},
		{"an expired certificate", [][]byte{leafOf(func(c *x509.Certificate) { c.NotBefore, c.NotAfter = now.AddDate(-2, 0, 0), now.AddDate(0, 0, -1) }), keyPEM}, "", "The certificate expired on Dec 9, 2026."},
		{"a certificate without a subject alternative name", [][]byte{leafOf(func(c *x509.Certificate) { c.DNSNames = nil }), keyPEM}, "", "no subject alternative name"},
		{"a certificate for email protection only", [][]byte{leafOf(func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageEmailProtection} }), keyPEM}, "", "not valid for server authentication"},
		{"a CA certificate with its own key", [][]byte{certPEM(p.authority), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8(t, p.authorityKey)})}, "", "a CA certificate, not a server certificate"},
		{"a 1024-bit RSA key", [][]byte{certPEM(weakCert), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8(t, weak)})}, "", "has 1024 bits"},
		{"a file larger than MaxFile", [][]byte{bytes.Repeat([]byte("A"), MaxFile+1)}, "", "too large to be a certificate file"},
	}
	for _, test := range tests {
		if _, _, err := Parse(test.files, test.password, now); !strings.Contains(problem(err), test.want) {
			t.Errorf("%s: Parse returned %v, want a Problem that contains %q", test.name, err, test.want)
		}
	}
}

func TestAuthorities(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	text := "subject=CN = Example Root\r\n" + strings.ReplaceAll(string(certPEM(p.root, p.authority, p.root)), "\n", "\r\n")
	clean, list, err := Authorities([]byte(text), now)
	if err != nil || len(list) != 2 || clean != string(certPEM(p.root, p.authority)) {
		t.Errorf("two CA certificates, one of them twice: %d certificates, error %v; want 2 certificates and each once in the clean PEM, which is\n%s", len(list), err, clean)
	}
	if clean, list, err := Authorities([]byte("  \n"), now); err != nil || clean != "" || list != nil {
		t.Errorf("blank text: PEM %q, certificates %v, error %v; want no PEM, no certificates and no error", clean, list, err)
	}
	if clean, _, err := Authorities(p.root.Raw, now); err != nil || clean != string(certPEM(p.root)) {
		t.Errorf("a CA certificate in DER: error %v; want no error and the certificate as PEM", err)
	}
	for want, text := range map[string][]byte{
		"is not a CA certificate":  certPEM(p.leaf),
		"No certificate was found": []byte("-----BEGIN PRIVATE KEY-----\n" + base64.StdEncoding.EncodeToString(pkcs8(t, p.key)) + "\n-----END PRIVATE KEY-----\n"),
		"is not PEM":               []byte("dc1.example.com"),
		"expired on": certPEM(issue(t, func(c *x509.Certificate) {
			c.Subject, c.IsCA, c.NotAfter = pkix.Name{CommonName: "Old Root"}, true, now.Add(-time.Hour)
		}, nil, nil, ecKey(t))),
	} {
		if _, _, err := Authorities(text, now); !strings.Contains(problem(err), want) {
			t.Errorf("want a Problem that contains %s, got %v", want, err)
		}
	}
}

func TestSelfSignedCredentialAndRequest(t *testing.T) {
	t.Parallel()
	bundle, err := SelfSigned([]string{" Visitor.Example.com ", "192.0.2.5", "", "::1"}, now)
	if err != nil {
		t.Fatal(err)
	}
	leaf := bundle.Leaf
	if !selfSigned(leaf) || leaf.IsCA || !Covers(leaf, "visitor.example.com") || !Covers(leaf, "192.0.2.5") || !Covers(leaf, "::1") ||
		leaf.NotAfter.Sub(now) < 700*24*time.Hour || leaf.Subject.CommonName != "visitor.example.com" {
		t.Errorf("self-signed certificate: %+v; want a self-signed certificate that is not a CA, covers the three hosts, is valid for at least 700 days and has the subject visitor.example.com", Describe(leaf, nil))
	}
	// This package accepts the certificate as an upload.
	cert, key, _ := bundle.PEM()
	if _, notes, err := Parse([][]byte{cert, key}, "", now); err != nil || len(notes) != 0 {
		t.Errorf("Parse on the self-signed certificate and its key: notes %v, error %v; want no notes and no error", notes, err)
	}
	for _, hosts := range [][]string{nil, {""}, {"not a name"}, {"visitor.example.com/admin"}, {"-x.example.com"}, {"a..b"}, make([]string, 0)} {
		if _, err := SelfSigned(hosts, now); problem(err) == "" {
			t.Errorf("SelfSigned for the hosts %q: error %v, want a Problem", hosts, err)
		}
	}

	// The credential for authenticating elsewhere: an RSA key, as Entra ID
	// requires, in a certificate that names the application and no host.
	proof, err := Credential(now)
	if err != nil {
		t.Fatal(err)
	}
	if leaf := proof.Leaf; !selfSigned(leaf) || leaf.IsCA || leaf.Subject.CommonName != brand.Name || len(leaf.DNSNames) != 0 ||
		keyWords(leaf.PublicKey) != "RSA (3072 bits)" || leaf.NotAfter.Sub(now) < 700*24*time.Hour || !samePublic(leaf.PublicKey, proof.Key.Public()) {
		t.Errorf("credential certificate: %+v; want a self-signed certificate that is not a CA, names the application and no host, has a 3072-bit RSA key that matches the bundle's key and is valid for at least 700 days", Describe(leaf, nil))
	}

	// A signing request: the CA signs it, and Pair combines the issued
	// certificate with the key.
	p := newPKI(t)
	for _, kind := range []string{KeyECDSA, KeyRSA} {
		key, text, err := Request([]string{"visitor.example.com", "192.0.2.5"}, "Example Aerospace", kind)
		if err != nil {
			t.Fatal(err)
		}
		block, _ := pem.Decode(text)
		request, err := x509.ParseCertificateRequest(block.Bytes)
		if err != nil || request.CheckSignature() != nil || request.Subject.CommonName != "visitor.example.com" || request.Subject.Organization[0] != "Example Aerospace" ||
			len(request.DNSNames) != 1 || len(request.IPAddresses) != 1 {
			t.Fatalf("the %s signing request: %+v, error %v; want a valid signature, the subject visitor.example.com, the organization Example Aerospace, one DNS name and one IP address", kind, request, err)
		}
		signed := issue(t, func(c *x509.Certificate) {
			c.Subject, c.DNSNames, c.IPAddresses = request.Subject, request.DNSNames, request.IPAddresses
		}, p.authority, p.authorityKey, key)
		// The CA returns the certificate with its chain, in PKCS #7 order
		// or any other.
		bundle, _, err := Pair([][]byte{certPEM(p.authority, signed)}, key, now)
		if err != nil || !bundle.Leaf.Equal(signed) || len(bundle.Chain) != 1 {
			t.Errorf("Pair for the %s request with the issued certificate: error %v; want no error, the issued certificate and a chain of 1", kind, err)
		}
		// A certificate issued for another request does not match.
		if _, _, err := Pair([][]byte{certPEM(p.leaf, p.authority)}, key, now); !strings.Contains(problem(err), "matches the CSR") {
			t.Errorf("Pair for the %s request with a certificate issued for another key: error %v, want a Problem that contains \"matches the CSR\"", kind, err)
		}
	}
	if _, _, err := Request([]string{"visitor.example.com"}, "", "dsa"); problem(err) == "" {
		t.Error("Request with the key type \"dsa\" returned no Problem")
	}
}

func TestHandedAcceptsOnlyPEM(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8(t, p.key)})
	bundle, _, err := Handed(append(certPEM(p.leaf), keyPEM...), now)
	if err != nil || !bundle.Leaf.Equal(p.leaf) {
		t.Fatalf("Handed on a certificate and its key in one PEM file: error %v; want no error and that certificate", err)
	}
	// A PKCS #12 file sets its own iteration count for decryption, and DER
	// and bare base64 are upload formats only: Handed reads none of them.
	pfx, _ := pkcs12.Passwordless.Encode(p.key, p.leaf, nil, "")
	for name, file := range map[string][]byte{
		"a PKCS #12 file":             pfx,
		"a certificate in DER":        p.leaf.Raw,
		"a certificate without a key": certPEM(p.leaf),
		"a key without a certificate": keyPEM,
		"an empty file":               nil,
	} {
		if _, _, err := Handed(file, now); err == nil {
			t.Errorf("Handed accepted %s, want an error", name)
		}
	}
}

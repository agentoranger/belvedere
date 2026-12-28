package certs

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/brand"
	"github.com/agentoranger/belvedere/internal/web"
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
	if p, ok := errors.AsType[web.Problem](err); ok {
		return string(p)
	}
	return ""
}

// opaque is a working signer of a type that has no PKCS #8 form.
type opaque struct{ crypto.Signer }

var (
	oidHMACSHA256 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	oidAES256CBC  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
)

// sealed is an encrypted key taken apart. A test changes one part to state
// what no tool writes, and der puts the file together.
type sealed struct {
	kdf, prf, cipher asn1.ObjectIdentifier
	salt, iv, data   []byte
	iterations       int
}

// padded adds the PKCS #7 padding that the encryption of a key ends with.
func padded(plain []byte) []byte {
	pad := aes.BlockSize - len(plain)%aes.BlockSize
	return append(bytes.Clone(plain), bytes.Repeat([]byte{byte(pad)}, pad)...)
}

// seal encrypts whole blocks of plain text with AES-256-CBC and a key that
// PBKDF2 derives with the given iteration count. With a PRF, which must be
// HMAC-SHA256, the file names it. Without one the file names none, which
// means HMAC-SHA1.
func seal(t *testing.T, blocks []byte, password string, prf asn1.ObjectIdentifier, iterations int) sealed {
	t.Helper()
	s := sealed{
		kdf: oidPBKDF2, prf: prf, cipher: oidAES256CBC, iterations: iterations,
		salt: make([]byte, 16), iv: make([]byte, aes.BlockSize), data: make([]byte, len(blocks)),
	}
	rand.Read(s.salt)
	rand.Read(s.iv)
	hash := sha1.New
	if prf != nil {
		hash = sha256.New
	}
	derived, err := pbkdf2.Key(hash, password, s.salt, iterations, 32)
	if err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(derived)
	if err != nil {
		t.Fatal(err)
	}
	cipher.NewCBCEncrypter(block, s.iv).CryptBlocks(s.data, blocks)
	return s
}

// der returns the encrypted key as the content of an ENCRYPTED PRIVATE KEY
// block.
func (s sealed) der(t *testing.T) []byte {
	t.Helper()
	raw := func(v any) asn1.RawValue {
		der, err := asn1.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return asn1.RawValue{FullBytes: der}
	}
	derive := pbkdf2Params{Salt: s.salt, Iterations: s.iterations}
	if s.prf != nil {
		derive.PRF = algorithm{ID: s.prf, Params: asn1.NullRawValue}
	}
	der, err := asn1.Marshal(encryptedKey{
		Algorithm: algorithm{ID: oidPBES2, Params: raw(pbes2Params{
			Derivation: algorithm{ID: s.kdf, Params: raw(derive)},
			Scheme:     algorithm{ID: s.cipher, Params: raw(s.iv)},
		})},
		Data: s.data,
	})
	if err != nil {
		t.Fatal(err)
	}
	return der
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
		bundle, _, err := Parse(test.files, test.password, Server, now)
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
	// A key that cannot be written is an error, never a certificate file
	// with an empty key file beside it.
	if cert, key, err := (&Bundle{Leaf: p.leaf, Key: opaque{p.key}}).PEM(); err == nil {
		t.Errorf("PEM for a bundle whose key has no PKCS #8 form: %d bytes of certificate, %d bytes of key and no error; want an error", len(cert), len(key))
	}
}

func TestParseNotesDescribeAndCovers(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8(t, p.key)})
	notes := func(files ...[]byte) string {
		t.Helper()
		_, notes, err := Parse(files, "", Server, now)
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
		c.Subject, c.DNSNames, c.NotBefore, c.NotAfter = pkix.Name{CommonName: "soon"}, []string{"soon.example.com"}, now.AddDate(-1, 0, 0), now.Add(10*24*time.Hour)
	}, p.authority, p.authorityKey, p.key)
	if got := notes(certPEM(soon, p.authority), keyPEM); !strings.Contains(got, "within 30 days") {
		t.Errorf("notes for a certificate that expires in 10 days: %s, want \"within 30 days\"", got)
	}
	// The warning is for less than 30 days, so the last moment without it
	// is 30 days exactly.
	expires := func(in time.Duration) *x509.Certificate {
		return issue(t, func(c *x509.Certificate) {
			c.Subject, c.DNSNames, c.NotBefore, c.NotAfter = pkix.Name{CommonName: "edge"}, []string{"edge.example.com"}, now.AddDate(-1, 0, 0), now.Add(in)
		}, p.authority, p.authorityKey, p.key)
	}
	if got := notes(certPEM(expires(Expiring), p.authority), keyPEM); got != "" {
		t.Errorf("notes for a certificate that expires in exactly 30 days: %s, want none", got)
	}
	if got := notes(certPEM(expires(Expiring-time.Second), p.authority), keyPEM); !strings.Contains(got, "within 30 days") {
		t.Errorf("notes for a certificate that expires in 30 days less a second: %s, want \"within 30 days\"", got)
	}
	// A root that issued the certificate directly is kept as its chain.
	rootKey := ecKey(t)
	root := issue(t, func(c *x509.Certificate) {
		c.Subject, c.IsCA, c.KeyUsage = pkix.Name{CommonName: "Small Root"}, true, x509.KeyUsageCertSign
	}, nil, nil, rootKey)
	direct := issue(t, func(c *x509.Certificate) {
		c.Subject, c.DNSNames = pkix.Name{CommonName: "direct"}, []string{"direct.example.com"}
	}, root, rootKey, p.key)
	bundle, said, err := Parse([][]byte{certPEM(direct, root), keyPEM}, "", Server, now)
	if err != nil {
		t.Errorf("a certificate issued directly by a root: Parse returned the error %v; want a chain of 1, no notes and no error", err)
	} else if len(bundle.Chain) != 1 || len(said) != 0 {
		t.Errorf("a certificate issued directly by a root: chain of %d, notes %v; want a chain of 1 and no notes", len(bundle.Chain), said)
	}

	info := Describe(p.leaf, []*x509.Certificate{p.authority})
	if info.Subject != "visitor.example.com" || info.Issuer != "Example Issuing" || strings.Join(info.Names, " ") != "visitor.example.com 192.0.2.5" ||
		info.Key != "ECDSA (NIST P-256)" || info.SelfSigned || !info.Stapling || len(info.Fingerprint) != 95 || strings.Join(info.Chain, "") != "Example Issuing" {
		t.Errorf("Describe returned %+v; want the subject, issuer, names, key type, fingerprint and chain of the server certificate, not self-signed, with stapling", info)
	}
	if alone := Describe(p.leaf, nil); alone.Stapling || !alone.Responder {
		t.Error("Describe reports stapling without the issuer's certificate, or no responder for a certificate that names one")
	}
	if without := Describe(p.authority, []*x509.Certificate{p.root}); without.Stapling || without.Responder {
		t.Error("Describe reports stapling or a responder for a certificate that names no OCSP responder")
	}
	if !Covers(p.leaf, "visitor.example.com") || !Covers(p.leaf, "192.0.2.5") || Covers(p.leaf, "other.example.com") || Covers(p.leaf, "192.0.2.6") {
		t.Error("Covers is wrong: want true for visitor.example.com and 192.0.2.5, false for other.example.com and 192.0.2.6")
	}
}

// A certificate is checked for what it will be used for. One that is
// presented to another server needs no host name, and the note on a missing
// issuer says what that server does.
func TestParseChecksThePurpose(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8(t, p.key)})
	usable := func(usage x509.ExtKeyUsage, names ...string) []byte {
		return certPEM(issue(t, func(c *x509.Certificate) {
			c.Subject, c.DNSNames, c.ExtKeyUsage = pkix.Name{CommonName: "visitor"}, names, []x509.ExtKeyUsage{usage}
		}, p.authority, p.authorityKey, p.key), p.authority)
	}
	client, server := usable(x509.ExtKeyUsageClientAuth), usable(x509.ExtKeyUsageServerAuth, "visitor.example.com")
	either := usable(x509.ExtKeyUsageAny, "visitor.example.com")
	for _, test := range []struct {
		name    string
		files   []byte
		purpose Purpose
		want    string
	}{
		{"a client certificate without a host name, to present", client, Client, ""},
		{"a client certificate, to serve", client, Server, "The certificate is not valid for server authentication."},
		{"a server certificate, to serve", server, Server, ""},
		{"a server certificate, to present", server, Client, "The certificate is not valid for client authentication."},
		{"a certificate for any use, to serve", either, Server, ""},
		{"a certificate for any use, to present", either, Client, ""},
	} {
		if _, notes, err := Parse([][]byte{test.files, keyPEM}, "", test.purpose, now); problem(err) != test.want || len(notes) != 0 {
			t.Errorf("%s: error %v, notes %v; want the Problem %q and no notes", test.name, err, notes, test.want)
		}
	}
	authorityKey := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8(t, p.authorityKey)})
	if _, _, err := Parse([][]byte{certPEM(p.authority), authorityKey}, "", Client, now); problem(err) != "This is a CA certificate, not a client certificate. The private key belongs to Example Issuing." {
		t.Errorf("a CA certificate to present: error %v, want the Problem that it is not a client certificate", err)
	}
	leaf, _ := pem.Decode(client)
	_, notes, err := Parse([][]byte{pem.EncodeToMemory(leaf), keyPEM}, "", Client, now)
	if want := "The issuer certificate, Example Issuing, was not included. The syslog server may reject the certificate. Import the full certificate chain."; err != nil || len(notes) != 1 || notes[0] != want {
		t.Errorf("a client certificate without its issuer: notes %v, error %v; want the note %q", notes, err, want)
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
		{"base64 of a certificate followed by other text", [][]byte{[]byte(base64.StdEncoding.EncodeToString(p.leaf.Raw) + "!"), keyPEM}, "", "is not PEM, DER"},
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
		if _, _, err := Parse(test.files, test.password, Server, now); !strings.Contains(problem(err), test.want) {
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
	bundle, err := SelfSigned([]string{" Visitor.Example.com ", "192.0.2.5", "", "::1"}, "", now)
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
	if _, notes, err := Parse([][]byte{cert, key}, "", Server, now); err != nil || len(notes) != 0 {
		t.Errorf("Parse on the self-signed certificate and its key: notes %v, error %v; want no notes and no error", notes, err)
	}
	for _, hosts := range [][]string{nil, {""}, {"not a name"}, {"visitor.example.com/admin"}, {"-x.example.com"}, {"a..b"}, make([]string, 0)} {
		if _, err := SelfSigned(hosts, "", now); problem(err) == "" {
			t.Errorf("SelfSigned for the hosts %q: error %v, want a Problem", hosts, err)
		}
	}

	// With addresses only, the certificate is named for the application.
	only, err := SelfSigned([]string{"192.0.2.5"}, "", now)
	if err != nil {
		t.Fatalf("SelfSigned for the address 192.0.2.5 alone: error %v, want a certificate", err)
	}
	if got := only.Leaf.Subject.CommonName; got != brand.Name || !Covers(only.Leaf, "192.0.2.5") {
		t.Errorf("SelfSigned for the address 192.0.2.5 alone: subject %q, covers the address: %t; want the subject %q and the address covered", got, Covers(only.Leaf, "192.0.2.5"), brand.Name)
	}

	// The credential for authenticating elsewhere: an RSA key, as Entra ID
	// requires, in a certificate that names the application and no host.
	proof, err := Credential(now)
	if err != nil {
		t.Fatal(err)
	}
	if leaf := proof.Leaf; !selfSigned(leaf) || leaf.IsCA || leaf.Subject.CommonName != brand.Name || len(leaf.DNSNames) != 0 ||
		keyWords(leaf.PublicKey) != "RSA (3072-bit)" || leaf.NotAfter.Sub(now) < 700*24*time.Hour || !SamePublic(leaf.PublicKey, proof.Key.Public()) {
		t.Errorf("credential certificate: %+v; want a self-signed certificate that is not a CA, names the application and no host, has a 3072-bit RSA key that matches the bundle's key and is valid for at least 700 days", Describe(leaf, nil))
	}

	// Every algorithm that is offered generates a key of its own kind, in
	// the words that a page has for it.
	var labels []string
	made := map[Key]crypto.PublicKey{}
	for _, k := range Keys {
		key, err := newKey(k.Value)
		if err != nil {
			t.Fatalf("a key of the algorithm %q: %v", k.Value, err)
		}
		if found, known := KeyFor(k.Value); !known || found != k || keyWords(key.Public()) != k.Label {
			t.Errorf("the algorithm %q is known: %t, as %+v; its key is called %q, want %q", k.Value, known, found, keyWords(key.Public()), k.Label)
		}
		labels, made[k] = append(labels, k.Label), key.Public()
	}
	for _, k := range Keys {
		for of, key := range made {
			if k.Is(key) != (of == k) {
				t.Errorf("a key of the algorithm %q is of the algorithm %q: %t", of.Value, k.Value, k.Is(key))
			}
		}
	}
	if want := "ECDSA (NIST P-256), ECDSA (NIST P-384), RSA (2048-bit), RSA (3072-bit), RSA (4096-bit)"; strings.Join(labels, ", ") != want {
		t.Errorf("the key algorithms are %q, want %q", labels, want)
	}
	for _, kind := range []string{"ecdsa", "rsa", "ed25519", "rsa1024", "RSA3072"} {
		if _, known := KeyFor(kind); known {
			t.Errorf("the algorithm %q is known", kind)
		}
		if _, err := SelfSigned([]string{"visitor.example.com"}, kind, now); problem(err) != "Unknown key type." {
			t.Errorf("a self-signed certificate with a key of the algorithm %q: %v, want the Problem \"Unknown key type.\"", kind, err)
		}
	}
	if (Key{}).Is(made[Keys[0]]) {
		t.Error("a key is of the algorithm that is none")
	}
	for kind, want := range map[string]string{"ec384": "ECDSA (NIST P-384)", "rsa2048": "RSA (2048-bit)"} {
		if bundle, err := SelfSigned([]string{"visitor.example.com"}, kind, now); err != nil || Describe(bundle.Leaf, nil).Key != want {
			t.Errorf("a self-signed certificate with a key of the algorithm %q: error %v, want a key that is called %q", kind, err, want)
		}
	}

	// A signing request: the CA signs it, and Pair combines the issued
	// certificate with the key.
	p := newPKI(t)
	for _, kind := range []string{"", KeyRSA} {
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
		// An empty file among the files is skipped, as Parse skips it.
		bundle, _, err = Pair([][]byte{nil, certPEM(signed), {}, certPEM(p.authority)}, key, now)
		if err != nil || !bundle.Leaf.Equal(signed) || len(bundle.Chain) != 1 {
			t.Errorf("Pair for the %s request with the issued certificate, its chain and two empty files: error %v; want no error, the issued certificate and a chain of 1", kind, err)
		}
		// A certificate issued for another request does not match.
		if _, _, err := Pair([][]byte{certPEM(p.leaf, p.authority)}, key, now); !strings.Contains(problem(err), "matches the CSR") {
			t.Errorf("Pair for the %s request with a certificate issued for another key: error %v, want a Problem that contains \"matches the CSR\"", kind, err)
		}
		// Any other rejection reaches the Administrator as it is.
		old := issue(t, func(c *x509.Certificate) {
			c.Subject, c.DNSNames = request.Subject, request.DNSNames
			c.NotBefore, c.NotAfter = now.AddDate(-2, 0, 0), now.AddDate(0, 0, -1)
		}, p.authority, p.authorityKey, key)
		if bundle, _, err := Pair([][]byte{certPEM(old, p.authority)}, key, now); bundle != nil || !strings.Contains(problem(err), "The certificate expired on Dec 9, 2026.") {
			t.Errorf("Pair for the %s request with an expired certificate: a bundle: %t, error %v; want no bundle and a Problem that contains \"The certificate expired on Dec 9, 2026.\"", kind, bundle != nil, err)
		}
	}
	// A request for addresses only is named for the first of them.
	_, text, err := Request([]string{"192.0.2.5", "192.0.2.6"}, "", "")
	if err != nil {
		t.Fatalf("Request for two addresses and no host name: error %v, want a signing request", err)
	}
	block, _ := pem.Decode(text)
	request, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatalf("the signing request for two addresses does not parse: %v", err)
	}
	if request.Subject.CommonName != "192.0.2.5" || len(request.Subject.Organization) != 0 || len(request.DNSNames) != 0 || len(request.IPAddresses) != 2 {
		t.Errorf("the signing request for two addresses and no organization: subject %q, organization %q, %d DNS names, %d IP addresses; want the subject 192.0.2.5, no organization, no DNS name and 2 IP addresses",
			request.Subject.CommonName, request.Subject.Organization, len(request.DNSNames), len(request.IPAddresses))
	}
	if _, _, err := Request([]string{"visitor.example.com"}, "", "dsa"); problem(err) == "" {
		t.Error("Request with the key type \"dsa\" returned no Problem")
	}
}

func TestHandedAcceptsOnlyPEM(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8(t, p.key)})
	bundle, err := Handed(append(certPEM(p.leaf), keyPEM...), now)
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
		if _, err := Handed(file, now); err == nil {
			t.Errorf("Handed accepted %s, want an error", name)
		}
	}
	// Half a pair is reported as that, not as a key that matches nothing.
	for name, file := range map[string][]byte{"a certificate without a key": certPEM(p.leaf), "a key without a certificate": keyPEM} {
		if _, err := Handed(file, now); problem(err) != "Expected one certificate with its private key." {
			t.Errorf("Handed on %s: error %v, want the Problem \"Expected one certificate with its private key.\"", name, err)
		}
	}
}

func TestUploadLimits(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8(t, p.key)})
	// filled makes a PEM file exactly size bytes long with blank lines,
	// which every reader ignores.
	filled := func(file []byte, size int) []byte {
		return append(bytes.Clone(file), bytes.Repeat([]byte("\n"), size-len(file))...)
	}
	sized := []struct {
		name string
		most int
		read func(size int) error
		want string
	}{
		{"Parse", MaxFile, func(size int) error {
			_, _, err := Parse([][]byte{filled(append(certPEM(p.leaf, p.authority), keyPEM...), size)}, "", Server, now)
			return err
		}, "A file is too large to be a certificate file."},
		{"Pair", MaxFile, func(size int) error {
			_, _, err := Pair([][]byte{filled(certPEM(p.leaf, p.authority), size)}, p.key, now)
			return err
		}, "A file is too large to be a certificate file."},
		{"Authorities", MaxCA, func(size int) error {
			_, _, err := Authorities(filled(certPEM(p.root, p.authority), size), now)
			return err
		}, "The text is too large to be a certificate."},
	}
	for _, test := range sized {
		if err := test.read(test.most); err != nil {
			t.Errorf("%s on a file of %d bytes, the largest allowed: error %v, want none", test.name, test.most, err)
		}
		if err := test.read(test.most + 1); problem(err) != test.want {
			t.Errorf("%s on a file of %d bytes, one more than allowed: error %v, want the Problem %q", test.name, test.most+1, err, test.want)
		}
	}

	// The limit on certificates counts every certificate in the files,
	// repeated or not.
	counted := func(count int) []byte {
		certs := []*x509.Certificate{p.leaf}
		for len(certs) < count {
			certs = append(certs, p.authority)
		}
		return certPEM(certs...)
	}
	if bundle, _, err := Parse([][]byte{counted(maxCerts), keyPEM}, "", Server, now); err != nil || len(bundle.Chain) != 1 {
		t.Errorf("Parse on %d certificates, the most allowed: error %v; want no error and a chain of 1", maxCerts, err)
	}
	if _, _, err := Parse([][]byte{counted(maxCerts + 1), keyPEM}, "", Server, now); problem(err) != "The files contain 33 certificates. A certificate chain may have at most 32." {
		t.Errorf("Parse on %d certificates, one more than allowed: error %v, want the Problem \"The files contain 33 certificates. A certificate chain may have at most 32.\"", maxCerts+1, err)
	}
	if bundle, _, err := Pair([][]byte{counted(maxCerts)}, p.key, now); err != nil || len(bundle.Chain) != 1 {
		t.Errorf("Pair on %d certificates, the most allowed: error %v; want no error and a chain of 1", maxCerts, err)
	}
	if _, _, err := Pair([][]byte{counted(maxCerts + 1)}, p.key, now); problem(err) != "The files contain 33 certificates. A certificate chain may have at most 32." {
		t.Errorf("Pair on %d certificates, one more than allowed: error %v, want the Problem \"The files contain 33 certificates. A certificate chain may have at most 32.\"", maxCerts+1, err)
	}
	if bundle, err := Handed(append(counted(maxCerts), keyPEM...), now); err != nil || len(bundle.Chain) != 1 {
		t.Errorf("Handed on %d certificates, the most allowed: error %v; want no error and a chain of 1", maxCerts, err)
	}
	if _, err := Handed(append(counted(maxCerts+1), keyPEM...), now); problem(err) != "Expected one certificate with its private key." {
		t.Errorf("Handed on %d certificates, one more than allowed: error %v, want the Problem \"Expected one certificate with its private key.\"", maxCerts+1, err)
	}
}

func TestParseChainFollowsSignatures(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8(t, p.key)})
	ca := func(name string) func(*x509.Certificate) {
		return func(c *x509.Certificate) {
			c.Subject, c.IsCA, c.KeyUsage = pkix.Name{CommonName: name}, true, x509.KeyUsageCertSign
		}
	}
	// A CA certificate with the issuer's name and another key did not sign
	// the certificate, even where the file has it first.
	namesake := issue(t, ca("Example Issuing"), nil, nil, ecKey(t))
	bundle, notes, err := Parse([][]byte{certPEM(p.leaf, namesake, p.authority), keyPEM}, "", Server, now)
	if err != nil {
		t.Fatalf("Parse with a second CA certificate of the issuer's name: error %v, want none", err)
	}
	if len(bundle.Chain) != 1 || !bundle.Chain[0].Equal(p.authority) || !strings.Contains(strings.Join(notes, "\n"), "1 of the certificates are not part") {
		t.Errorf("Parse with a second CA certificate of the issuer's name: a chain of %d, notes %q; want a chain of the one certificate that signed, and the note \"1 of the certificates are not part\"", len(bundle.Chain), notes)
	}

	// A certificate that has its issuer's name is not self-signed: only its
	// signature decides that.
	sharedKey := ecKey(t)
	shared := issue(t, ca("Example Shared Name"), nil, nil, sharedKey)
	twin := issue(t, func(c *x509.Certificate) {
		c.Subject, c.DNSNames = pkix.Name{CommonName: "Example Shared Name"}, []string{"twin.example.com"}
	}, shared, sharedKey, p.key)
	bundle, notes, err = Parse([][]byte{certPEM(twin, shared), keyPEM}, "", Server, now)
	if err != nil {
		t.Fatalf("Parse on a certificate that has its issuer's name: error %v, want none", err)
	}
	if len(bundle.Chain) != 1 || !bundle.Chain[0].Equal(shared) || len(notes) != 0 {
		t.Errorf("Parse on a certificate that has its issuer's name: a chain of %d, notes %q; want a chain of its issuer and no notes", len(bundle.Chain), notes)
	}
	if Describe(twin, nil).SelfSigned {
		t.Error("Describe calls a certificate self-signed that has its issuer's name and the signature of another key")
	}
}

func TestParsePublicKeyRules(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	onCurve := func(curve elliptic.Curve) crypto.Signer {
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	_, edwards, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	smallest, err := rsa.GenerateKey(rand.Reader, minRSABits)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		key  crypto.Signer
		want string
	}{
		{"an RSA key of 2048 bits, the fewest allowed", smallest, ""},
		{"a P-384 key", onCurve(elliptic.P384()), ""},
		{"a P-256 key", onCurve(elliptic.P256()), ""},
		// The web server would serve the next two, and no Chromium browser
		// could then connect to it.
		{"a P-521 key", onCurve(elliptic.P521()), "The certificate's public key uses an unsupported curve. Use ECDSA (NIST P-256), ECDSA (NIST P-384) or RSA (2048-bit or larger)."},
		{"an Ed25519 key", edwards, "The certificate's public key type is not supported. Use ECDSA (NIST P-256), ECDSA (NIST P-384) or RSA (2048-bit or larger)."},
		{"a P-224 key", onCurve(elliptic.P224()), "The certificate's public key uses an unsupported curve. Use ECDSA (NIST P-256), ECDSA (NIST P-384) or RSA (2048-bit or larger)."},
	}
	for _, test := range tests {
		leaf := issue(t, func(c *x509.Certificate) {
			c.Subject, c.DNSNames = pkix.Name{CommonName: "visitor.example.com"}, []string{"visitor.example.com"}
		}, p.authority, p.authorityKey, test.key)
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8(t, test.key)})
		bundle, _, err := Parse([][]byte{certPEM(leaf, p.authority), keyPEM}, "", Server, now)
		switch {
		case test.want == "" && (err != nil || !bundle.Leaf.Equal(leaf)):
			t.Errorf("Parse on a certificate for %s: error %v; want no error and that certificate", test.name, err)
		case test.want != "" && !strings.Contains(problem(err), test.want):
			t.Errorf("Parse on a certificate for %s: error %v, want a Problem that contains %q", test.name, err, test.want)
		}
	}
}

func TestHostNameLimits(t *testing.T) {
	t.Parallel()
	var hosts []string
	for i := 1; i <= 19; i++ {
		hosts = append(hosts, "host"+strconv.Itoa(i)+".example.com")
	}
	hosts = append(hosts, "192.0.2.5")
	if names, addresses, err := splitHosts(hosts); err != nil || len(names) != 19 || len(addresses) != 1 {
		t.Errorf("splitHosts for 19 host names and 1 address, the most allowed: %d names, %d addresses, error %v; want 19 names, 1 address and no error", len(names), len(addresses), err)
	}
	if _, _, err := splitHosts(append(hosts, "192.0.2.6")); problem(err) != "A maximum of 20 hostnames and IP addresses is allowed." {
		t.Errorf("splitHosts for 19 host names and 2 addresses, one more than allowed: error %v, want the Problem \"A maximum of 20 hostnames and IP addresses is allowed.\"", err)
	}

	label := strings.Repeat("a", 63)
	longest := label + "." + label + "." + label + "." + strings.Repeat("a", 61)
	tests := []struct {
		what string
		host string
		want bool
	}{
		{"a name of 253 characters, the longest allowed", longest, true},
		{"a name of 254 characters", longest + "a", false},
		{"a label of 63 characters, the longest allowed", label + ".example.com", true},
		{"a label of 64 characters", label + "a.example.com", false},
		{"the first and last letter and digit", "a0z9.az-09.example.com", true},
		{"the character before a", "a`.example.com", false},
		{"the character after z", "a{.example.com", false},
		{"the character before 0", "a/.example.com", false},
		{"the character after 9", "a:.example.com", false},
	}
	for _, test := range tests {
		if got := ValidName(test.host); got != test.want {
			t.Errorf("ValidName for %s (%d characters in all): %t, want %t", test.what, len(test.host), got, test.want)
		}
	}
}

func TestEncryptedKeyRules(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	plain := padded(pkcs8(t, p.key))
	// file encrypts the key and lets a test change what the file states.
	file := func(prf asn1.ObjectIdentifier, iterations int, edit func(*sealed)) []byte {
		s := seal(t, plain, "s3cret", prf, iterations)
		if edit != nil {
			edit(&s)
		}
		return s.der(t)
	}
	const (
		unsupported = "The private key's password protection is not supported."
		damaged     = "A private key in the file is damaged or incomplete."
	)
	tests := []struct {
		name string
		der  []byte
		want string
	}{
		{"no PRF named, which means HMAC-SHA1", file(nil, 2048, nil), ""},
		{"1 iteration, the fewest allowed", file(oidHMACSHA256, 1, nil), ""},
		{"0 iterations", file(oidHMACSHA256, 1, func(s *sealed) { s.iterations = 0 }), unsupported},
		{"a negative iteration count", file(oidHMACSHA256, 1, func(s *sealed) { s.iterations = -1 }), unsupported},
		{"one iteration more than the limit", file(oidHMACSHA256, 1, func(s *sealed) { s.iterations = maxIterations + 1 }), unsupported},
		{"a key derivation other than PBKDF2", file(oidHMACSHA256, 1, func(s *sealed) { s.kdf = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11591, 4, 11} }), unsupported},
		{"a cipher other than AES", file(oidHMACSHA256, 1, func(s *sealed) { s.cipher = asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 7} }), unsupported},
		{"an IV of half a block", file(oidHMACSHA256, 1, func(s *sealed) { s.iv = s.iv[:aes.BlockSize/2] }), unsupported},
		{"no encrypted data", file(oidHMACSHA256, 1, func(s *sealed) { s.data = nil }), unsupported},
		{"encrypted data that ends inside a block", file(oidHMACSHA256, 1, func(s *sealed) { s.data = s.data[:len(s.data)-1] }), unsupported},
		{"a byte after the encrypted key", append(file(oidHMACSHA256, 1, nil), 0), damaged},
		{"content that is not an encrypted key", []byte("not an encrypted key"), damaged},
	}
	for _, test := range tests {
		block := pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: test.der})
		bundle, _, err := Parse([][]byte{certPEM(p.leaf, p.authority), block}, "s3cret", Server, now)
		switch {
		case test.want == "" && (err != nil || !p.key.Equal(bundle.Key)):
			t.Errorf("Parse on an encrypted key with %s: error %v; want no error and the key", test.name, err)
		case test.want != "" && !strings.Contains(problem(err), test.want):
			t.Errorf("Parse on an encrypted key with %s: error %v, want a Problem that contains %q", test.name, err, test.want)
		}
	}
}

func TestEncryptedKeyPadding(t *testing.T) {
	t.Parallel()
	fill := func(count int, b byte) []byte { return bytes.Repeat([]byte{b}, count) }
	tests := []struct {
		name   string
		blocks []byte
		plain  int // the length of what comes out, or -1 for a rejection
	}{
		{"1 byte of padding, the least there is", append(fill(15, 'k'), 1), 15},
		{"a whole block of padding, the most there is", append(fill(16, 'k'), fill(16, 16)...), 16},
		{"a whole block of padding and nothing before it", fill(16, 16), 0},
		{"a last byte of 0", fill(16, 0), -1},
		{"17 bytes of padding, one more than a block", append(fill(15, 'k'), fill(17, 17)...), -1},
	}
	for _, test := range tests {
		plain, err := decryptPKCS8(seal(t, test.blocks, "s3cret", oidHMACSHA256, 1).der(t), "s3cret")
		switch {
		case test.plain >= 0 && (err != nil || !bytes.Equal(plain, test.blocks[:test.plain])):
			t.Errorf("decrypting a key with %s: %d bytes, error %v; want the %d bytes before the padding and no error", test.name, len(plain), err, test.plain)
		case test.plain < 0 && problem(err) != "Incorrect password for the private key.":
			t.Errorf("decrypting a key with %s: %d bytes, error %v; want the Problem \"Incorrect password for the private key.\"", test.name, len(plain), err)
		}
	}
}

func TestDatesAreWrittenInTheCallersTimeZone(t *testing.T) {
	t.Parallel()
	p := newPKI(t)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8(t, p.key)})
	// Three in the morning in UTC is nine in the evening of the day before,
	// six hours to the west.
	west := time.FixedZone("CST", -6*60*60)
	leaf := func(from, until time.Time) []byte {
		return certPEM(issue(t, func(c *x509.Certificate) {
			c.Subject, c.DNSNames = pkix.Name{CommonName: "visitor.example.com"}, []string{"visitor.example.com"}
			c.NotBefore, c.NotAfter = from, until
		}, p.authority, p.authorityKey, p.key), p.authority)
	}
	early := func(month time.Month, day int) time.Time { return time.Date(2026, month, day, 3, 0, 0, 0, time.UTC) }
	said := func(files []byte, at time.Time) string {
		_, notes, err := Parse([][]byte{files, keyPEM}, "", Server, at)
		return strings.Join(notes, " ") + problem(err)
	}
	for _, test := range []struct {
		what       string
		files      []byte
		here, away string
	}{
		{"a certificate that expires soon", leaf(now.AddDate(-1, 0, 0), early(time.December, 20)),
			"The certificate expires on Dec 20, 2026, within 30 days.", "The certificate expires on Dec 19, 2026, within 30 days."},
		{"a certificate that has expired", leaf(now.AddDate(-1, 0, 0), early(time.December, 10)),
			"The certificate expired on Dec 10, 2026.", "The certificate expired on Dec 9, 2026."},
		{"a certificate that is not valid yet", leaf(early(time.December, 11), now.AddDate(1, 0, 0)),
			"The certificate is not valid before Dec 11, 2026.", "The certificate is not valid before Dec 10, 2026."},
	} {
		if got := said(test.files, now); got != test.here {
			t.Errorf("Parse on %s, at a time in UTC: %q, want %q", test.what, got, test.here)
		}
		if got := said(test.files, now.In(west)); got != test.away {
			t.Errorf("Parse on %s, at the same time six hours to the west: %q, want %q", test.what, got, test.away)
		}
	}

	old := certPEM(issue(t, func(c *x509.Certificate) {
		c.Subject, c.IsCA, c.KeyUsage = pkix.Name{CommonName: "Old Root"}, true, x509.KeyUsageCertSign
		c.NotBefore, c.NotAfter = now.AddDate(-1, 0, 0), early(time.December, 10)
	}, nil, nil, ecKey(t)))
	if _, _, err := Authorities(old, now); problem(err) != "The CA certificate Old Root expired on Dec 10, 2026." {
		t.Errorf("Authorities on an expired CA certificate, at a time in UTC: %v, want the Problem \"The CA certificate Old Root expired on Dec 10, 2026.\"", err)
	}
	if _, _, err := Authorities(old, now.In(west)); problem(err) != "The CA certificate Old Root expired on Dec 9, 2026." {
		t.Errorf("Authorities on an expired CA certificate, at the same time six hours to the west: %v, want the Problem \"The CA certificate Old Root expired on Dec 9, 2026.\"", err)
	}
}

// A certificate with a short lifetime, as an ACME client renews, is reported
// as expiring only in the last fifth of it: from 9 days before the end of 45.
func TestWarningIsAFifthOfAShortLifetime(t *testing.T) {
	t.Parallel()
	lasting := func(life time.Duration) *x509.Certificate {
		return &x509.Certificate{NotBefore: now, NotAfter: now.Add(life)}
	}
	day := 24 * time.Hour
	for _, c := range []struct {
		life, left time.Duration
		due        bool
		words      string
	}{
		{398 * day, 30 * day, false, "30 days"},
		{398 * day, 30*day - time.Second, true, "30 days"},
		{90 * day, 18 * day, false, "18 days"},
		{45 * day, 10 * day, false, "9 days"},
		{45 * day, 9*day - time.Second, true, "9 days"},
		{6 * day, 2 * day, false, "a day"},
		{6 * day, day, true, "a day"},
	} {
		leaf := lasting(c.life)
		if got := Due(leaf, leaf.NotAfter.Add(-c.left)); got != c.due || Days(Warning(leaf)) != c.words {
			t.Errorf("a certificate of %v with %v left: Due %v, warning %s; want %v, %s", c.life, c.left, got, Days(Warning(leaf)), c.due, c.words)
		}
	}
}

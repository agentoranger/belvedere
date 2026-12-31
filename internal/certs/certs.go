// Package certs parses uploaded certificate files (PEM, DER or PKCS #12)
// into the PEM that the web server and log forwarding read, and generates a
// self-signed certificate, a key with a CSR for the organization's CA, and
// the client credential the installation signs in to a service with. It is
// the only package that imports the PKCS #12 module.
package certs

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/agentoranger/belvedere/internal/brand"
	"github.com/agentoranger/belvedere/internal/web"
	"software.sslmate.com/src/go-pkcs12"
)

// dayLayout matches dateLayout in internal/admin, and a test there compares
// them. Messages write dates in now's zone, the zone in which the caller's
// page writes a certificate's dates, so both name the same day: a message has
// no time, which the staff pages write in the reader's zone.
const dayLayout = "Jan 2, 2006"

// The upload limits. No real certificate file comes close to them. MaxCA is
// the limit for the CA certificates of one server, pasted or stored.
const (
	MaxFile  = 256 << 10
	MaxCA    = 64 << 10
	maxCerts = 32
	// minRSABits is the minimum RSA key size; the only other key accepted
	// is ECDSA on P-256 or P-384. Chromium rejects Ed25519 and P-521 in a
	// handshake, which would cut off the tablets and the staff pages,
	// including the page that replaces the certificate.
	minRSABits = 2048
	// AcceptedKeys names those keys in a problem.
	AcceptedKeys = "ECDSA (NIST P-256), ECDSA (NIST P-384) or RSA (2048-bit or larger)"
	// Expiring is how close to its expiry a certificate must be before the
	// pages and the alert warn about it, unless its lifetime is short
	// (Warning).
	Expiring = 30 * 24 * time.Hour
)

// Bundle is a certificate with its key and the chain of CA certificates
// above it, in order from the issuer upward.
type Bundle struct {
	Leaf  *x509.Certificate
	Chain []*x509.Certificate
	Key   crypto.Signer
}

// found collects every certificate and key found in the uploaded files.
type found struct {
	certs []*x509.Certificate
	keys  []crypto.Signer
}

// Purpose is what a certificate is used for.
type Purpose int

const (
	// Server is the certificate that this installation serves.
	Server Purpose = iota
	// Client is one that it presents to a syslog server.
	Client
)

// Parse reads the uploaded files, one or several in any order, into a
// bundle and notes for the Administrator. The password decrypts a PKCS #12
// file or an encrypted key, and is empty for unencrypted files.
func Parse(files [][]byte, password string, purpose Purpose, now time.Time) (*Bundle, []string, error) {
	all, err := gather(files, password)
	if err != nil {
		return nil, nil, err
	}
	switch {
	case len(all.certs) == 0 && len(all.keys) == 0:
		return nil, nil, web.Problem("No certificate or private key was found. Import PEM, DER, or PKCS #12 (PFX) files.")
	case len(all.certs) == 0:
		return nil, nil, web.Problem("A private key was found, but no certificate.")
	case len(all.keys) == 0:
		return nil, nil, ErrNoKey
	}
	return assemble(all, purpose, now)
}

// gather reads the uploaded files into what they contain together, within
// the limits of an upload. An empty file contains nothing and is skipped.
func gather(files [][]byte, password string) (found, error) {
	var all found
	for _, file := range files {
		if len(file) == 0 {
			continue
		}
		if len(file) > MaxFile {
			return all, web.Problem("A file is too large to be a certificate file.")
		}
		if err := all.read(file, password); err != nil {
			return all, err
		}
	}
	if len(all.certs) > maxCerts {
		return all, web.Problem(fmt.Sprintf("The files contain %d certificates. A certificate chain may have at most %d.", len(all.certs), maxCerts))
	}
	return all, nil
}

// Handed reads an unencrypted PEM certificate, chain and key, for root's
// per-minute run (internal/apply). It refuses PKCS #12, whose iteration
// count sets the decryption cost: only an Administrator's upload may set
// that, never a file that root reads.
func Handed(file []byte, now time.Time) (*Bundle, error) {
	var all found
	if err := all.readPEM(file, ""); err != nil {
		return nil, err
	}
	if len(all.certs) == 0 || len(all.keys) == 0 || len(all.certs) > maxCerts {
		return nil, web.Problem("Expected one certificate with its private key.")
	}
	// An import's notes are for the Administrator who uploads; root has
	// nobody to show them to.
	bundle, _, err := assemble(all, Server, now)
	return bundle, err
}

// Pair reads a certificate that a CA issued for a key this installation
// generated, and combines the two into a bundle.
func Pair(files [][]byte, key crypto.Signer, now time.Time) (*Bundle, []string, error) {
	all, err := gather(files, "")
	if err != nil {
		return nil, nil, err
	}
	if len(all.certs) == 0 {
		return nil, nil, web.Problem("No certificate was found in the selected files.")
	}
	all.keys = []crypto.Signer{key}
	bundle, notes, err := assemble(all, Server, now)
	if errors.Is(err, errNoMatch) {
		return nil, nil, web.Problem("None of the certificates matches the CSR. Import the certificate issued for it, or generate a new CSR.")
	}
	return bundle, notes, err
}

// ErrNoKey is returned for an upload that contains a certificate but no
// key, which is what a CA returns for a signing request.
var ErrNoKey = web.Problem("A certificate was found, but no private key. Include the private key file, or import a PFX that contains both.")

var errNoMatch = web.Problem("The private key does not match any of the certificates.")

// assemble finds the certificate that matches the key and orders the other
// certificates into its chain.
func assemble(all found, purpose Purpose, now time.Time) (*Bundle, []string, error) {
	var notes []string
	// A key that matches no certificate is ignored. Keys that match two
	// different certificates are an error.
	b := &Bundle{}
	for _, key := range all.keys {
		for _, cert := range all.certs {
			if !SamePublic(cert.PublicKey, key.Public()) {
				continue
			}
			if b.Leaf != nil && !b.Leaf.Equal(cert) {
				return nil, nil, web.Problem("The files contain more than one certificate with a private key. Import one pair.")
			}
			b.Leaf, b.Key = cert, key
		}
	}
	if b.Leaf == nil {
		return nil, nil, errNoMatch
	}

	// Build the chain from the certificate upward, each certificate signed
	// by the next. Any certificate left over was in the files but is not
	// part of the chain.
	rest := make([]*x509.Certificate, 0, len(all.certs))
	for _, cert := range all.certs {
		if !cert.Equal(b.Leaf) && !slices.ContainsFunc(rest, cert.Equal) {
			rest = append(rest, cert)
		}
	}
	at := b.Leaf
	for !selfSigned(at) {
		next := -1
		for i, cert := range rest {
			if bytes.Equal(at.RawIssuer, cert.RawSubject) && at.CheckSignatureFrom(cert) == nil {
				next = i
				break
			}
		}
		if next < 0 {
			break
		}
		at = rest[next]
		rest = append(rest[:next], rest[next+1:]...)
		// The other side has the root or does not trust it, so it is
		// omitted, unless it is the direct issuer: a stapled OCSP response
		// is verified against the issuer.
		if selfSigned(at) && len(b.Chain) > 0 {
			notes = append(notes, "The root certificate "+name(at)+" was omitted from the certificate chain. Root certificates are not sent.")
			break
		}
		b.Chain = append(b.Chain, at)
	}
	if len(rest) > 0 {
		notes = append(notes, fmt.Sprintf("%d of the certificates are not part of this certificate's chain and were omitted.", len(rest)))
	}
	more, err := b.check(purpose, now)
	if err != nil {
		// A rejected bundle is not returned, so no caller can use it.
		return nil, nil, err
	}
	return b, append(notes, more...), nil
}

// check validates a bundle for its purpose, and returns notes about a bundle
// that passes.
func (b *Bundle) check(purpose Purpose, now time.Time) ([]string, error) {
	leaf := b.Leaf
	usage, side, effect := x509.ExtKeyUsageServerAuth, "server", "Some browsers display a security warning, and OCSP stapling is unavailable."
	if purpose == Client {
		usage, side, effect = x509.ExtKeyUsageClientAuth, "client", "The syslog server may reject the certificate."
	}
	switch key := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		if key.N.BitLen() < minRSABits {
			return nil, web.Problem(fmt.Sprintf("The certificate's RSA public key has %d bits. At least %d are required.", key.N.BitLen(), minRSABits))
		}
	case *ecdsa.PublicKey:
		if key.Curve != elliptic.P256() && key.Curve != elliptic.P384() {
			return nil, web.Problem("The certificate's public key uses an unsupported curve. Use " + AcceptedKeys + ".")
		}
	default:
		return nil, web.Problem("The certificate's public key type is not supported. Use " + AcceptedKeys + ".")
	}
	switch leaf.SignatureAlgorithm {
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		return nil, web.Problem("The certificate is signed with " + leaf.SignatureAlgorithm.String() + ", which is no longer accepted.")
	}
	if now.After(leaf.NotAfter) {
		return nil, web.Problem("The certificate expired on " + leaf.NotAfter.In(now.Location()).Format(dayLayout) + ".")
	}
	if leaf.IsCA && !selfSigned(leaf) {
		return nil, web.Problem("This is a CA certificate, not a " + side + " certificate. The private key belongs to " + name(leaf) + ".")
	}
	if len(leaf.ExtKeyUsage) > 0 && !slices.Contains(leaf.ExtKeyUsage, usage) && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageAny) {
		return nil, web.Problem("The certificate is not valid for " + side + " authentication.")
	}
	if purpose == Server && len(leaf.DNSNames) == 0 && len(leaf.IPAddresses) == 0 {
		return nil, web.Problem("The certificate has no subject alternative name, which browsers require.")
	}

	var notes []string
	if now.Before(leaf.NotBefore) {
		notes = append(notes, "The certificate is not valid before "+leaf.NotBefore.In(now.Location()).Format(dayLayout)+".")
	}
	if Due(leaf, now) {
		notes = append(notes, "The certificate expires on "+leaf.NotAfter.In(now.Location()).Format(dayLayout)+", within "+Days(Warning(leaf))+".")
	}
	if !selfSigned(leaf) && len(b.Chain) == 0 {
		notes = append(notes, "The issuer certificate, "+issuer(leaf)+", was not included. "+effect+" Import the full certificate chain.")
	}
	for _, cert := range b.Chain {
		if now.After(cert.NotAfter) {
			return nil, web.Problem("A certificate in the chain, " + name(cert) + ", expired on " + cert.NotAfter.In(now.Location()).Format(dayLayout) + ".")
		}
	}
	return notes, nil
}

// Warning returns how long before its expiry a certificate is reported as
// expiring: Expiring, or a fifth of a lifetime shorter than five times that.
// A certificate that is renewed automatically with a third of its lifetime
// left, as ACME clients do, is then reported only once its renewal is late.
func Warning(leaf *x509.Certificate) time.Duration {
	return min(Expiring, leaf.NotAfter.Sub(leaf.NotBefore)/5)
}

// Due reports whether a certificate is within its warning period.
func Due(leaf *x509.Certificate, now time.Time) bool {
	return leaf.NotAfter.Sub(now) < Warning(leaf)
}

// Days words a duration in whole days, at least one, for a page.
func Days(d time.Duration) string {
	if n := int(d / (24 * time.Hour)); n > 1 {
		return fmt.Sprintf("%d days", n)
	}
	return "a day"
}

// PEM returns the certificate followed by its chain, and the key in PKCS #8
// form. Neither contains anything else.
func (b *Bundle) PEM() (certificate, key []byte, err error) {
	var out bytes.Buffer
	for _, cert := range append([]*x509.Certificate{b.Leaf}, b.Chain...) {
		if err := pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}); err != nil {
			return nil, nil, err
		}
	}
	key, err = KeyPEM(b.Key)
	return out.Bytes(), key, err
}

// KeyPEM encodes a key as PKCS #8 in PEM.
func KeyPEM(key crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ReadKey decodes a key that this package encoded.
func ReadKey(text []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(text)
	if block == nil {
		return nil, errors.New("no key in the file")
	}
	return parseKey(block.Bytes)
}

// ReadChain decodes certificates that this package encoded, in file order.
func ReadChain(text []byte) ([]*x509.Certificate, error) {
	var all found
	if err := all.readPEM(text, ""); err != nil {
		return nil, err
	}
	if len(all.certs) == 0 {
		return nil, errors.New("no certificate in the file")
	}
	return all.certs, nil
}

// Authorities reads CA certificates to trust, as an Administrator pasted or
// uploaded them, and returns them as clean PEM. Empty text returns no
// certificates. Non-empty text without a certificate is an error, and so is
// a certificate that is not a CA certificate or that has expired.
func Authorities(text []byte, now time.Time) (clean string, list []*x509.Certificate, err error) {
	if len(bytes.TrimSpace(text)) == 0 {
		return "", nil, nil
	}
	if len(text) > MaxCA {
		return "", nil, web.Problem("The text is too large to be a certificate.")
	}
	var all found
	if err := all.read(text, ""); err != nil {
		return "", nil, err
	}
	if len(all.certs) == 0 {
		return "", nil, web.Problem("No certificate was found. Paste PEM text, from BEGIN CERTIFICATE to END CERTIFICATE.")
	}
	var out bytes.Buffer
	for _, cert := range all.certs {
		if !cert.IsCA {
			return "", nil, web.Problem(name(cert) + " is not a CA certificate. Paste the CA certificate that issued the server's certificate.")
		}
		if now.After(cert.NotAfter) {
			return "", nil, web.Problem("The CA certificate " + name(cert) + " expired on " + cert.NotAfter.In(now.Location()).Format(dayLayout) + ".")
		}
		if slices.ContainsFunc(list, cert.Equal) {
			continue
		}
		list = append(list, cert)
		// Writing to a bytes.Buffer cannot fail.
		_ = pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	}
	return out.String(), list, nil
}

// read parses one file in whichever supported format it is in.
func (f *found) read(file []byte, password string) error {
	file = bytes.TrimPrefix(file, []byte("\xef\xbb\xbf"))
	if bytes.Contains(file, []byte("-----BEGIN")) {
		return f.readPEM(file, password)
	}
	// Not PEM: one certificate or one key in DER, or a PKCS #12 file.
	if cert, err := x509.ParseCertificate(file); err == nil {
		f.certs = append(f.certs, cert)
		return nil
	}
	if key, err := parseKey(file); err == nil {
		f.keys = append(f.keys, key)
		return nil
	}
	// Some tools display base64 without the BEGIN and END lines.
	if raw, ok := bareBase64(file); ok {
		if cert, err := x509.ParseCertificate(raw); err == nil {
			f.certs = append(f.certs, cert)
			return nil
		}
	}
	key, cert, chain, err := pkcs12.DecodeChain(file, password)
	switch {
	case errors.Is(err, pkcs12.ErrIncorrectPassword) && password == "":
		return web.Problem("The PFX file is password-protected. Enter its password.")
	case errors.Is(err, pkcs12.ErrIncorrectPassword):
		return web.Problem("Incorrect password for the PFX file.")
	case err != nil:
		return web.Problem("A file is not PEM, DER, or a PKCS #12 (PFX) file with one certificate and its private key.")
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return web.Problem("The private key type in the PFX file is not supported.")
	}
	f.keys = append(f.keys, signer)
	f.certs = append(append(f.certs, cert), chain...)
	return nil
}

// readPEM reads every certificate and key in a PEM file. It ignores text
// between the blocks, such as the bag attributes of an export, and accepts
// the line endings of any operating system.
func (f *found) readPEM(text []byte, password string) error {
	text = bytes.ReplaceAll(text, []byte("\r\n"), []byte("\n"))
	text = bytes.ReplaceAll(text, []byte("\r"), []byte("\n"))
	blocks := 0
	for {
		var block *pem.Block
		block, text = pem.Decode(text)
		if block == nil {
			break
		}
		blocks++
		switch block.Type {
		case "CERTIFICATE", "X509 CERTIFICATE", "TRUSTED CERTIFICATE":
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return web.Problem("A certificate in the file is damaged or incomplete.")
			}
			f.certs = append(f.certs, cert)
		case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY":
			der := block.Bytes
			//lint:ignore SA1019 keys that older tools encrypted this way are still what people have
			if x509.IsEncryptedPEMBlock(block) {
				if password == "" {
					return web.Problem("The private key is password-protected. Enter its password.")
				}
				var err error
				//lint:ignore SA1019 see above
				if der, err = x509.DecryptPEMBlock(block, []byte(password)); err != nil {
					return web.Problem("Incorrect password for the private key.")
				}
			}
			key, err := parseKey(der)
			if err != nil {
				return web.Problem("A private key in the file is damaged, incomplete, or of an unsupported type.")
			}
			f.keys = append(f.keys, key)
		case "ENCRYPTED PRIVATE KEY":
			if password == "" {
				return web.Problem("The private key is password-protected. Enter its password.")
			}
			der, err := decryptPKCS8(block.Bytes, password)
			if err != nil {
				return err
			}
			key, err := parseKey(der)
			if err != nil {
				return web.Problem("Incorrect password for the private key.")
			}
			f.keys = append(f.keys, key)
		default:
			// Other blocks (parameters, a CSR, a CRL) are skipped.
		}
	}
	if blocks == 0 {
		return web.Problem("A PEM file is incomplete: a BEGIN line has no matching END line.")
	}
	return nil
}

// parseKey parses a key in any of the three DER formats: PKCS #8, PKCS #1
// or SEC 1 (EC).
func parseKey(der []byte) (crypto.Signer, error) {
	if key, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		if signer, ok := key.(crypto.Signer); ok {
			return signer, nil
		}
		return nil, errors.New("not a signing key")
	}
	if key, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		return key, nil
	}
	if key, err := x509.ParseECPrivateKey(der); err == nil {
		return key, nil
	}
	return nil, errors.New("not a key")
}

// bareBase64 decodes text that contains only base64 and white space.
func bareBase64(text []byte) ([]byte, bool) {
	raw, err := base64.StdEncoding.DecodeString(string(bytes.Join(bytes.Fields(text), nil)))
	return raw, err == nil && len(raw) > 0
}

// SamePublic reports whether two public keys are the same key.
func SamePublic(a, b crypto.PublicKey) bool {
	type equaler interface{ Equal(crypto.PublicKey) bool }
	key, ok := a.(equaler)
	return ok && key.Equal(b)
}

func selfSigned(cert *x509.Certificate) bool {
	// The signature is checked directly, because a certificate that is not
	// a CA may still be self-signed, and CheckSignatureFrom would reject it.
	return bytes.Equal(cert.RawIssuer, cert.RawSubject) && cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
}

// name returns the name used for a certificate in a message.
func name(cert *x509.Certificate) string {
	return short(cert.Subject)
}

func issuer(cert *x509.Certificate) string {
	return short(cert.Issuer)
}

func short(n pkix.Name) string {
	if n.CommonName != "" {
		return n.CommonName
	}
	if text := n.String(); text != "" {
		return text
	}
	return "without a name"
}

// Info describes a certificate in the terms a page displays.
type Info struct {
	Subject     string
	Names       []string
	Issuer      string
	From, Until time.Time
	Key         string
	Signature   string
	// Fingerprint is the SHA-256 of the certificate, as browsers show it.
	Fingerprint string
	SelfSigned  bool
	// Chain names the CA certificates served with the certificate, issuer
	// first.
	Chain []string
	// Responder reports whether the certificate names an OCSP responder,
	// which a CA that publishes revocations only in CRLs leaves out.
	// Stapling reports a responder and an issuer to verify against, so the
	// web server can staple the status.
	Responder, Stapling bool
}

// Describe returns the display information for a certificate and the chain
// it is served with.
func Describe(leaf *x509.Certificate, chain []*x509.Certificate) Info {
	sum := sha256.Sum256(leaf.Raw)
	info := Info{
		Subject: name(leaf), Issuer: issuer(leaf), From: leaf.NotBefore, Until: leaf.NotAfter,
		Key: KeyOf(leaf), Signature: leaf.SignatureAlgorithm.String(),
		Fingerprint: strings.ReplaceAll(fmt.Sprintf("% X", sum[:]), " ", ":"), SelfSigned: selfSigned(leaf),
		Responder: len(leaf.OCSPServer) > 0, Stapling: len(leaf.OCSPServer) > 0 && len(chain) > 0,
	}
	info.Names = append(info.Names, leaf.DNSNames...)
	for _, address := range leaf.IPAddresses {
		info.Names = append(info.Names, address.String())
	}
	for _, cert := range chain {
		info.Chain = append(info.Chain, name(cert))
	}
	return info
}

// KeyOf names a certificate's key as Describe does, for a page that shows
// nothing else of the certificate.
func KeyOf(cert *x509.Certificate) string {
	return keyWords(cert.PublicKey)
}

func keyWords(key crypto.PublicKey) string {
	switch key := key.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA (%d-bit)", key.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA (NIST " + key.Curve.Params().Name + ")"
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return "Unknown"
}

// Covers reports whether a certificate is valid for a host name or IP
// address, using the same rules as a browser.
func Covers(cert *x509.Certificate, host string) bool {
	return cert.VerifyHostname(host) == nil
}

// Uncovered returns those of hosts that the certificate is not valid for.
func Uncovered(cert *x509.Certificate, hosts []string) []string {
	var bare []string
	for _, host := range hosts {
		if !Covers(cert, host) {
			bare = append(bare, host)
		}
	}
	return bare
}

// Key is a key algorithm that this installation generates a certificate's
// key with. Value is its word in a form and in the settings: empty for the
// default, as a setting that is left out, and otherwise the ACME client's
// name for the algorithm in lower case. Label is what a page shows, in the
// words that Describe has for a key of the algorithm.
type Key struct{ Value, Label string }

// KeyRSA is the algorithm of a key that no browser connects with.
const KeyRSA = "rsa3072"

// Keys are the algorithms, the default first: those of the keys a
// certificate is accepted with, in the sizes that Let's Encrypt issues for.
var Keys = []Key{
	{"", "ECDSA (NIST P-256)"},
	{"ec384", "ECDSA (NIST P-384)"},
	{"rsa2048", "RSA (2048-bit)"},
	{KeyRSA, "RSA (3072-bit)"},
	{"rsa4096", "RSA (4096-bit)"},
}

// KeyFor returns the algorithm with that word.
func KeyFor(value string) (Key, bool) {
	i := slices.IndexFunc(Keys, func(k Key) bool { return k.Value == value })
	if i < 0 {
		return Key{}, false
	}
	return Keys[i], true
}

// Is reports whether a public key is of the algorithm.
func (k Key) Is(public crypto.PublicKey) bool {
	return keyWords(public) == k.Label
}

func newKey(kind string) (crypto.Signer, error) {
	switch kind {
	case "":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ec384":
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "rsa2048":
		return rsa.GenerateKey(rand.Reader, 2048)
	case KeyRSA:
		return rsa.GenerateKey(rand.Reader, 3072)
	case "rsa4096":
		return rsa.GenerateKey(rand.Reader, 4096)
	}
	return nil, web.Problem("Unknown key type.")
}

// splitHosts splits the names an Administrator entered for a certificate into
// host names and IP addresses, and rejects any entry that is neither.
func splitHosts(entered []string) (names []string, addresses []net.IP, err error) {
	for _, host := range entered {
		host = strings.ToLower(strings.TrimSpace(host))
		if host == "" {
			continue
		}
		if address := net.ParseIP(host); address != nil {
			addresses = append(addresses, address)
			continue
		}
		if !ValidName(host) {
			return nil, nil, web.Problem(fmt.Sprintf("%q is not a valid hostname or IP address, for example visitor.example.com.", host))
		}
		names = append(names, host)
	}
	if len(names)+len(addresses) == 0 {
		return nil, nil, web.Problem("At least one hostname or IP address is required.")
	}
	if len(names)+len(addresses) > 20 {
		return nil, nil, web.Problem("A maximum of 20 hostnames and IP addresses is allowed.")
	}
	return names, addresses, nil
}

// HostName reports whether host is a valid server to connect to: a DNS host
// name in any letter case, or an IPv4 address, without a wildcard.
func HostName(host string) bool {
	return !strings.HasPrefix(host, "*.") && ValidName(strings.ToLower(host))
}

// Readable reports whether text contains readable certificates, which
// guards against a hand-edited settings file.
func Readable(text string) bool {
	_, err := ReadChain([]byte(text))
	return err == nil
}

// ValidName reports whether host is a lower-case DNS host name, with an
// optional leading "*." as a certificate may contain. The caller must
// lowercase the name first.
func ValidName(host string) bool {
	host = strings.TrimPrefix(host, "*.")
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
	}
	return true
}

// SelfSigned generates the self-signed certificate an installation serves
// until it is given one issued by a CA, with a key of that algorithm.
func SelfSigned(hosts []string, kind string, now time.Time) (*Bundle, error) {
	names, addresses, err := splitHosts(hosts)
	if err != nil {
		return nil, err
	}
	subject := brand.Name
	if len(names) > 0 {
		subject = names[0]
	}
	return vouch(kind, &x509.Certificate{
		Subject: pkix.Name{CommonName: subject}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: names, IPAddresses: addresses,
	}, now)
}

// Credential generates an RSA key and a self-signed client certificate the
// installation authenticates to a service with. It is never served, and
// the key never leaves the installation.
func Credential(now time.Time) (*Bundle, error) {
	return vouch(KeyRSA, &x509.Certificate{
		Subject: pkix.Name{CommonName: brand.Name}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, now)
}

// vouch self-signs template with a new key, valid for two years from an
// hour ago, to allow for a client clock that runs behind.
func vouch(kind string, template *x509.Certificate, now time.Time) (*Bundle, error) {
	key, err := newKey(kind)
	if err != nil {
		return nil, err
	}
	template.SerialNumber, err = rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	template.NotBefore, template.NotAfter = now.Add(-time.Hour), now.AddDate(2, 0, 0)
	template.KeyUsage, template.BasicConstraintsValid = x509.KeyUsageDigitalSignature, true
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &Bundle{Leaf: leaf, Key: key}, nil
}

// Request generates a key and a PEM CSR for a CA to sign. Pair later
// combines the key with the certificate the CA returns.
func Request(hosts []string, organization, kind string) (crypto.Signer, []byte, error) {
	names, addresses, err := splitHosts(hosts)
	if err != nil {
		return nil, nil, err
	}
	key, err := newKey(kind)
	if err != nil {
		return nil, nil, err
	}
	subject := pkix.Name{}
	if len(names) > 0 {
		subject.CommonName = names[0]
	} else {
		subject.CommonName = addresses[0].String()
	}
	if organization != "" {
		subject.Organization = []string{organization}
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: subject, DNSNames: names, IPAddresses: addresses}, key)
	if err != nil {
		return nil, nil, err
	}
	return key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

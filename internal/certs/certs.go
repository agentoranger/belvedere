// Package certs reads what an Administrator uploads as a certificate: PEM,
// DER or PKCS #12, as the tools people have write them, and turns it into
// the one form the web server is given. It also makes the three things an
// installation can make for itself: a self-signed certificate, a key with
// a signing request for the organization's own authority, and the key and
// certificate it proves itself with to a service it signs in to.
//
// It is the only package that imports the PKCS #12 module.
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
	"software.sslmate.com/src/go-pkcs12"
)

// Problem is an upload that was not taken, in words for the page.
type Problem string

func (p Problem) Error() string { return string(p) }

// dayLayout is a day as the staff pages write one.
const dayLayout = "Jan 2, 2006"

// The limits of an upload: no file of a certificate comes near them.
const (
	MaxFile  = 256 << 10
	maxCerts = 32
	// The least an RSA key may have. Elliptic keys are held to the curves
	// the web server knows.
	minRSABits = 2048
	// Expiring is how close to its end a certificate gets before the pages
	// say so, which is the update run's alert as well.
	Expiring = 30 * 24 * time.Hour
)

// Bundle is a certificate with its key and the certificates of the
// authorities that lead up from it, in that order.
type Bundle struct {
	Leaf  *x509.Certificate
	Chain []*x509.Certificate
	Key   crypto.Signer
}

// found is everything the uploaded files held.
type found struct {
	certs []*x509.Certificate
	keys  []crypto.Signer
}

// Parse reads the uploaded files, of which there may be one (a PKCS #12
// file, or one PEM file with everything) or several (the certificate, its
// key, the chain), in any order. The password opens a PKCS #12 file or an
// encrypted key; it is empty for a file without one. Parse returns the
// certificate with its key and chain, and what the Administrator should
// know about it though it was taken.
func Parse(files [][]byte, password string, now time.Time) (*Bundle, []string, error) {
	var all found
	for _, file := range files {
		if len(file) == 0 {
			continue
		}
		if len(file) > MaxFile {
			return nil, nil, Problem("A file is too large to be a certificate file.")
		}
		if err := all.read(file, password); err != nil {
			return nil, nil, err
		}
	}
	if len(all.certs) > maxCerts {
		return nil, nil, Problem(fmt.Sprintf("The files contain %d certificates. A certificate chain may have at most %d.", len(all.certs), maxCerts))
	}
	switch {
	case len(all.certs) == 0 && len(all.keys) == 0:
		return nil, nil, Problem("No certificate or private key was found. Import PEM, DER, or PKCS #12 (PFX) files.")
	case len(all.certs) == 0:
		return nil, nil, Problem("A private key was found, but no certificate.")
	case len(all.keys) == 0:
		return nil, nil, ErrNoKey
	}
	return assemble(all, now)
}

// Handed reads a certificate with its chain and its key as PEM wrote them:
// PEM alone, and nothing under a password. It is what root's run reads the
// service's offer with. Parse would take it too, and would also take a
// PKCS #12 file, whose own count of rounds says how long opening it takes:
// a number that only an Administrator's upload may name, never a file
// that root reads.
func Handed(file []byte, now time.Time) (*Bundle, []string, error) {
	var all found
	if err := all.readPEM(file, ""); err != nil {
		return nil, nil, err
	}
	if len(all.certs) == 0 || len(all.keys) == 0 || len(all.certs) > maxCerts {
		return nil, nil, Problem("Expected one certificate with its private key.")
	}
	return assemble(all, now)
}

// Pair reads a certificate that an authority issued for a key this
// installation made, and joins the two.
func Pair(files [][]byte, key crypto.Signer, now time.Time) (*Bundle, []string, error) {
	var all found
	for _, file := range files {
		if len(file) > MaxFile {
			return nil, nil, Problem("A file is too large to be a certificate file.")
		}
		if err := all.read(file, ""); err != nil {
			return nil, nil, err
		}
	}
	if len(all.certs) == 0 {
		return nil, nil, Problem("No certificate was found in the selected files.")
	}
	all.keys = []crypto.Signer{key}
	bundle, notes, err := assemble(all, now)
	if errors.Is(err, errNoMatch) {
		return nil, nil, Problem("None of the certificates matches the CSR. Import the certificate issued for it, or generate a new CSR.")
	}
	return bundle, notes, err
}

// ErrNoKey is an upload that holds a certificate and no key: what an
// authority sends back for a signing request.
var ErrNoKey = Problem("A certificate was found, but no private key. Include the private key file, or import a PFX that contains both.")

var errNoMatch = Problem("The private key does not match any of the certificates.")

// assemble finds the certificate the key belongs to and orders the rest
// into its chain.
func assemble(all found, now time.Time) (*Bundle, []string, error) {
	var notes []string
	// Several keys are a mistake unless all but one are strays that match
	// nothing, which no export writes: say so.
	b := &Bundle{}
	for _, key := range all.keys {
		for _, cert := range all.certs {
			if !samePublic(cert.PublicKey, key.Public()) {
				continue
			}
			if b.Leaf != nil && !b.Leaf.Equal(cert) {
				return nil, nil, Problem("The files contain more than one certificate with a private key. Import one pair.")
			}
			b.Leaf, b.Key = cert, key
		}
	}
	if b.Leaf == nil {
		return nil, nil, errNoMatch
	}

	// The chain: from the certificate up, each one signed by the next. What
	// is left over was in the file and leads nowhere.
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
		// A root at the top is what every client already has or does not
		// trust anyway; it is sent only where it issued the certificate
		// itself, since a stapled answer is checked against the issuer.
		if selfSigned(at) && len(b.Chain) > 0 {
			notes = append(notes, "The root certificate "+name(at)+" was omitted from the certificate chain. Root certificates are not served.")
			break
		}
		b.Chain = append(b.Chain, at)
	}
	if len(rest) > 0 {
		notes = append(notes, fmt.Sprintf("%d of the certificates are not part of this certificate's chain and were omitted.", len(rest)))
	}
	more, err := b.check(now)
	if err != nil {
		// A bundle that is refused is not returned: nobody goes on with it.
		return nil, nil, err
	}
	return b, append(notes, more...), nil
}

// check holds a bundle to what a web server's certificate has to be, and
// returns what is worth knowing about one that passes.
func (b *Bundle) check(now time.Time) ([]string, error) {
	leaf := b.Leaf
	switch key := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		if key.N.BitLen() < minRSABits {
			return nil, Problem(fmt.Sprintf("The certificate's RSA public key has %d bits. At least %d are required.", key.N.BitLen(), minRSABits))
		}
	case *ecdsa.PublicKey:
		if key.Curve != elliptic.P256() && key.Curve != elliptic.P384() && key.Curve != elliptic.P521() {
			return nil, Problem("The certificate's public key uses an unsupported curve. Use P-256, P-384, or P-521.")
		}
	case ed25519.PublicKey:
	default:
		return nil, Problem("The certificate's public key type is not supported. Use RSA, ECDSA, or Ed25519.")
	}
	switch leaf.SignatureAlgorithm {
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		return nil, Problem("The certificate is signed with " + leaf.SignatureAlgorithm.String() + ", which browsers no longer accept.")
	}
	if now.After(leaf.NotAfter) {
		return nil, Problem("The certificate expired on " + leaf.NotAfter.UTC().Format(dayLayout) + ".")
	}
	if leaf.IsCA && !selfSigned(leaf) {
		return nil, Problem("This is a CA certificate, not a server certificate. The private key belongs to " + name(leaf) + ".")
	}
	if len(leaf.ExtKeyUsage) > 0 && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageAny) {
		return nil, Problem("The certificate is not valid for server authentication.")
	}
	if len(leaf.DNSNames) == 0 && len(leaf.IPAddresses) == 0 {
		return nil, Problem("The certificate has no subject alternative name, which browsers require.")
	}

	var notes []string
	if now.Before(leaf.NotBefore) {
		notes = append(notes, "The certificate is not valid before "+leaf.NotBefore.UTC().Format(dayLayout+", 3:04 PM MST")+".")
	}
	if leaf.NotAfter.Sub(now) < Expiring {
		notes = append(notes, "The certificate expires on "+leaf.NotAfter.UTC().Format(dayLayout)+", within 30 days.")
	}
	if !selfSigned(leaf) && len(b.Chain) == 0 {
		notes = append(notes, "The issuer certificate, "+issuer(leaf)+", was not included. Some browsers display a security warning, and OCSP stapling is unavailable. Import the full certificate chain.")
	}
	for _, cert := range b.Chain {
		if now.After(cert.NotAfter) {
			return nil, Problem("A certificate in the chain, " + name(cert) + ", expired on " + cert.NotAfter.UTC().Format(dayLayout) + ".")
		}
	}
	return notes, nil
}

// PEM returns the two files the web server reads: the certificate followed
// by its chain, and the key as PKCS #8, each with nothing else in it.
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

// KeyPEM writes a key as PKCS #8 in PEM.
func KeyPEM(key crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ReadKey reads a key this package wrote.
func ReadKey(text []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(text)
	if block == nil {
		return nil, errors.New("no key in the file")
	}
	return parseKey(block.Bytes)
}

// ReadChain reads certificates this package wrote, the first one first.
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

// Authorities reads the certificates of authorities to trust, as an
// Administrator pasted or uploaded them, and returns them as clean PEM.
// Empty text returns none. Other text that holds no certificate is a
// problem, and so is a certificate that is no authority's or that has ended.
func Authorities(text []byte, now time.Time) (clean string, list []*x509.Certificate, err error) {
	if len(bytes.TrimSpace(text)) == 0 {
		return "", nil, nil
	}
	if len(text) > MaxFile {
		return "", nil, Problem("The text is too large to be a certificate.")
	}
	var all found
	if err := all.read(text, ""); err != nil {
		return "", nil, err
	}
	if len(all.certs) == 0 {
		return "", nil, Problem("No certificate was found. Paste PEM text, from BEGIN CERTIFICATE to END CERTIFICATE.")
	}
	var out bytes.Buffer
	for _, cert := range all.certs {
		if !cert.IsCA {
			return "", nil, Problem(name(cert) + " is not a CA certificate. Paste the CA certificate that issued the server's certificate.")
		}
		if now.After(cert.NotAfter) {
			return "", nil, Problem("The CA certificate " + name(cert) + " expired on " + cert.NotAfter.UTC().Format(dayLayout) + ".")
		}
		if slices.ContainsFunc(list, cert.Equal) {
			continue
		}
		list = append(list, cert)
		// The buffer's own error is none.
		_ = pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	}
	return out.String(), list, nil
}

// read takes one file as whatever it is.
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
	// Base64 without the BEGIN and END lines is what some tools show.
	if raw, ok := bareBase64(file); ok {
		if cert, err := x509.ParseCertificate(raw); err == nil {
			f.certs = append(f.certs, cert)
			return nil
		}
	}
	key, cert, chain, err := pkcs12.DecodeChain(file, password)
	switch {
	case errors.Is(err, pkcs12.ErrIncorrectPassword) && password == "":
		return Problem("The PFX file is password-protected. Enter its password.")
	case errors.Is(err, pkcs12.ErrIncorrectPassword):
		return Problem("Incorrect password for the PFX file.")
	case err != nil:
		return Problem("A file is not PEM, DER, or a PKCS #12 (PFX) file with one certificate and its private key.")
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return Problem("The private key type in the PFX file is not supported.")
	}
	f.keys = append(f.keys, signer)
	f.certs = append(append(f.certs, cert), chain...)
	return nil
}

// readPEM takes every certificate and key of a PEM file. Text around the
// blocks, such as the bag attributes of an export, is passed over, as are
// the line endings of whatever system wrote the file.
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
				return Problem("A certificate in the file is damaged or incomplete.")
			}
			f.certs = append(f.certs, cert)
		case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY":
			der := block.Bytes
			//lint:ignore SA1019 keys that older tools encrypted this way are still what people have
			if x509.IsEncryptedPEMBlock(block) {
				if password == "" {
					return Problem("The private key is password-protected. Enter its password.")
				}
				var err error
				//lint:ignore SA1019 see above
				if der, err = x509.DecryptPEMBlock(block, []byte(password)); err != nil {
					return Problem("Incorrect password for the private key.")
				}
			}
			key, err := parseKey(der)
			if err != nil {
				return Problem("A private key in the file is damaged, incomplete, or of an unsupported type.")
			}
			f.keys = append(f.keys, key)
		case "ENCRYPTED PRIVATE KEY":
			if password == "" {
				return Problem("The private key is password-protected. Enter its password.")
			}
			der, err := decryptPKCS8(block.Bytes, password)
			if err != nil {
				return err
			}
			key, err := parseKey(der)
			if err != nil {
				return Problem("Incorrect password for the private key.")
			}
			f.keys = append(f.keys, key)
		default:
			// Parameters, a signing request, a list of revocations: not
			// what is asked for, and no reason to refuse the rest.
		}
	}
	if blocks == 0 {
		return Problem("A PEM file is incomplete: a BEGIN line has no matching END line.")
	}
	return nil
}

// parseKey reads a key in any of the three forms it is written in.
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

// bareBase64 decodes text that is base64 and nothing else.
func bareBase64(text []byte) ([]byte, bool) {
	raw, err := base64.StdEncoding.DecodeString(string(bytes.Join(bytes.Fields(text), nil)))
	return raw, err == nil && len(raw) > 0
}

func samePublic(a, b crypto.PublicKey) bool {
	type equaler interface{ Equal(crypto.PublicKey) bool }
	key, ok := a.(equaler)
	return ok && key.Equal(b)
}

func selfSigned(cert *x509.Certificate) bool {
	// The signature is checked as such: a certificate that is no authority may
	// still have signed itself, which CheckSignatureFrom would not accept.
	return bytes.Equal(cert.RawIssuer, cert.RawSubject) && cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
}

// name is how a certificate is called in a sentence.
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

// Info is a certificate in the words a page shows it in.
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
	// Chain names the authorities sent with the certificate, the issuer first.
	Chain []string
	// Stapling reports that the certificate names a responder and came with
	// its issuer's certificate, so the web server can staple its status.
	Stapling bool
}

// Describe returns a certificate, with the chain it is served with, for a
// page to show.
func Describe(leaf *x509.Certificate, chain []*x509.Certificate) Info {
	sum := sha256.Sum256(leaf.Raw)
	info := Info{
		Subject: name(leaf), Issuer: issuer(leaf), From: leaf.NotBefore, Until: leaf.NotAfter,
		Key: keyWords(leaf.PublicKey), Signature: leaf.SignatureAlgorithm.String(),
		Fingerprint: strings.ReplaceAll(fmt.Sprintf("% X", sum[:]), " ", ":"), SelfSigned: selfSigned(leaf),
		Stapling: len(leaf.OCSPServer) > 0 && len(chain) > 0,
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

func keyWords(key crypto.PublicKey) string {
	switch key := key.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA (%d bits)", key.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA (" + key.Curve.Params().Name + ")"
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return "Unknown"
}

// Covers reports whether a certificate is good for a host, by name or by
// address, as a browser decides it.
func Covers(cert *x509.Certificate, host string) bool {
	return cert.VerifyHostname(host) == nil
}

// The two kinds of key this installation makes.
const (
	KeyECDSA = "ecdsa"
	KeyRSA   = "rsa"
)

func newKey(kind string) (crypto.Signer, error) {
	switch kind {
	case KeyECDSA:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case KeyRSA:
		return rsa.GenerateKey(rand.Reader, 3072)
	}
	return nil, Problem("The private key type must be ECDSA or RSA.")
}

// Hosts sorts what an Administrator entered as the names of a certificate
// into names and addresses, and refuses what is neither.
func Hosts(entered []string) (names []string, addresses []net.IP, err error) {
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
			return nil, nil, Problem(fmt.Sprintf("%q is not a valid hostname or IP address, for example visitor.example.com.", host))
		}
		names = append(names, host)
	}
	if len(names)+len(addresses) == 0 {
		return nil, nil, Problem("At least one hostname or IP address is required.")
	}
	if len(names)+len(addresses) > 20 {
		return nil, nil, Problem("A maximum of 20 hostnames and IP addresses is allowed.")
	}
	return names, addresses, nil
}

// HostName reports whether text names a server to connect to: a DNS host
// name in either case, or an IPv4 address, and no wildcard.
func HostName(host string) bool {
	return !strings.HasPrefix(host, "*.") && ValidName(strings.ToLower(host))
}

// Readable reports whether a text holds certificates that can be read. What
// a settings file holds is what Authorities made of a paste, so this guards
// a file that was edited by hand.
func Readable(text string) bool {
	_, err := ReadChain([]byte(text))
	return err == nil
}

// ValidName reports whether text is a DNS host name: labels of lower-case
// letters, digits and hyphens, joined by dots, with an optional leading "*."
// where a certificate may hold one. A caller lowers a name first.
func ValidName(host string) bool {
	host = strings.TrimPrefix(host, "*.")
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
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

// SelfSigned makes a certificate that vouches for itself, good for two
// years: what an installation serves until it is given one an authority
// issued. Every browser warns of it, and says so truthfully.
func SelfSigned(hosts []string, now time.Time) (*Bundle, error) {
	names, addresses, err := Hosts(hosts)
	if err != nil {
		return nil, err
	}
	subject := brand.Name
	if len(names) > 0 {
		subject = names[0]
	}
	return vouch(KeyECDSA, &x509.Certificate{
		Subject: pkix.Name{CommonName: subject}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: names, IPAddresses: addresses,
	}, now)
}

// Credential makes an RSA key and a certificate that vouches for itself,
// good for two years, with which this installation proves who it is to a
// service that was given the certificate. Nothing is served with it, and
// the key never leaves the installation.
func Credential(now time.Time) (*Bundle, error) {
	return vouch(KeyRSA, &x509.Certificate{
		Subject: pkix.Name{CommonName: brand.Name}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, now)
}

// vouch makes a key of a kind and has it sign the certificate that names
// it, from an hour ago, against a clock that runs behind, for two years.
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

// Request makes a key and a request for an authority to sign: the key
// never leaves the installation, and the authority's answer is joined to it
// with Pair. It returns the request as PEM.
func Request(hosts []string, organization, kind string) (crypto.Signer, []byte, error) {
	names, addresses, err := Hosts(hosts)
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

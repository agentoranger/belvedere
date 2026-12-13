// Package certs reads what an Administrator uploads as a certificate: PEM,
// DER or PKCS #12, as the tools people have write them, and turns it into
// the one form the web server is given. It also makes the two things an
// installation can make for itself: a self-signed certificate, and a key
// with a signing request for the organization's own authority.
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

	"software.sslmate.com/src/go-pkcs12"
)

// Problem is an upload that was not taken, in words for the page.
type Problem string

func (p Problem) Error() string { return string(p) }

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
			return nil, nil, Problem("A file is larger than a certificate file gets.")
		}
		if err := all.read(file, password); err != nil {
			return nil, nil, err
		}
	}
	if len(all.certs) > maxCerts {
		return nil, nil, Problem(fmt.Sprintf("The files hold %d certificates, and a chain has %d at most.", len(all.certs), maxCerts))
	}
	switch {
	case len(all.certs) == 0 && len(all.keys) == 0:
		return nil, nil, Problem("No certificate and no key were found in what was uploaded. The page takes PEM, DER and PKCS #12 (PFX) files.")
	case len(all.certs) == 0:
		return nil, nil, Problem("A key was found, and no certificate to go with it.")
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
		return nil, nil, Problem("What was handed over is not one certificate with its key.")
	}
	return assemble(all, now)
}

// Pair reads a certificate that an authority issued for a key this
// installation made, and joins the two.
func Pair(files [][]byte, key crypto.Signer, now time.Time) (*Bundle, []string, error) {
	var all found
	for _, file := range files {
		if len(file) > MaxFile {
			return nil, nil, Problem("A file is larger than a certificate file gets.")
		}
		if err := all.read(file, ""); err != nil {
			return nil, nil, err
		}
	}
	if len(all.certs) == 0 {
		return nil, nil, Problem("No certificate was found in what was uploaded.")
	}
	all.keys = []crypto.Signer{key}
	bundle, notes, err := assemble(all, now)
	if errors.Is(err, errNoMatch) {
		return nil, nil, Problem("None of the uploaded certificates was issued for the request this installation made. Upload the certificate the authority issued for that request, or make a new request.")
	}
	return bundle, notes, err
}

// ErrNoKey is an upload that holds a certificate and no key: what an
// authority sends back for a signing request.
var ErrNoKey = Problem("A certificate was found, and no key to go with it. A certificate file from an authority holds no key: upload the key file as well, or a PFX that holds both.")

var errNoMatch = Problem("The key does not belong to any of the uploaded certificates. The certificate and the key have to be the pair that was made together.")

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
				return nil, nil, Problem("The files hold more than one certificate with its key. Upload one pair.")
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
			notes = append(notes, "The root certificate "+name(at)+" was left out of the chain: clients have it already, or do not trust it for being sent.")
			break
		}
		b.Chain = append(b.Chain, at)
	}
	if len(rest) > 0 {
		notes = append(notes, fmt.Sprintf("%d of the uploaded certificates are not part of this certificate's chain and were left out.", len(rest)))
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
			return nil, Problem(fmt.Sprintf("The certificate's RSA key has %d bits, and fewer than %d is no longer safe.", key.N.BitLen(), minRSABits))
		}
	case *ecdsa.PublicKey:
		if key.Curve != elliptic.P256() && key.Curve != elliptic.P384() && key.Curve != elliptic.P521() {
			return nil, Problem("The certificate's key is on a curve the web server does not use. P-256, P-384 and P-521 work.")
		}
	case ed25519.PublicKey:
	default:
		return nil, Problem("The certificate's key is of a kind the web server does not use. RSA, ECDSA and Ed25519 work.")
	}
	switch leaf.SignatureAlgorithm {
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		return nil, Problem("The certificate is signed with " + leaf.SignatureAlgorithm.String() + ", which no browser accepts any more.")
	}
	if now.After(leaf.NotAfter) {
		return nil, Problem("The certificate ended on " + leaf.NotAfter.UTC().Format("January 2, 2006") + ".")
	}
	if leaf.IsCA && !selfSigned(leaf) {
		return nil, Problem("This is the certificate of an authority, not of a server. The key belongs to " + name(leaf) + ".")
	}
	if len(leaf.ExtKeyUsage) > 0 && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) && !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageAny) {
		return nil, Problem("The certificate was not issued for a web server: its uses do not include server authentication.")
	}
	if len(leaf.DNSNames) == 0 && len(leaf.IPAddresses) == 0 {
		return nil, Problem("The certificate names no host: it has no subject alternative name, and browsers read the name nowhere else.")
	}

	var notes []string
	if now.Before(leaf.NotBefore) {
		notes = append(notes, "The certificate is not valid before "+leaf.NotBefore.UTC().Format("January 2, 2006 15:04 UTC")+".")
	}
	if leaf.NotAfter.Sub(now) < Expiring {
		notes = append(notes, "The certificate ends on "+leaf.NotAfter.UTC().Format("January 2, 2006")+", which is within 30 days.")
	}
	if !selfSigned(leaf) && len(b.Chain) == 0 {
		notes = append(notes, "The certificate of the authority that issued this one, "+issuer(leaf)+", was not uploaded. A browser that does not have it shows a warning, and the web server cannot staple the certificate's status. Upload the chain with it.")
	}
	for _, cert := range b.Chain {
		if now.After(cert.NotAfter) {
			return nil, Problem("A certificate in the chain, " + name(cert) + ", ended on " + cert.NotAfter.UTC().Format("January 2, 2006") + ".")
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
		return "", nil, Problem("The text is larger than a certificate gets.")
	}
	var all found
	if err := all.read(text, ""); err != nil {
		return "", nil, err
	}
	if len(all.certs) == 0 {
		return "", nil, Problem("No certificate was found in the text. It takes PEM: the lines from BEGIN CERTIFICATE to END CERTIFICATE.")
	}
	var out bytes.Buffer
	for _, cert := range all.certs {
		if !cert.IsCA {
			return "", nil, Problem(name(cert) + " is not the certificate of an authority. What is trusted here is the authority that signed the server's certificate, not the server's own.")
		}
		if now.After(cert.NotAfter) {
			return "", nil, Problem("The authority's certificate " + name(cert) + " ended on " + cert.NotAfter.UTC().Format("January 2, 2006") + ".")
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
		return Problem("The PFX file is protected by a password. Enter it with the file.")
	case errors.Is(err, pkcs12.ErrIncorrectPassword):
		return Problem("The password does not open the PFX file.")
	case err != nil:
		return Problem("A file is neither PEM, nor a certificate or key in DER, nor a PKCS #12 (PFX) file with one certificate and its key.")
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return Problem("The key in the PFX file is of a kind the web server does not use.")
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
				return Problem("A certificate in the file cannot be read: it is damaged or cut short.")
			}
			f.certs = append(f.certs, cert)
		case "PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY":
			der := block.Bytes
			//lint:ignore SA1019 keys that older tools encrypted this way are still what people have
			if x509.IsEncryptedPEMBlock(block) {
				if password == "" {
					return Problem("The key is protected by a password. Enter it with the file.")
				}
				var err error
				//lint:ignore SA1019 see above
				if der, err = x509.DecryptPEMBlock(block, []byte(password)); err != nil {
					return Problem("The password does not open the key.")
				}
			}
			key, err := parseKey(der)
			if err != nil {
				return Problem("A key in the file cannot be read: it is damaged, cut short, or of a kind the web server does not use.")
			}
			f.keys = append(f.keys, key)
		case "ENCRYPTED PRIVATE KEY":
			if password == "" {
				return Problem("The key is protected by a password. Enter it with the file.")
			}
			der, err := decryptPKCS8(block.Bytes, password)
			if err != nil {
				return err
			}
			key, err := parseKey(der)
			if err != nil {
				return Problem("The password does not open the key.")
			}
			f.keys = append(f.keys, key)
		default:
			// Parameters, a signing request, a list of revocations: not
			// what is asked for, and no reason to refuse the rest.
		}
	}
	if blocks == 0 {
		return Problem("A file starts like PEM and holds no whole block: a BEGIN line without its END line, or text that was cut short.")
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
		return fmt.Sprintf("RSA, %d bits", key.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA, " + key.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return "of an unknown kind"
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
	return nil, Problem("The key is ECDSA or RSA.")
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
			return nil, nil, Problem(fmt.Sprintf("%q is not a host name or an address. A name is written like visitor.example.com.", host))
		}
		names = append(names, host)
	}
	if len(names)+len(addresses) == 0 {
		return nil, nil, Problem("A certificate needs at least one name or address.")
	}
	if len(names)+len(addresses) > 20 {
		return nil, nil, Problem("A certificate made here has 20 names at most.")
	}
	return names, addresses, nil
}

// ValidName reports whether text is a DNS host name: labels of letters,
// digits and hyphens, joined by dots, with an optional leading "*." where a
// certificate may hold one.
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
	key, err := newKey(KeyECDSA)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	subject := "Visitor kiosk"
	if len(names) > 0 {
		subject = names[0]
	}
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: subject},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(2, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, DNSNames: names, IPAddresses: addresses,
	}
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

package apply

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/acme"
	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/system"
)

const acmeName = "kiosk.example.net"

// testCA issues certificates as an ACME CA would: from an intermediate
// under a root that only the configuration's ROOTS file trusts.
type testCA struct {
	root, middle       *x509.Certificate
	rootKey, middleKey crypto.Signer
	rootPEM            []byte
	serial             int64
}

func newCA(t *testing.T, middleName string) *testCA {
	t.Helper()
	ca := &testCA{rootKey: ecKey(t), middleKey: ecKey(t)}
	ca.root = ca.sign(t, &x509.Certificate{Subject: pkix.Name{CommonName: "Test Root"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}, nil, ca.rootKey, ca.rootKey.Public())
	ca.middle = ca.sign(t, &x509.Certificate{Subject: pkix.Name{CommonName: middleName}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}, ca.root, ca.rootKey, ca.middleKey.Public())
	ca.rootPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.root.Raw})
	return ca
}

func ecKey(t *testing.T) crypto.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func (ca *testCA) sign(t *testing.T, template, parent *x509.Certificate, key crypto.Signer, public crypto.PublicKey) *x509.Certificate {
	t.Helper()
	ca.serial++
	template.SerialNumber = big.NewInt(ca.serial)
	if template.NotBefore.IsZero() {
		template.NotBefore, template.NotAfter = noon.Add(-time.Hour), noon.AddDate(0, 3, 0)
	}
	if parent == nil {
		parent = template
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, public, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// issue returns a leaf for names with its chain, as lego stores it, and its
// key.
func (ca *testCA) issue(t *testing.T, key crypto.Signer, names ...string) (certificate, keyPEM []byte) {
	t.Helper()
	leaf := ca.sign(t, &x509.Certificate{Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, ca.middle, ca.middleKey, key.Public())
	for _, cert := range []*x509.Certificate{leaf, ca.middle} {
		certificate = append(certificate, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})...)
	}
	keyPEM, err := certs.KeyPEM(key)
	if err != nil {
		t.Fatal(err)
	}
	return certificate, keyPEM
}

// acmeBox is a box whose root provisioned the DNS-01 challenge, with a CA
// whose root only ROOTS trusts.
func acmeBox(t *testing.T) (*box, *testCA) {
	t.Helper()
	b := newBox(t)
	folder := filepath.Dir(b.paths.Data)
	// The ACME user's group stands for the test's own, which put can give a
	// file to without being root.
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	group, err := user.LookupGroupId(me.Gid)
	if err != nil {
		t.Fatal(err)
	}
	b.paths.ACME, b.paths.ACMEHome, b.paths.ACMEUser = filepath.Join(folder, "etc", "acme"), filepath.Join(folder, "acme"), group.Name
	b.paths.Lego, b.paths.Binary = filepath.Join(folder, "bin", "lego"), "/usr/local/bin/visitor"
	ca := newCA(t, "Test Intermediate")
	b.write(filepath.Join(b.paths.ACME, dnsConf), "# The lab's CA\nNAMESERVER=192.0.2.53:53\nZONE=acme.example.net.\n"+
		"DIRECTORY=https://ca.example.net/dir\nSTAGING=https://ca.example.net/staging\nROOTS=roots.pem\nRESOLVERS=192.0.2.53:53\n")
	b.write(filepath.Join(b.paths.ACME, "roots.pem"), string(ca.rootPEM))
	b.write(filepath.Join(b.paths.ACME, tsigKey), "key \"acme\" { algorithm hmac-sha256; secret \"c2VjcmV0\"; };\n")
	if err := os.Chmod(filepath.Join(b.paths.ACME, tsigKey), 0o600); err != nil {
		t.Fatal(err)
	}
	return b, ca
}

// finish writes what a run writes: its result and, for a production run that
// issued, the certificate in lego's folder.
func (b *box) finish(r acme.Result, certificate, key []byte) {
	b.t.Helper()
	if certificate != nil {
		folder := filepath.Join(acme.Folder(b.paths.ACMEHome, acme.ModeOrder), "certificates", acme.CertName(r.Name, r.Key))
		b.write(folder+".crt", string(certificate))
		b.write(folder+".key", string(key))
	}
	text, err := json.Marshal(r)
	if err != nil {
		b.t.Fatal(err)
	}
	b.write(filepath.Join(b.paths.ACMEHome, acme.ResultFile), string(text))
}

func (b *box) acme(a system.ACME) {
	b.t.Helper()
	if err := b.desk.SaveACME(a); err != nil {
		b.t.Fatal(err)
	}
}

func (b *box) job() acme.Job {
	b.t.Helper()
	var j acme.Job
	if err := json.Unmarshal([]byte(b.read(filepath.Join(b.paths.Web, filepath.Base(acme.JobFile)))), &j); err != nil {
		b.t.Fatal(err)
	}
	return j
}

const startedRun = "started su -s /bin/sh "

// The whole way, as an Administrator takes it: a test first, from the
// staging directory, then the order, whose certificate is checked and
// installed once, and the next order a day later.
func TestACMETestsThenOrdersAndInstallsOnce(t *testing.T) {
	t.Parallel()
	b, ca := acmeBox(t)
	if b.run(noon); b.desk.Status().ACME.Ready != "" {
		t.Fatalf("a configured kiosk is not ready: %s", b.desk.Status().ACME.Ready)
	}
	b.acme(system.ACME{Name: acmeName, Terms: "https://ca.example.net/terms"})
	if err := b.desk.TestACME(); err != nil {
		t.Fatal(err)
	}
	ran := b.run(noon.Add(time.Minute))
	for _, want := range []string{"apk add --quiet lego", "chown root:" + b.paths.ACMEUser + " " + filepath.Join(b.paths.ACME, tsigKey),
		startedRun + b.paths.ACMEUser + " -c exec /usr/local/bin/visitor acme"} {
		if !strings.Contains(ran, want) {
			t.Errorf("the first test ran %q, want %q", ran, want)
		}
	}
	if info, err := os.Stat(filepath.Join(b.paths.ACME, tsigKey)); err != nil || info.Mode().Perm() != 0o640 {
		t.Error("the TSIG key is not readable by the ACME user's group")
	}
	j := b.job()
	if j.Mode != acme.ModeTest || j.Directory != "https://ca.example.net/staging" || j.Name != acmeName || j.Zone != "acme.example.net" ||
		j.TSIG != filepath.Join(b.paths.ACME, tsigKey) || strings.Contains(b.read(filepath.Join(b.paths.Web, filepath.Base(acme.JobFile))), "c2VjcmV0") {
		t.Errorf("the test's job %+v", j)
	}
	status := b.desk.Status().ACME
	if !status.Running || status.Client != "lego 5.5.2" || status.Zone != "acme.example.net" {
		t.Errorf("status while the test runs: %+v", status)
	}

	// The test passed. Nothing is ordered while the choices are off.
	at := noon.Add(2 * time.Minute)
	b.finish(acme.Result{ACMERun: system.ACMERun{At: at, Serial: j.Serial, Name: acmeName}, Mode: acme.ModeTest,
		Terms: "https://ca.example.net/terms"}, nil, nil)
	if ran := b.run(at.Add(time.Second)); strings.Contains(ran, "started") {
		t.Errorf("a test that passed ordered while the choices are off: %q", ran)
	}
	if s := b.desk.Status().ACME; s.Tested == nil || s.Tested.Problem != "" || s.Running || s.Terms != "https://ca.example.net/terms" {
		t.Errorf("status after the test: %+v", s)
	}

	// Turned on, it orders from the production directory.
	b.acme(system.ACME{On: true, Name: acmeName, Terms: "https://ca.example.net/terms"})
	if ran := b.run(at.Add(time.Minute)); !strings.Contains(ran, startedRun) || b.job().Mode != acme.ModeOrder ||
		b.job().Directory != "https://ca.example.net/dir" {
		t.Fatalf("turned on, the run ran %q for %+v", ran, b.job())
	}
	certificate, key := ca.issue(t, ecKey(t), acmeName)
	b.finish(acme.Result{ACMERun: system.ACMERun{At: at.Add(2 * time.Minute), Name: acmeName}, Mode: acme.ModeOrder, Issued: true},
		certificate, key)
	ran = b.run(at.Add(3 * time.Minute))
	if !strings.Contains(ran, "validate") || !strings.Contains(ran, "restart") || b.read(b.paths.Certificate) != string(certificate) ||
		b.read(b.paths.Key) != string(key) {
		t.Fatalf("the issued certificate was not installed: %q", ran)
	}
	s := b.desk.Status().ACME
	if s.Installed.IsZero() || s.Succeeded.IsZero() || s.Uninstalled != "" || s.Failed(at) ||
		s.Next.Before(at.Add(24*time.Hour)) || s.Next.After(at.Add(26*time.Hour)) {
		t.Errorf("status after the order: %+v", s)
	}
	if ran := b.run(at.Add(4 * time.Minute)); ran != "" {
		t.Errorf("the next minute ran %q", ran)
	}
	if ran := b.run(s.Next); !strings.Contains(ran, startedRun) {
		t.Errorf("a day later, the run ran %q", ran)
	}
}

// A certificate that fails its checks is not installed, is reported, and is
// looked at again an hour later; an order is not started for it meanwhile.
func TestACMERefusesACertificateThatFailsItsChecks(t *testing.T) {
	t.Parallel()
	b, _ := acmeBox(t)
	b.acme(system.ACME{On: true, Name: acmeName, Terms: "https://ca.example.net/terms"})
	b.run(noon)
	b.finish(acme.Result{ACMERun: system.ACMERun{At: noon, Name: acmeName}, Mode: acme.ModeTest}, nil, nil)
	b.run(noon.Add(time.Second))
	staging := newCA(t, "(STAGING) Pretend Pear X1")
	certificate, key := staging.issue(t, ecKey(t), acmeName)
	b.write(filepath.Join(b.paths.ACME, "roots.pem"), string(staging.rootPEM))
	b.finish(acme.Result{ACMERun: system.ACMERun{At: noon.Add(time.Minute), Name: acmeName}, Mode: acme.ModeOrder}, certificate, key)
	first := b.read(b.paths.Certificate)
	if ran := b.run(noon.Add(2 * time.Minute)); strings.Contains(ran, "restart") || b.read(b.paths.Certificate) != first {
		t.Errorf("a staging certificate was installed: %q", ran)
	}
	s := b.desk.Status().ACME
	if !strings.Contains(s.Uninstalled, "staging environment") || !s.Failed(noon) {
		t.Errorf("status %+v", s)
	}
	if b.run(noon.Add(30 * time.Minute)); b.desk.Status().ACME.Uninstalled == "" {
		t.Error("the refusal was forgotten within the hour")
	}
}

// Each check of an issued certificate, one at a time.
func TestIssuedCertificatesAreChecked(t *testing.T) {
	t.Parallel()
	ca := newCA(t, "Test Intermediate")
	other := newCA(t, "Other Intermediate")
	roots := filepath.Join(t.TempDir(), "roots.pem")
	if err := os.WriteFile(roots, ca.rootPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	c := acmeConfig{Roots: roots}
	a := system.ACME{Name: acmeName}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		name  string
		ca    *testCA
		key   crypto.Signer
		names []string
		a     system.ACME
		want  string
	}{
		{"good", ca, ecKey(t), []string{acmeName}, a, ""},
		{"another name", ca, ecKey(t), []string{"other.example.net"}, a, "is not for kiosk.example.net alone"},
		{"a name more", ca, ecKey(t), []string{acmeName, "other.example.net"}, a, "alone"},
		{"RSA for ECDSA", ca, rsaKey, []string{acmeName}, a, "not the type chosen"},
		{"ECDSA for RSA", ca, ecKey(t), []string{acmeName}, system.ACME{Name: acmeName, Key: system.KeyRSA}, "not the type chosen"},
		{"untrusted", other, ecKey(t), []string{acmeName}, a, "does not chain to a trusted root"},
	} {
		certificate, key := x.ca.issue(t, x.key, x.names...)
		if _, problem := issued(certificate, key, x.a, c, noon); !strings.Contains(problem, x.want) || (x.want == "") != (problem == "") {
			t.Errorf("%s: %q, want %q", x.name, problem, x.want)
		}
	}
	certificate, key := ca.issue(t, ecKey(t), acmeName)
	if _, problem := issued(certificate, key, a, c, noon.AddDate(1, 0, 0)); !strings.Contains(problem, "expired") {
		t.Errorf("an expired certificate: %q", problem)
	}
	if _, problem := issued(certificate, []byte("no key"), a, c, noon); !strings.Contains(problem, "not valid") {
		t.Errorf("without its key: %q", problem)
	}
}

// A failed order waits an hour, then twice as long each time, or until the
// CA's own time; success resets the wait.
func TestACMEBacksOffAfterFailures(t *testing.T) {
	t.Parallel()
	var k acmeKept
	at := noon
	for _, hours := range []time.Duration{1, 2, 4, 8, 16, 24, 24} {
		k.ended(acme.ModeOrder, system.ACMERun{At: at, Problem: "refused"}, time.Time{})
		if wait := k.Next.Sub(at); wait < hours*time.Hour || wait > hours*time.Hour*11/10 {
			t.Errorf("after a failure, the wait is %v, want %vh and up to a tenth more", wait, hours)
		}
	}
	if !k.Failing.Equal(noon) || !k.Failed(noon.Add(24*time.Hour)) || k.Failed(noon.Add(23*time.Hour)) {
		t.Errorf("failing since %v", k.Failing)
	}
	k.ended(acme.ModeOrder, system.ACMERun{At: at, Problem: "rate limited"}, at.Add(48*time.Hour))
	if !k.Next.Equal(at.Add(48 * time.Hour)) {
		t.Errorf("the CA's retry time was not kept: %v", k.Next)
	}
	k.ended(acme.ModeOrder, system.ACMERun{At: at}, time.Time{})
	if !k.Failing.IsZero() || k.Backoff != 0 || k.Failed(at.Add(48*time.Hour)) {
		t.Errorf("a success did not reset the failures: %+v", k)
	}
}

// A run that was started and neither holds its lock nor reports within two
// minutes is a failure, and a renewal asked for again within ten minutes of
// the last start waits.
func TestACMELostRunsAndRenewalsInALoop(t *testing.T) {
	t.Parallel()
	b, _ := acmeBox(t)
	b.acme(system.ACME{On: true, Name: acmeName, Terms: "https://ca.example.net/terms", Paused: true})
	_ = b.desk.TestACME()
	b.run(noon)
	if ran := b.run(noon.Add(time.Minute)); ran != "" {
		t.Errorf("a run that may still start was given up: %q", ran)
	}
	if ran := b.run(noon.Add(3 * time.Minute)); ran != "" || b.desk.Status().ACME.Tested == nil ||
		!strings.Contains(b.desk.Status().ACME.Tested.Problem, "without reporting a result") {
		t.Errorf("a lost test: %q, %+v", ran, b.desk.Status().ACME.Tested)
	}
	b.finish(acme.Result{ACMERun: system.ACMERun{At: noon.Add(4 * time.Minute), Name: acmeName}, Mode: acme.ModeTest}, nil, nil)
	b.run(noon.Add(5 * time.Minute))
	// Paused: nothing is ordered on the schedule, and Renew when due is.
	_ = b.desk.RenewACME()
	if ran := b.run(noon.Add(6 * time.Minute)); ran != "" {
		t.Errorf("a renewal within ten minutes of the last start ran %q", ran)
	}
	if ran := b.run(noon.Add(11 * time.Minute)); !strings.Contains(ran, startedRun) {
		t.Errorf("a renewal ten minutes after the last start ran %q", ran)
	}
	b.finish(acme.Result{ACMERun: system.ACMERun{At: noon.Add(12 * time.Minute), Name: acmeName}, Mode: acme.ModeOrder}, nil, nil)
	if ran := b.run(noon.Add(3 * 24 * time.Hour)); strings.Contains(ran, startedRun) {
		t.Errorf("paused, the schedule ran %q", ran)
	}
}

// Turned off, the client is removed, and the certificate in force stays.
func TestACMETurnedOffRemovesTheClient(t *testing.T) {
	t.Parallel()
	b, _ := acmeBox(t)
	b.acme(system.ACME{Name: acmeName})
	b.run(noon)
	first := b.read(b.paths.Certificate)
	b.acme(system.ACME{})
	if ran := b.run(noon.Add(time.Minute)); ran != "apk del --quiet lego" || b.read(b.paths.Certificate) != first {
		t.Errorf("turned off, the run ran %q", ran)
	}
	if ran := b.run(noon.Add(2 * time.Minute)); ran != "" || b.desk.Status().ACME.Client != "" {
		t.Errorf("after the client was removed, the run ran %q", ran)
	}
}

// What root's configuration may hold, and what the page is told when it
// holds something else.
func TestACMEConfiguration(t *testing.T) {
	t.Parallel()
	b, _ := acmeBox(t)
	conf := filepath.Join(b.paths.ACME, dnsConf)
	for text, want := range map[string]string{
		"NAMESERVER=192.0.2.53\nZONE=acme.example.net\n":                 "",
		"NAMESERVER=192.0.2.53\n":                                        "must set NAMESERVER and ZONE",
		"NAMESERVER=192.0.2.53\nZONE=z.example.net\nPLUGIN=x\n":          "none of its settings: PLUGIN",
		"NAMESERVER=a\nZONE=z.example.net\nDIRECTORY=http://ca/dir\n":    "not an https:// address",
		"NAMESERVER=a\nZONE=z.example.net\nTRUST=/etc/ssl/cert.pem\n":    "must name TRUST as a file beside it",
		"NAMESERVER=a\nZONE=z.example.net\nROOTS=..\n":                   "must name ROOTS as a file beside it",
		"NAMESERVER=a\nZONE=z.example.net\nDIRECTORY=\"https://ca/d\"\n": "",
	} {
		b.write(conf, text)
		if _, why := readACMEConfig(b.paths); !strings.Contains(why, want) || (want == "") != (why == "") {
			t.Errorf("%q: %q, want %q", text, why, want)
		}
	}
	b.write(conf, "NAMESERVER=a\nZONE=z.example.net\nDIRECTORY=\"https://ca/d\"\n")
	c, _ := readACMEConfig(b.paths)
	if c.Directory != "https://ca/d" || c.Staging != c.Directory || c.Issuer != "" {
		t.Errorf("a CA of its own: %+v", c)
	}
	b.write(conf, "NAMESERVER=a\nZONE=z.example.net\n")
	if c, _ := readACMEConfig(b.paths); c.Directory != production || c.Staging != staging || c.Issuer != system.Issuer {
		t.Errorf("Let's Encrypt: %+v", c)
	}
	_ = os.Chmod(filepath.Join(b.paths.ACME, tsigKey), 0o644)
	if _, why := readACMEConfig(b.paths); !strings.Contains(why, "Every user can read the TSIG key file") {
		t.Errorf("a readable key: %q", why)
	}
	_ = os.Remove(filepath.Join(b.paths.ACME, tsigKey))
	if _, why := readACMEConfig(b.paths); !strings.Contains(why, "is missing") {
		t.Errorf("no key: %q", why)
	}
	_ = os.Remove(conf)
	if _, why := readACMEConfig(b.paths); !strings.HasPrefix(why, "Not configured.") {
		t.Errorf("no file: %q", why)
	}
	// A kiosk without the configuration starts nothing, whatever is asked.
	b.acme(system.ACME{On: true, Name: acmeName, Terms: "https://ca.example.net/terms"})
	_ = b.desk.TestACME()
	if ran := b.run(noon); ran != "" {
		t.Errorf("without the configuration, the run ran %q", ran)
	}
}

// A request file that was removed starts its count again, and a test asked
// for in the new count runs although its serial is below the last one.
func TestACMECountStartsAgain(t *testing.T) {
	t.Parallel()
	b, _ := acmeBox(t)
	b.acme(system.ACME{Name: acmeName})
	for range 3 {
		_ = b.desk.TestACME()
	}
	b.run(noon)
	b.finish(acme.Result{ACMERun: system.ACMERun{At: noon, Name: acmeName}, Mode: acme.ModeTest}, nil, nil)
	b.run(noon.Add(time.Minute))
	if err := os.Remove(filepath.Join(b.paths.Data, system.Folder, system.RequestFile)); err != nil {
		t.Fatal(err)
	}
	b.run(noon.Add(2 * time.Minute))
	b.acme(system.ACME{Name: acmeName})
	_ = b.desk.TestACME()
	if ran := b.run(noon.Add(3 * time.Minute)); !strings.Contains(ran, startedRun) {
		t.Errorf("a test of the new count ran %q", ran)
	}
}

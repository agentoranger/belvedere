package apply

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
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

// The ACME user's files in Paths.ACME: the credentials of lego's RFC 2136
// provider and its TSIG key.
const (
	updateEnv = "dnsupdate" + providerFile
	tsigKey   = "tsig.key"
)

// legoHelp answers `lego dnshelp` as lego 5 does: every provider's code on
// one line, or a provider's variables.
func legoHelp(args []string) string {
	if len(args) == 0 {
		return "Credentials for DNS providers must be passed through environment variables.\n\n" +
			"Supported DNS providers:\n  acme-dns, alidns, cloudflare, digitalocean, dnsupdate, exec, gandi, godaddy, " +
			"httpreq, manual, ovh, route53\n\nMore information: https://go-acme.github.io/lego/dns\n"
	}
	variables := map[string]string{"dnsupdate": `  - "DNSUPDATE_NAMESERVER":	Network address in the form "host" or "host:port"`,
		"cloudflare": "  - \"CF_API_EMAIL\":\tAccount email\n  - \"CF_API_KEY\":\tAPI key"}[args[len(args)-1]]
	return "Configuration for " + args[len(args)-1] + ".\n\nCredentials:\n" + variables +
		"\n\nAdditional Configuration:\n  - \"DNSUPDATE_TSIG_FILE\":\tPath to a key file\n"
}

// acmeBox is a box whose root provisioned the DNS-01 challenge through lego's
// RFC 2136 provider, with a CA whose root only ROOTS trusts.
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
	b.write(filepath.Join(b.paths.ACME, acmeConf), "# The lab's CA\n"+
		"DIRECTORY=https://ca.example.net/dir\nSTAGING=https://ca.example.net/staging\nROOTS=roots.pem\nRESOLVERS=192.0.2.53:53\n")
	b.write(filepath.Join(b.paths.ACME, "roots.pem"), string(ca.rootPEM))
	b.secret(updateEnv, "DNSUPDATE_NAMESERVER=192.0.2.53\nDNSUPDATE_TSIG_FILE="+filepath.Join(b.paths.ACME, tsigKey)+"\n")
	b.secret(tsigKey, "key \"acme\" { algorithm hmac-sha256; secret \"c2VjcmV0\"; };\n")
	return b, ca
}

// secret writes a credential file as the operator does: readable by root
// only.
func (b *box) secret(name, text string) {
	b.t.Helper()
	b.write(filepath.Join(b.paths.ACME, name), text)
	if err := os.Chmod(filepath.Join(b.paths.ACME, name), 0o600); err != nil {
		b.t.Fatal(err)
	}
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
	for _, want := range []string{"apk add --quiet lego", b.paths.Lego + " dnshelp\n", b.paths.Lego + " dnshelp --code dnsupdate",
		"chown " + b.paths.ACMEUser + ":" + b.paths.ACMEUser + " " + b.paths.ACMEHome,
		"chown root:" + b.paths.ACMEUser + " " + filepath.Join(b.paths.ACME, tsigKey),
		"chown root:" + b.paths.ACMEUser + " " + filepath.Join(b.paths.ACME, updateEnv),
		startedRun + b.paths.ACMEUser + " -c exec /usr/local/bin/visitor acme"} {
		if !strings.Contains(ran, want) {
			t.Errorf("the first test ran %q, want %q", ran, want)
		}
	}
	for _, name := range []string{tsigKey, updateEnv} {
		if info, err := os.Stat(filepath.Join(b.paths.ACME, name)); err != nil || info.Mode().Perm() != 0o640 {
			t.Errorf("%s is not readable by the ACME user's group", name)
		}
	}
	j := b.job()
	if j.Mode != acme.ModeTest || j.Directory != "https://ca.example.net/staging" || j.Name != acmeName || j.Method != "" ||
		j.Provider != "" || j.Credentials != filepath.Join(b.paths.ACME, updateEnv) || j.Binding != "" ||
		strings.Contains(b.read(filepath.Join(b.paths.Web, filepath.Base(acme.JobFile))), "c2VjcmV0") {
		t.Errorf("the test's job %+v", j)
	}
	status := b.desk.Status().ACME
	if !status.Running || status.Client != "lego 5.5.2" || len(status.Providers) != 11 ||
		strings.Join(status.Variables, " ") != "DNSUPDATE_NAMESERVER" || status.Binding {
		t.Errorf("status while the test runs: %+v", status)
	}

	// The test passed. Nothing is ordered while the choices are off.
	at := noon.Add(2 * time.Minute)
	b.finish(acme.Result{At: at, Serial: j.Serial, Name: acmeName, Mode: acme.ModeTest,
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
	b.finish(acme.Result{At: at.Add(2 * time.Minute), Name: acmeName, Mode: acme.ModeOrder},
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
	if ran, again := b.run(at.Add(4*time.Minute)), b.desk.Status().ACME.Installed; ran != "" || !again.Equal(s.Installed) {
		t.Errorf("the next minute ran %q and has the certificate installed at %v; want no program and the time it was installed, %v", ran, again, s.Installed)
	}
	if ran := b.run(s.Next); !strings.Contains(ran, startedRun) {
		t.Errorf("a day later, the run ran %q", ran)
	}
	// The hourly proof checks that the issued certificate is still trusted,
	// against the roots it was checked against when it was installed.
	if e := b.proved[len(b.proved)-1]; e.Public != acmeName || e.Roots != filepath.Join(b.paths.ACME, "roots.pem") {
		t.Errorf("a day later the proof checked trust for %q under %q, want %q under the configuration's roots", e.Public, e.Roots, acmeName)
	}
	// A new build of the web server is not judged by that.
	b.ask("verify")
	if e := b.proved[len(b.proved)-1]; e.Public != "" || e.Leaf == nil {
		t.Errorf("for the update run the proof checked trust for %q, want only that the installed certificate is served", e.Public)
	}
}

func TestOnlyTheCertificateTheACMEClientIssuedIsCheckedForTrust(t *testing.T) {
	t.Parallel()
	issued, _ := certs.SelfSigned([]string{acmeName}, noon)
	imported, _ := certs.SelfSigned([]string{acmeName}, noon)
	two, _ := certs.SelfSigned([]string{acmeName, "www." + acmeName}, noon)
	fingerprint := func(b *certs.Bundle) string { return certs.Describe(b.Leaf, nil).Fingerprint }
	for _, c := range []struct {
		what        string
		installed   *certs.Bundle
		fingerprint string
		public      string
	}{
		{"the certificate the client issued", issued, fingerprint(issued), acmeName},
		{"an imported certificate", imported, fingerprint(issued), ""},
		{"a certificate while the client has issued none", issued, "", ""},
		{"a certificate for two names", two, fingerprint(two), ""},
		{"no certificate", nil, fingerprint(issued), ""},
	} {
		st := &state{}
		st.ACME.Certificate = c.fingerprint
		var chain []*x509.Certificate
		if c.installed != nil {
			chain = []*x509.Certificate{c.installed.Leaf}
		}
		e := st.expecting(Paths{ACME: t.TempDir()}, system.Defaults().Web, system.Effective{}, chain)
		if e.Public != c.public || e.Roots != "" {
			t.Errorf("%s: the proof checks trust for %q under %q, want %q under the system's roots", c.what, e.Public, e.Roots, c.public)
		}
	}
}

// A certificate is installed with the choices in force, so it is in the FIPS
// mode that the options file states, also where the saved state that named
// them was lost and the request cannot be applied.
func TestACMEInstallsInTheStatedFIPSMode(t *testing.T) {
	t.Parallel()
	b, ca := acmeBox(t)
	b.info, b.reject = validatedInfo, []string{"secp521r1"}
	b.write(b.paths.Options, "caddy_fips=on\n")
	web := system.Defaults().Web.RequireFIPS()
	web.Groups = append(web.Groups, "secp521r1")
	b.save(web)
	b.acme(system.ACME{On: true, Name: acmeName, Terms: "https://ca.example.net/terms"})
	b.run(noon)
	b.finish(acme.Result{At: noon, Name: acmeName, Mode: acme.ModeTest}, nil, nil)
	b.run(noon.Add(time.Second))
	certificate, key := ca.issue(t, ecKey(t), acmeName)
	b.finish(acme.Result{At: noon.Add(time.Minute), Name: acmeName, Mode: acme.ModeOrder}, certificate, key)
	b.run(noon.Add(2 * time.Minute))
	if status := b.desk.Status(); b.read(b.paths.Certificate) != string(certificate) || b.mode != "on" || status.Web.Active == nil || status.Web.Active.FIPS != system.FIPSRequired {
		t.Errorf("the issued certificate came in force with %+v and FIPS mode %q, want it served in the mode", status.Web.Active, b.mode)
	}
}

// A certificate that fails its checks is not installed, is reported, and is
// looked at again an hour later; an order is not started for it meanwhile.
func TestACMERefusesACertificateThatFailsItsChecks(t *testing.T) {
	t.Parallel()
	b, _ := acmeBox(t)
	b.acme(system.ACME{On: true, Name: acmeName, Terms: "https://ca.example.net/terms"})
	b.run(noon)
	b.finish(acme.Result{At: noon, Name: acmeName, Mode: acme.ModeTest}, nil, nil)
	b.run(noon.Add(time.Second))
	staging := newCA(t, "(STAGING) Pretend Pear X1")
	certificate, key := staging.issue(t, ecKey(t), acmeName)
	b.write(filepath.Join(b.paths.ACME, "roots.pem"), string(staging.rootPEM))
	b.finish(acme.Result{At: noon.Add(time.Minute), Name: acmeName, Mode: acme.ModeOrder}, certificate, key)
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

// A refused certificate is looked at again an hour after it was refused, and
// not before: what kept it out, here roots without its authority, may have
// been put right, while one the web server does not start with would
// otherwise restart the web server every minute.
func TestACMELooksAgainAtARefusedCertificateAfterAnHour(t *testing.T) {
	t.Parallel()
	b, ca := acmeBox(t)
	b.acme(system.ACME{On: true, Name: acmeName, Terms: "https://ca.example.net/terms"})
	b.run(noon)
	b.finish(acme.Result{At: noon, Name: acmeName, Mode: acme.ModeTest}, nil, nil)
	b.run(noon.Add(time.Second))
	roots := filepath.Join(b.paths.ACME, "roots.pem")
	b.write(roots, string(newCA(t, "Other Intermediate").rootPEM))
	certificate, key := ca.issue(t, ecKey(t), acmeName)
	b.finish(acme.Result{At: noon.Add(time.Minute), Name: acmeName, Mode: acme.ModeOrder}, certificate, key)
	refused := noon.Add(2 * time.Minute)
	if b.run(refused); !strings.Contains(b.desk.Status().ACME.Uninstalled, "does not chain to a trusted root") {
		t.Fatalf("a certificate under roots without its authority: %+v, want it refused for its chain", b.desk.Status().ACME)
	}
	b.write(roots, string(ca.rootPEM))
	if ran := b.run(refused.Add(retryInstall - time.Nanosecond)); ran != "" || b.desk.Status().ACME.Uninstalled == "" {
		t.Errorf("within the hour after the refusal, the run ran %q and reported %q; want no program and the refusal kept", ran, b.desk.Status().ACME.Uninstalled)
	}
	if ran := b.run(refused.Add(retryInstall)); !strings.Contains(ran, "restart") || b.read(b.paths.Certificate) != string(certificate) ||
		b.desk.Status().ACME.Uninstalled != "" {
		t.Errorf("an hour after the refusal, the run ran %q and reported %q; want the certificate installed and no refusal left", ran, b.desk.Status().ACME.Uninstalled)
	}
}

// A certificate from the client waits while a change waits for a browser.
// Installed meanwhile, it would join that change's journal, and undoing the
// change would take the certificate out again with nothing to install it a
// second time.
func TestACMEInstallWaitsWhileAChangeWaitsForABrowser(t *testing.T) {
	t.Parallel()
	b, ca := acmeBox(t)
	b.acme(system.ACME{On: true, Name: acmeName, Terms: "https://ca.example.net/terms"})
	b.run(noon)
	b.finish(acme.Result{At: noon, Name: acmeName, Mode: acme.ModeTest}, nil, nil)
	b.run(noon.Add(time.Second))
	web := system.Defaults().Web
	web.Groups, web.PQC = []string{"x25519mlkem768"}, system.PQCRequire
	b.save(web)
	b.run(noon.Add(30 * time.Second))
	pending := b.desk.Status().Web.Pending
	if pending == nil {
		t.Fatal("requiring post-quantum key exchange did not wait for a browser")
	}
	certificate, key := ca.issue(t, ecKey(t), acmeName)
	b.finish(acme.Result{At: noon.Add(time.Minute), Name: acmeName, Mode: acme.ModeOrder}, certificate, key)
	first := b.read(b.paths.Certificate)
	if ran := b.run(noon.Add(2 * time.Minute)); ran != "" || b.read(b.paths.Certificate) != first || !b.desk.Status().ACME.Installed.IsZero() {
		t.Errorf("while a change waited for a browser, the run ran %q; want no program and the issued certificate not installed", ran)
	}
	if err := b.desk.Confirm(pending.Serial); err != nil {
		t.Fatal(err)
	}
	if ran := b.run(noon.Add(150 * time.Second)); !strings.Contains(ran, "restart") || b.read(b.paths.Certificate) != string(certificate) {
		t.Errorf("after the browser confirmed the change, the run ran %q; want the issued certificate installed", ran)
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

// Another key type is another certificate: once its test has passed it is
// ordered at once, not at the time the schedule set for the one before it.
func TestACMEOrdersAtOnceAfterTheKeyTypeChanges(t *testing.T) {
	t.Parallel()
	b, ca := acmeBox(t)
	on := system.ACME{On: true, Name: acmeName, Terms: "https://ca.example.net/terms"}
	b.acme(on)
	b.run(noon)
	b.finish(acme.Result{At: noon, Name: acmeName, Mode: acme.ModeTest}, nil, nil)
	b.run(noon.Add(time.Second))
	certificate, key := ca.issue(t, ecKey(t), acmeName)
	b.finish(acme.Result{At: noon.Add(time.Minute), Name: acmeName, Mode: acme.ModeOrder}, certificate, key)
	ran := b.run(noon.Add(2 * time.Minute))
	if b.desk.Status().ACME.Installed.IsZero() {
		t.Fatalf("the first certificate was not installed: %+v", b.desk.Status().ACME)
	}
	if strings.Contains(ran+b.run(noon.Add(2*time.Minute+time.Second)), startedRun) {
		t.Errorf("the certificate that was just installed was ordered again: %q", ran)
	}
	on.Key = system.KeyRSA
	b.acme(on)
	if ran := b.run(noon.Add(3 * time.Minute)); strings.Contains(ran, startedRun) {
		t.Errorf("another key type was ordered before its test passed: %q", ran)
	}
	b.finish(acme.Result{At: noon.Add(4 * time.Minute), Name: acmeName, Key: system.KeyRSA, Mode: acme.ModeTest}, nil, nil)
	if ran := b.run(noon.Add(5 * time.Minute)); !strings.Contains(ran, startedRun) || b.job().Mode != acme.ModeOrder || b.job().Key != system.KeyRSA {
		t.Fatalf("after the test of another key type passed, the run ran %q for %+v; want an order for it at once", ran, b.job())
	}
	// A failed order of it waits as any failed order does.
	failed := acme.Result{At: noon.Add(6 * time.Minute), Name: acmeName, Key: system.KeyRSA, Mode: acme.ModeOrder}
	failed.Problem = "The CA refused the order."
	b.finish(failed, nil, nil)
	b.run(noon.Add(7 * time.Minute))
	next := b.desk.Status().ACME.Next
	if ran := b.run(noon.Add(8 * time.Minute)); strings.Contains(ran, startedRun) {
		t.Errorf("a failed order of the new key type was started again within the hour: %q", ran)
	}
	// The result stays in its file: a later look must not count it again.
	if again := b.desk.Status().ACME.Next; !again.Equal(next) {
		t.Errorf("the next order moved from %v to %v with no new result", next, again)
	}
}

// What was kept while the clock was a month ahead holds nothing up once the
// clock is right: a new result is taken, and the next order is not a month
// away.
func TestACMEGoesOnAfterTheClockWasAhead(t *testing.T) {
	t.Parallel()
	b, ca := acmeBox(t)
	on := system.ACME{On: true, Name: acmeName, Terms: "https://ca.example.net/terms"}
	b.acme(on)
	ahead := noon.AddDate(0, 1, 0)
	b.run(ahead)
	b.finish(acme.Result{At: ahead, Name: acmeName, Mode: acme.ModeTest}, nil, nil)
	b.run(ahead.Add(time.Second))
	certificate, key := ca.issue(t, ecKey(t), acmeName)
	b.finish(acme.Result{At: ahead.Add(time.Minute), Name: acmeName, Mode: acme.ModeOrder}, certificate, key)
	if b.run(ahead.Add(2 * time.Minute)); b.desk.Status().ACME.Installed.IsZero() {
		t.Fatalf("the certificate was not installed: %+v", b.desk.Status().ACME)
	}
	// The last start is a month ahead too, and Renew when due waits ten
	// minutes after a start.
	if err := b.desk.RenewACME(); err != nil {
		t.Fatal(err)
	}
	if ran := b.run(noon); !strings.Contains(ran, startedRun) || b.job().Mode != acme.ModeOrder {
		t.Fatalf("with the clock set right, the renewal that was asked for did not start: %q", ran)
	}
	failed := acme.Result{At: noon.Add(time.Minute), Name: acmeName, Mode: acme.ModeOrder}
	failed.Problem = "The CA refused the order."
	b.finish(failed, nil, nil)
	b.run(noon.Add(3 * time.Minute))
	s := b.desk.Status().ACME
	if s.Ordered == nil || s.Ordered.Problem != failed.Problem {
		t.Errorf("the order's result after the clock was set right: %+v, want the one the run wrote", s.Ordered)
	}
	if s.Next.After(noon.Add(8 * 24 * time.Hour)) {
		t.Errorf("the next order is at %v, a month from %v", s.Next, noon)
	}
}

// A start that could not be saved would be made again as soon as the run
// ended, each a certificate from the staging CA, so none is made until the
// state can be saved.
func TestNoACMERunStartsWhileTheStateCannotBeSaved(t *testing.T) {
	t.Parallel()
	b, _ := acmeBox(t)
	b.run(noon)
	b.acme(system.ACME{Name: acmeName, Terms: "https://ca.example.net/terms"})
	if err := b.desk.TestACME(); err != nil {
		t.Fatal(err)
	}
	// A folder in the place of the new copy fails the write, also for root.
	blocked := filepath.Join(b.paths.Web, stateFile+".new")
	if err := os.MkdirAll(filepath.Join(blocked, "inside"), 0o755); err != nil {
		t.Fatal(err)
	}
	for minute := range 2 {
		b.ran = nil
		err := run(context.Background(), b.paths, b.tools(), noon.Add(time.Duration(1+minute)*time.Minute))
		if ran := strings.Join(b.ran, "\n"); err == nil || strings.Contains(ran, startedRun) {
			t.Errorf("a run that cannot save its state: error %v, programs %q; want an error and no ACME run", err, ran)
		}
	}
	if err := os.RemoveAll(blocked); err != nil {
		t.Fatal(err)
	}
	if ran := b.run(noon.Add(3 * time.Minute)); !strings.Contains(ran, startedRun) {
		t.Errorf("the run after the state can be saved again ran %q, want the test that was asked for", ran)
	}
	if ran := b.run(noon.Add(4 * time.Minute)); strings.Contains(ran, startedRun) {
		t.Errorf("the run one minute later started the test again: %q", ran)
	}
}

// A run that could not be started is that test's or order's result.
// Unreported, a test would leave the page waiting for a result that never
// comes, and an order would neither wait as a failed order does nor ever
// raise the alert.
func TestACMERunThatCannotStartIsReported(t *testing.T) {
	t.Parallel()
	b, _ := acmeBox(t)
	b.acme(system.ACME{On: true, Name: acmeName, Terms: "https://ca.example.net/terms"})
	if err := b.desk.TestACME(); err != nil {
		t.Fatal(err)
	}
	failing := b.tools()
	failing.Start = func(string, ...string) error { return errors.New("fork/exec /bin/su: permission denied") }
	fail := func(now time.Time) system.ACMEState {
		t.Helper()
		if err := run(context.Background(), b.paths, failing, now); err != nil {
			t.Fatal(err)
		}
		return b.desk.Status().ACME
	}
	const want = "Failed to start the ACME client: fork/exec /bin/su: permission denied."
	if s := fail(noon); s.Tested == nil || s.Tested.Problem != want || s.Running {
		t.Errorf("a test that could not be started: %+v, running %v; want the problem %q and no run", s.Tested, s.Running, want)
	}
	b.finish(acme.Result{At: noon.Add(time.Second), Name: acmeName, Mode: acme.ModeTest}, nil, nil)
	at := noon.Add(time.Minute)
	s := fail(at)
	if s.Ordered == nil || s.Ordered.Problem != want || !s.Failing.Equal(at) || s.Next.Before(at.Add(time.Hour)) {
		t.Fatalf("an order that could not be started: %+v, failing since %v, next at %v; want the problem %q, failing since the run, and the next order an hour later", s.Ordered, s.Failing, s.Next, want)
	}
	if ran := b.run(at.Add(time.Minute)); strings.Contains(ran, startedRun) {
		t.Errorf("the minute after an order could not be started, the run ran %q; want none before the hour is up", ran)
	}
	if ran := b.run(s.Next); !strings.Contains(ran, startedRun) {
		t.Errorf("at the time set for the next order, the run ran %q; want the order started", ran)
	}
}

// A kiosk that is turned on and can order nothing, because a test of its
// choices has not passed or its setup broke, raises the alert after a day,
// as failing orders do. Paused, or able to order again, it does not.
func TestACMEThatCannotOrderRaisesTheAlertAfterADay(t *testing.T) {
	t.Parallel()
	b, _ := acmeBox(t)
	on := system.ACME{On: true, Name: acmeName, Terms: "https://ca.example.net/terms"}
	b.acme(on)
	b.run(noon)
	if s := b.desk.Status().ACME; !s.Held.Equal(noon) || s.Failed(noon.Add(23*time.Hour)) || !s.Failed(noon.Add(24*time.Hour)) {
		t.Errorf("turned on without a passed test: held since %v, want since noon and the alert a day later; %+v", s.Held, s)
	}
	b.finish(acme.Result{At: noon, Name: acmeName, Mode: acme.ModeTest}, nil, nil)
	if b.run(noon.Add(time.Minute)); !b.desk.Status().ACME.Held.IsZero() {
		t.Errorf("after the test passed the kiosk still counts as held: %+v", b.desk.Status().ACME)
	}
	b.write(filepath.Join(b.paths.ACME, acmeConf), "PLUGIN=x\n")
	b.run(noon.Add(time.Hour))
	b.run(noon.Add(2 * time.Hour))
	if s := b.desk.Status().ACME; !s.Held.Equal(noon.Add(time.Hour)) || !s.Failed(noon.Add(25*time.Hour)) {
		t.Errorf("with a configuration that cannot be used: held since %v, want since the first run that found it; %+v", s.Held, s)
	}
	on.Paused = true
	b.acme(on)
	if b.run(noon.Add(3 * time.Hour)); !b.desk.Status().ACME.Held.IsZero() {
		t.Errorf("paused, the kiosk counts as held: %+v", b.desk.Status().ACME)
	}
}

// A result larger than any run writes is not taken: carried into the status,
// it would make the status too large for the service to read at all. Nor is
// one dated ahead of the clock, which would hide every result up to its date.
// One of exactly the largest size is a result like any other.
func TestACMEResultTooLargeOrAheadIsNotTaken(t *testing.T) {
	t.Parallel()
	b, _ := acmeBox(t)
	b.acme(system.ACME{On: true, Name: acmeName, Terms: "https://ca.example.net/terms"})
	b.run(noon)
	huge := acme.Result{At: noon, Name: acmeName, Mode: acme.ModeTest}
	huge.Problem = strings.Repeat("x", maxResult)
	b.finish(huge, nil, nil)
	b.run(noon.Add(time.Minute))
	if s := b.desk.Status().ACME; s.Tested != nil || s.Client == "" {
		t.Errorf("status after a result of %d bytes: tested %+v, client %q; want no test taken and a status the service reads", maxResult, s.Tested, s.Client)
	}
	b.finish(acme.Result{At: noon.Add(time.Hour), Name: acmeName, Mode: acme.ModeTest}, nil, nil)
	if b.run(noon.Add(2 * time.Minute)); b.desk.Status().ACME.Tested != nil {
		t.Errorf("a result dated an hour ahead was taken: %+v", b.desk.Status().ACME.Tested)
	}
	// Line breaks after a result change nothing but the size of its file.
	text, err := json.Marshal(acme.Result{At: noon.Add(time.Minute), Name: acmeName, Mode: acme.ModeTest})
	if err != nil {
		t.Fatal(err)
	}
	result := filepath.Join(b.paths.ACMEHome, acme.ResultFile)
	b.write(result, string(text)+strings.Repeat("\n", maxResult+1-len(text)))
	if b.run(noon.Add(3 * time.Minute)); b.desk.Status().ACME.Tested != nil {
		t.Errorf("a result of %d bytes, one more than the largest, was taken: %+v", maxResult+1, b.desk.Status().ACME.Tested)
	}
	b.write(result, string(text)+strings.Repeat("\n", maxResult-len(text)))
	if b.run(noon.Add(4 * time.Minute)); b.desk.Status().ACME.Tested == nil {
		t.Errorf("a result of exactly %d bytes, the largest, was not taken", maxResult)
	}
}

// A certificate is not read while a run holds its lock, which replaces the
// certificate and its key one after the other; and an expired one, left by
// an order made before the client was turned off for a time, is not what
// the next order brings, so it raises nothing.
func TestACMEInstallsNothingHalfWrittenOrExpired(t *testing.T) {
	t.Parallel()
	b, ca := acmeBox(t)
	on := system.ACME{On: true, Name: acmeName, Terms: "https://ca.example.net/terms"}
	b.acme(on)
	b.run(noon)
	b.finish(acme.Result{At: noon, Name: acmeName, Mode: acme.ModeTest}, nil, nil)
	b.run(noon.Add(time.Second))
	certificate, key := ca.issue(t, ecKey(t), acmeName)
	b.finish(acme.Result{At: noon.Add(time.Minute), Name: acmeName, Mode: acme.ModeOrder}, certificate, key)
	lock, err := os.OpenFile(filepath.Join(b.paths.ACMEHome, acme.LockFile), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := lockFile(lock); err != nil {
		t.Fatal(err)
	}
	if ran := b.run(noon.Add(2 * time.Minute)); strings.Contains(ran, "validate") || !b.desk.Status().ACME.Running {
		t.Errorf("while a run held its lock, the run ran %q; want nothing installed and the status Running", ran)
	}
	_ = lock.Close()
	if ran := b.run(noon.Add(3 * time.Minute)); !strings.Contains(ran, "restart") || b.read(b.paths.Certificate) != string(certificate) {
		t.Errorf("after the run ended, the run ran %q; want the certificate installed", ran)
	}
	// Turned off, and on again long after the certificate expired, with the
	// same file still there.
	b.acme(system.ACME{Name: acmeName, Terms: on.Terms})
	b.run(noon.Add(4 * time.Minute))
	later := noon.Add(20 * 365 * 24 * time.Hour)
	b.acme(on)
	if ran := b.run(later); !strings.Contains(ran, startedRun) {
		t.Errorf("turned on again, the run ran %q; want an order started", ran)
	}
	if s := b.desk.Status().ACME; s.Uninstalled != "" {
		t.Errorf("an expired certificate left in the client's folder was reported: %q", s.Uninstalled)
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
	if ran := b.run(noon.Add(lost - time.Nanosecond)); ran != "" || b.desk.Status().ACME.Tested != nil {
		t.Errorf("a run that may still start was given up: %q, %+v", ran, b.desk.Status().ACME.Tested)
	}
	if ran := b.run(noon.Add(lost)); ran != "" || b.desk.Status().ACME.Tested == nil ||
		!strings.Contains(b.desk.Status().ACME.Tested.Problem, "without reporting a result") {
		t.Errorf("a lost test: %q, %+v", ran, b.desk.Status().ACME.Tested)
	}
	b.finish(acme.Result{At: noon.Add(4 * time.Minute), Name: acmeName, Mode: acme.ModeTest}, nil, nil)
	b.run(noon.Add(5 * time.Minute))
	// Paused: nothing is ordered on the schedule, and Renew when due is.
	_ = b.desk.RenewACME()
	if ran := b.run(noon.Add(renewDelay - time.Nanosecond)); ran != "" {
		t.Errorf("a renewal within ten minutes of the last start ran %q", ran)
	}
	if ran := b.run(noon.Add(renewDelay)); !strings.Contains(ran, startedRun) {
		t.Errorf("a renewal ten minutes after the last start ran %q", ran)
	}
	b.finish(acme.Result{At: noon.Add(12 * time.Minute), Name: acmeName, Mode: acme.ModeOrder}, nil, nil)
	if ran := b.run(noon.Add(3 * 24 * time.Hour)); strings.Contains(ran, startedRun) {
		t.Errorf("paused, the schedule ran %q", ran)
	}
}

// Turned off, the client is removed, and the certificate in force stays.
// Removing the request file to end a lockout turns it off as the page does,
// which the operator reference tells whoever runs the command.
func TestACMETurnedOffRemovesTheClient(t *testing.T) {
	t.Parallel()
	for how, off := range map[string]func(*box){
		"on the page": func(b *box) { b.acme(system.ACME{}) },
		"by removing the request file": func(b *box) {
			if err := os.Remove(filepath.Join(b.paths.Data, system.Folder, system.RequestFile)); err != nil {
				b.t.Fatal(err)
			}
		},
	} {
		b, _ := acmeBox(t)
		b.acme(system.ACME{Name: acmeName})
		b.run(noon)
		first := b.read(b.paths.Certificate)
		off(b)
		if ran := b.run(noon.Add(time.Minute)); ran != "apk del --quiet lego" || b.read(b.paths.Certificate) != first {
			t.Errorf("turned off %s, the run ran %q", how, ran)
		}
		if ran := b.run(noon.Add(2 * time.Minute)); ran != "" || b.desk.Status().ACME.Client != "" {
			t.Errorf("after the client was removed, turned off %s, the run ran %q", how, ran)
		}
	}
}

// Turned off, nothing that went wrong is left to raise the alert, which no
// later run would clear.
func TestACMETurnedOffForgetsItsFailures(t *testing.T) {
	t.Parallel()
	for how, choices := range map[string]system.ACME{"removed": {}, "disabled": {Name: acmeName}} {
		b, _ := acmeBox(t)
		b.acme(system.ACME{Name: acmeName})
		b.run(noon)
		st, _ := remembered(b.paths)
		st.ACME.Failing, st.ACME.Backoff, st.ACME.Uninstalled = noon, time.Hour, "The issued certificate is not valid."
		if err := st.remember(b.paths); err != nil {
			t.Fatal(err)
		}
		b.acme(choices)
		b.run(noon.Add(48 * time.Hour))
		if state := b.desk.Status().ACME; state.Failed(noon.Add(48 * time.Hour)) {
			t.Errorf("after it was %s: %+v, want no failure left", how, state)
		}
	}
}

// A run cut off before a folder is the ACME user's leaves none, so the next
// run makes it again.
func TestACMEFolderIsMadeWholeOrNotAtAll(t *testing.T) {
	t.Parallel()
	b, _ := acmeBox(t)
	b.acme(system.ACME{Name: acmeName})
	b.rooted = true
	b.run(noon)
	if _, err := os.Stat(b.paths.ACMEHome); err == nil || !strings.HasPrefix(b.desk.Status().ACME.Ready, "Failed to create ") {
		t.Errorf("a home that could not be given to its user: stat error %v, page %q; want none and the reason", err, b.desk.Status().ACME.Ready)
	}
	b.rooted = false
	b.run(noon.Add(time.Minute))
	if _, err := os.Stat(b.paths.ACMEHome); err != nil {
		t.Errorf("the folder after the next run: %v", err)
	}
}

// The ACME user is made only where it is missing, and its group only where
// a run stopped between the two has not made it: adduser fails for a user
// that exists and addgroup for a group that does, and either failure would
// keep the client from ever being set up.
func TestACMEUserIsMadeOnlyWhereItIsMissing(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		what        string
		user, group bool
		made        []string
	}{
		{"a user that exists", true, true, nil},
		{"a missing user whose group a stopped run left", false, true, []string{"adduser"}},
		{"neither the user nor its group", false, false, []string{"addgroup", "adduser"}},
	} {
		b, _ := acmeBox(t)
		if !c.group {
			b.paths.ACMEUser = "visitor-acme-unknown"
		}
		tools := b.tools()
		other := tools.Run
		tools.Run = func(ctx context.Context, name string, args ...string) (string, error) {
			if name == "id" && !c.user {
				return "id: unknown user " + b.paths.ACMEUser, errors.New("exit status 1")
			}
			return other(ctx, name, args...)
		}
		var k acmeKept
		problem := k.client(t.Context(), b.paths, tools)
		var made, want []string
		for _, line := range b.ran {
			if strings.HasPrefix(line, "addgroup ") || strings.HasPrefix(line, "adduser ") {
				made = append(made, line)
			}
		}
		for _, program := range c.made {
			want = append(want, map[string]string{
				"addgroup": "addgroup -S " + b.paths.ACMEUser,
				"adduser":  "adduser -S -D -H -G " + b.paths.ACMEUser + " -h " + b.paths.ACMEHome + " -s /sbin/nologin " + b.paths.ACMEUser,
			}[program])
		}
		if problem != "" || strings.Join(made, "\n") != strings.Join(want, "\n") {
			t.Errorf("%s: setting up the client reported %q and ran %q, want no problem and %q", c.what, problem, made, want)
		}
	}
}

// What was read from the client's program says nothing about another one:
// after a package upgrade replaced it, its version and its providers are read
// again, and a program that is gone is installed again.
func TestACMEClientIsAskedAgainWhenItsProgramChanges(t *testing.T) {
	t.Parallel()
	b, _ := acmeBox(t)
	b.acme(system.ACME{Name: acmeName})
	b.run(noon)
	b.write(b.paths.Lego, "a newer ACME client\n")
	if ran := b.run(noon.Add(time.Minute)); strings.Contains(ran, "apk add") || !strings.Contains(ran, b.paths.Lego+" --version\n") ||
		!strings.Contains(ran, b.paths.Lego+" dnshelp\n") {
		t.Errorf("after the client's program was replaced, the run ran %q; want its version and its providers asked for, and nothing installed", ran)
	}
	if ran := b.run(noon.Add(2 * time.Minute)); ran != "" {
		t.Errorf("the minute after the replaced program was asked, the run ran %q, want no program", ran)
	}
	if err := os.Remove(b.paths.Lego); err != nil {
		t.Fatal(err)
	}
	if ran := b.run(noon.Add(3 * time.Minute)); !strings.Contains(ran, "apk add --quiet lego\n"+b.paths.Lego+" --version\n") {
		t.Errorf("after the client's program was removed, the run ran %q; want it installed and asked for its version", ran)
	}
}

// What root's configuration may hold, and what the page is told when it
// holds something else.
func TestACMEConfiguration(t *testing.T) {
	t.Parallel()
	b, _ := acmeBox(t)
	conf := filepath.Join(b.paths.ACME, acmeConf)
	for text, want := range map[string]string{
		"":            "",
		"# nothing\n": "",
		"PLUGIN=x\n":  "none of its settings: PLUGIN",
		"DIRECTORY=https://ca/d\nCAA=ca.example\n": "none of its settings: CAA",
		"DIRECTORY=http://ca/dir\n":                "not an https:// address",
		"STAGING=https://ca/a b\n":                 "not an https:// address",
		"TRUST=/etc/ssl/cert.pem\n":                "must name TRUST as a file beside it",
		"ROOTS=..\n":                               "must name ROOTS as a file beside it",
		"DIRECTORY=\"https://ca/d\"\n":             "",
		"DIRECTORY='https://ca/d'\n":               "",
		"RESOLVERS=192.0.2.53 192.0.2.54\n":        "",
	} {
		b.write(conf, text)
		if _, why := readACMEConfig(b.paths); !strings.Contains(why, want) || (want == "") != (why == "") {
			t.Errorf("%q: %q, want %q", text, why, want)
		}
	}
	for _, resolvers := range []string{"192.0.2.53 192.0.2.54", `"192.0.2.53 192.0.2.54"`, "'192.0.2.53 192.0.2.54'"} {
		b.write(conf, "DIRECTORY=\"https://ca/d\"\nRESOLVERS="+resolvers+"\n")
		c, _ := readACMEConfig(b.paths)
		if c.Directory != "https://ca/d" || c.Staging != c.Directory || strings.Join(c.Resolvers, " ") != "192.0.2.53:53 192.0.2.54:53" || c.Binding != "" {
			t.Errorf("a CA of its own with the resolvers %s: %+v", resolvers, c)
		}
	}
	// Without the file, Let's Encrypt with the system's resolvers; an
	// account binding is noted beside it.
	_ = os.Remove(conf)
	b.secret(bindingFile, "KID=kid\nHMAC=aG1hYw\n")
	if c, why := readACMEConfig(b.paths); why != "" || c.Directory != production || c.Staging != staging || c.Binding != filepath.Join(b.paths.ACME, bindingFile) {
		t.Errorf("Let's Encrypt: %+v, %q", c, why)
	}
	// A kiosk whose configuration cannot be used starts nothing, whatever
	// is asked.
	b.write(conf, "PLUGIN=x\n")
	b.acme(system.ACME{On: true, Name: acmeName, Terms: "https://ca.example.net/terms"})
	_ = b.desk.TestACME()
	if ran := b.run(noon); ran != "" || !strings.Contains(b.desk.Status().ACME.Ready, "PLUGIN") {
		t.Errorf("with a configuration that cannot be used, the run ran %q", ran)
	}
}

// The page is told what a method is missing: a DNS provider's credentials,
// readable by root alone until the job gives them to the ACME user; a
// provider lego has; port 80 for HTTP-01. Each job names only what its
// method uses.
func TestACMEMethodsNeedTheirOwnSetup(t *testing.T) {
	t.Parallel()
	b, _ := acmeBox(t)
	at := noon
	// step saves the choices, asks for a test, and runs the job; a run
	// started before is lost by then.
	step := func(a system.ACME) (string, string) {
		t.Helper()
		a.Name = acmeName
		b.acme(a)
		_ = b.desk.TestACME()
		at = at.Add(3 * time.Minute)
		return b.run(at), b.desk.Status().ACME.Ready
	}
	if ran, ready := step(system.ACME{}); ready != "" || !strings.Contains(ran, startedRun) {
		t.Fatalf("the RFC 2136 provider: %q, %q", ran, ready)
	}

	_ = os.Chmod(filepath.Join(b.paths.ACME, updateEnv), 0o644)
	if ran, ready := step(system.ACME{}); strings.Contains(ran, startedRun) ||
		ready != "Every user can read the credential file "+updateEnv+". Make it readable by root only (chmod 600)." {
		t.Errorf("a credential file every user can read: %q, %q", ran, ready)
	}
	_ = os.Remove(filepath.Join(b.paths.ACME, updateEnv))
	if err := os.Symlink(filepath.Join(b.paths.ACME, tsigKey), filepath.Join(b.paths.ACME, updateEnv)); err != nil {
		t.Fatal(err)
	}
	if _, ready := step(system.ACME{}); !strings.Contains(ready, "must be a file, not a link") {
		t.Errorf("a link for a credential file: %q", ready)
	}
	_ = os.Remove(filepath.Join(b.paths.ACME, updateEnv))
	if _, ready := step(system.ACME{}); ready != "Not configured. As root, write "+filepath.Join(b.paths.ACME, updateEnv)+
		" with the credentials of lego's dnsupdate provider: DNSUPDATE_NAMESERVER, as the operator's guide describes"+
		" under \"Certificates from Let's Encrypt\"." {
		t.Errorf("no credentials: %q", ready)
	}

	if _, ready := step(system.ACME{Provider: "nosuch"}); ready != "lego 5.5.2 has no DNS provider named nosuch." {
		t.Errorf("an unknown provider: %q", ready)
	}
	if _, ready := step(system.ACME{Provider: "cloudflare"}); !strings.Contains(ready, "cloudflare provider: CF_API_EMAIL, CF_API_KEY,") {
		t.Errorf("a provider without its file: %q", ready)
	}
	b.secret("cloudflare"+providerFile, "CF_DNS_API_TOKEN=token\n")
	if ran, ready := step(system.ACME{Provider: "cloudflare"}); ready != "" || !strings.Contains(ran, startedRun) ||
		b.job().Provider != "cloudflare" || b.job().Credentials != filepath.Join(b.paths.ACME, "cloudflare"+providerFile) {
		t.Errorf("a provider of an API: %q, %q, %+v", ran, ready, b.job())
	}

	b.secret(bindingFile, "KID=kid\nHMAC=aG1hYw\n")
	if ran, ready := step(system.ACME{Method: system.MethodHTTP}); ready != "" || !strings.Contains(ran, startedRun) ||
		b.job().Method != system.MethodHTTP || b.job().Credentials != "" || b.job().Binding != filepath.Join(b.paths.ACME, bindingFile) ||
		!b.desk.Status().ACME.Binding {
		t.Errorf("HTTP-01: %q, %q, %+v", ran, ready, b.job())
	}
	if ran, ready := step(system.ACME{Method: system.MethodPersist}); ready != "" || !strings.Contains(ran, startedRun) ||
		b.job().Method != system.MethodPersist || b.job().Credentials != "" {
		t.Errorf("DNS-PERSIST-01: %q, %q, %+v", ran, ready, b.job())
	}
	web := b.desk.Request().Web
	web.HTTP = system.HTTPOff
	if err := b.desk.SaveWeb(web); err != nil {
		t.Fatal(err)
	}
	if ran, ready := step(system.ACME{Method: system.MethodHTTP}); strings.Contains(ran, startedRun) ||
		ready != "Port 80 is closed on the Web Server page. HTTP-01 validation needs it open." {
		t.Errorf("HTTP-01 with port 80 closed: %q, %q", ran, ready)
	}
}

// A lookup of the ACME user's group that fails must neither stop the job nor
// run chown every minute: a credential file already at the mode this step
// gives is taken as handed over, and one readable by root only still is
// handed over.
func TestCredentialFilesWhenTheGroupCannotBeLookedUp(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		what    string
		mode    os.FileMode
		chowned bool
	}{
		{"a file at the mode this step gives", 0o640, false},
		{"a file readable by root only", 0o600, true},
	} {
		p := Paths{ACME: t.TempDir(), ACMEUser: "visitor-acme-unknown"}
		file := filepath.Join(p.ACME, updateEnv)
		if err := os.WriteFile(file, []byte("DNSUPDATE_NAMESERVER=192.0.2.53\n"), c.mode); err != nil {
			t.Fatal(err)
		}
		// The mode asked for, whatever the umask took from it.
		if err := os.Chmod(file, c.mode); err != nil {
			t.Fatal(err)
		}
		var ran []string
		tools := toolset{Run: func(_ context.Context, name string, args ...string) (string, error) {
			ran = append(ran, strings.Join(append([]string{name}, args...), " "))
			return "", nil
		}}
		want := ""
		if c.chowned {
			want = "chown root:" + p.ACMEUser + " " + file
		}
		problem := secure(t.Context(), p, tools)
		info, err := os.Stat(file)
		if err != nil {
			t.Fatal(err)
		}
		if problem != "" || strings.Join(ran, "\n") != want || info.Mode().Perm() != 0o640 {
			t.Errorf("%s: securing it reported %q, ran %q and left mode %04o; want no problem, %q and mode 0640", c.what, problem, ran, info.Mode().Perm(), want)
		}
	}
}

// A client whose help lists no providers, or no variables for one, is not
// taken to know none: the provider's code counts as typed, and the page still
// names the file root has to write.
func TestACMEProviderIsTakenAsTypedWhenTheClientListsNone(t *testing.T) {
	t.Parallel()
	p := Paths{ACME: t.TempDir(), Lego: "/usr/bin/lego"}
	tools := toolset{Run: func(context.Context, string, ...string) (string, error) {
		return "", errors.New("exit status 1")
	}}
	k := &acmeKept{}
	k.Client = "lego 5.5.2"
	request := system.Request{ACME: system.ACME{Name: acmeName, Provider: "cloudflare"}}
	file := filepath.Join(p.ACME, "cloudflare"+providerFile)
	want := "Not configured. As root, write " + file + " with the credentials of lego's cloudflare provider," +
		" as the operator's guide describes under \"Certificates from Let's Encrypt\"."
	if ready := k.ready(t.Context(), p, tools, request); ready != want {
		t.Errorf("a provider of a client that lists none, without its file: %q, want %q", ready, want)
	}
	if err := os.WriteFile(file, []byte("CF_DNS_API_TOKEN=token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ready := k.ready(t.Context(), p, tools, request); ready != "" {
		t.Errorf("a provider of a client that lists none, with its file: %q, want it ready", ready)
	}
}

// What lego's help says is read for the providers' codes and a provider's
// variables; anything else reads as nothing.
func TestLegoHelpIsRead(t *testing.T) {
	t.Parallel()
	if codes := providers(legoHelp(nil)); len(codes) != 11 || codes[0] != "acme-dns" || strings.Contains(strings.Join(codes, " "), "manual") {
		t.Errorf("the providers: %q", codes)
	}
	for _, text := range []string{"", "a, b, c\n", "error: unknown command\n"} {
		if codes := providers(text); codes != nil {
			t.Errorf("%q gave providers %q", text, codes)
		}
	}
	if names := credentials(legoHelp([]string{"--code", "cloudflare"})); strings.Join(names, " ") != "CF_API_EMAIL CF_API_KEY" {
		t.Errorf("the credentials: %q", names)
	}
	if names := credentials("Credentials:\n\nAdditional Configuration:\n  - \"X\":\tx\n"); names != nil {
		t.Errorf("a provider without credentials: %q", names)
	}
	if names := credentials("Credentials:\n\n  - \"A_KEY\":\tA key\n\nAdditional Configuration:\n  - \"A_WAIT\":\tA wait\n"); strings.Join(names, " ") != "A_KEY" {
		t.Errorf("the credentials listed after an empty line: %q, want A_KEY alone", names)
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
	b.finish(acme.Result{At: noon, Name: acmeName, Mode: acme.ModeTest}, nil, nil)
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

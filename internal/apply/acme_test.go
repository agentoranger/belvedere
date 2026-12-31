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
	"fmt"
	"io/fs"
	"maps"
	"math/big"
	"net/netip"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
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

// updateEnv is the file in Paths.ACME with the credentials of lego's RFC 2136
// provider, tsigSecret the secret among them, and updateLines the file for
// what acmeBox enters.
const (
	updateEnv   = "dnsupdate" + providerFile
	tsigSecret  = "c2VjcmV0"
	updateLines = "DNSUPDATE_NAMESERVER=\"192.0.2.53\"\nDNSUPDATE_TSIG_ALGORITHM=\"hmac-sha256\"\n" +
		"DNSUPDATE_TSIG_KEY=\"acme\"\nDNSUPDATE_TSIG_SECRET=\"" + tsigSecret + "\"\n"
)

// legoHelp answers `lego dnshelp` as lego 5.5.2 does: every provider's code
// on one line, or a provider's variables.
func legoHelp(args []string) string {
	if len(args) == 0 {
		return legoLists
	}
	return legoSays[args[len(args)-1]]
}

// listed is the number of DNS providers that legoLists names and a kiosk
// offers: all but the two that a page cannot serve.
func listed() int {
	most := 0
	for line := range strings.Lines(legoLists) {
		most = max(most, strings.Count(line, ","))
	}
	return most + 1 - len([]string{"exec", "manual"})
}

// enter stores credentials as the TLS Certificate page does, for variables
// that the client lists for the provider. Before the root job's first run,
// the list of them is written here as that run writes it.
func (b *box) enter(provider string, values map[string]string) {
	b.t.Helper()
	if b.desk.Providers() == nil {
		var listed []system.Provider
		for _, code := range slices.Sorted(maps.Keys(legoSays)) {
			if system.ProviderCode(code) {
				listed = append(listed, system.Provider{Code: code, Name: named(legoSays[code]), Variables: variables(legoSays[code])})
			}
		}
		text, err := json.Marshal(listed)
		if err != nil {
			b.t.Fatal(err)
		}
		b.write(filepath.Join(b.paths.Answers, system.ProvidersFile), string(text))
	}
	if err := b.desk.SaveCredentials(provider, values, false); err != nil {
		b.t.Fatal(err)
	}
}

// acmeBox is a box whose Administrator entered the credentials for the
// DNS-01 challenge through lego's RFC 2136 provider, with a CA whose root
// only ROOTS trusts.
func acmeBox(t *testing.T) (*box, *testCA) {
	t.Helper()
	b := newBox(t)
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
	b.paths.ACMEUser, b.paths.Binary = group.Name, "/usr/local/bin/visitor"
	// A kiosk before its first minute: the client is not installed.
	if err := errors.Join(os.Remove(b.paths.Lego), os.Remove(b.paths.ACMEHome)); err != nil {
		t.Fatal(err)
	}
	ca := newCA(t, "Test Intermediate")
	b.write(filepath.Join(b.paths.ACME, acmeConf), "# The lab's CA\n"+
		"DIRECTORY=https://ca.example.net/dir\nSTAGING=https://ca.example.net/staging\nROOTS=roots.pem\nRESOLVERS=192.0.2.53:53\n")
	b.write(filepath.Join(b.paths.ACME, "roots.pem"), string(ca.rootPEM))
	b.enter(system.DefaultProvider, map[string]string{"DNSUPDATE_NAMESERVER": "192.0.2.53", "DNSUPDATE_TSIG_KEY": "acme",
		"DNSUPDATE_TSIG_SECRET": tsigSecret, "DNSUPDATE_TSIG_ALGORITHM": "hmac-sha256"})
	return b, ca
}

// secret writes a file with a key as the operator does: readable by root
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

// The whole way, as an Administrator takes it: the client is there from the
// kiosk's first minute, then a test, from the staging directory, then the
// order, whose certificate is checked and installed once, and the next order
// a day later.
func TestACMETestsThenOrdersAndInstallsOnce(t *testing.T) {
	t.Parallel()
	b, ca := acmeBox(t)
	ran := b.run(noon)
	if b.desk.Status().ACME.Ready != "" {
		t.Fatalf("a configured kiosk is not ready: %s", b.desk.Status().ACME.Ready)
	}
	if want := "chown " + b.paths.ACMEUser + ":" + b.paths.ACMEUser + " " + b.paths.ACMEHome + ".new\napk add --quiet lego"; !strings.Contains(ran, want) ||
		!strings.HasPrefix(b.client(), "lego --version\nlego dnshelp\n") {
		t.Errorf("the first minute ran %q and asked the client %q; want %q, and the client asked for its version and its providers", ran, b.client(), want)
	}
	b.acme(system.ACME{Name: acmeName, Terms: "https://ca.example.net/terms"})
	if err := b.desk.TestACME(); err != nil {
		t.Fatal(err)
	}
	ran = b.run(noon.Add(time.Minute))
	for _, want := range []string{"chown root:" + b.paths.ACMEUser + " " + filepath.Join(b.paths.ACME, updateEnv),
		startedRun + b.paths.ACMEUser + " -c exec /usr/local/bin/visitor acme"} {
		if !strings.Contains(ran, want) {
			t.Errorf("the first test ran %q, want %q", ran, want)
		}
	}
	if asked := b.client(); asked != "lego dnshelp --code dnsupdate\n" || strings.Contains(ran, "apk ") {
		t.Errorf("the first test asked the client %q and ran %q; want one question, for the variables of the chosen provider, and nothing installed", asked, ran)
	}
	if info, err := os.Stat(filepath.Join(b.paths.ACME, updateEnv)); err != nil || info.Mode().Perm() != 0o640 ||
		b.read(filepath.Join(b.paths.ACME, updateEnv)) != updateLines {
		t.Errorf("%s holds %q, want what was entered, readable by the ACME user's group and nobody else", updateEnv, b.read(filepath.Join(b.paths.ACME, updateEnv)))
	}
	j := b.job()
	if j.Mode != acme.ModeTest || j.Directory != "https://ca.example.net/staging" || j.Name != acmeName || j.Method != "" ||
		j.Provider != "" || j.Credentials != filepath.Join(b.paths.ACME, updateEnv) || j.Binding != "" {
		t.Errorf("the test's job %+v", j)
	}
	// Of root's own files, only the one for the ACME client holds a value.
	for _, file := range []string{filepath.Join(b.paths.Web, filepath.Base(acme.JobFile)), filepath.Join(b.paths.Web, stateFile),
		filepath.Join(b.paths.Answers, system.StatusFile)} {
		if text := b.read(file); text == "" || strings.Contains(text, tsigSecret) {
			t.Errorf("%s is missing or holds the TSIG secret: %q", file, text)
		}
	}
	status, kept := b.desk.Status().ACME, b.kept()
	if !status.Running || status.Client != "lego 5.5.2" || status.Binding {
		t.Errorf("status while the test runs: %+v", status)
	}
	if len(kept.Providers) != listed() || kept.Listed != system.DefaultProvider || len(kept.Variables) != 13 ||
		kept.Variables[0] != (system.Variable{Name: "DNSUPDATE_NAMESERVER", About: `Network address in the form "host" or "host:port"`}) {
		t.Errorf("while the test runs, the root job keeps the providers %q and, for %q, the variables %+v", kept.Providers, kept.Listed, kept.Variables)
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
	issued, _ := certs.SelfSigned([]string{acmeName}, "", noon)
	imported, _ := certs.SelfSigned([]string{acmeName}, "", noon)
	two, _ := certs.SelfSigned([]string{acmeName, "www." + acmeName}, "", noon)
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
		e := st.expecting(Paths{ACME: t.TempDir()}, toolset{Local: func() []netip.Addr { return nil }}, system.Defaults().Web, system.Effective{}, chain)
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
		{"RSA for ECDSA", ca, rsaKey, []string{acmeName}, a, "not of the selected type"},
		{"ECDSA for RSA", ca, ecKey(t), []string{acmeName}, system.ACME{Name: acmeName, Key: certs.KeyRSA}, "not of the selected type"},
		{"RSA as chosen", ca, rsaKey, []string{acmeName}, system.ACME{Name: acmeName, Key: "rsa2048"}, ""},
		{"RSA of another size", ca, rsaKey, []string{acmeName}, system.ACME{Name: acmeName, Key: certs.KeyRSA}, "not of the selected type"},
		{"ECDSA on another curve", ca, ecKey(t), []string{acmeName}, system.ACME{Name: acmeName, Key: "ec384"}, "not of the selected type"},
		{"a type that is none", ca, ecKey(t), []string{acmeName}, system.ACME{Name: acmeName, Key: "dsa"}, "not of the selected type"},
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
	on.Key = certs.KeyRSA
	b.acme(on)
	if ran := b.run(noon.Add(3 * time.Minute)); strings.Contains(ran, startedRun) {
		t.Errorf("another key type was ordered before its test passed: %q", ran)
	}
	b.finish(acme.Result{At: noon.Add(4 * time.Minute), Name: acmeName, Key: certs.KeyRSA, Mode: acme.ModeTest}, nil, nil)
	if ran := b.run(noon.Add(5 * time.Minute)); !strings.Contains(ran, startedRun) || b.job().Mode != acme.ModeOrder || b.job().Key != certs.KeyRSA {
		t.Fatalf("after the test of another key type passed, the run ran %q for %+v; want an order for it at once", ran, b.job())
	}
	// A failed order of it waits as any failed order does.
	failed := acme.Result{At: noon.Add(6 * time.Minute), Name: acmeName, Key: certs.KeyRSA, Mode: acme.ModeOrder}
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

// A kiosk that v0.34.0 tested with its RSA key goes on ordering after the
// upgrade. That release kept the test under its own word for the key, and
// the request is read with this release's: compared as they are, no test
// would have passed, and nothing would be ordered until an Administrator
// asked for another one.
func TestACMECountsATestKeptUnderTheEarlierWordForRSA(t *testing.T) {
	t.Parallel()
	b, _ := acmeBox(t)
	b.acme(system.ACME{On: true, Name: acmeName, Key: certs.KeyRSA, Terms: "https://ca.example.net/terms"})
	b.run(noon)
	// The run that takes the result keeps it as v0.34.0 did.
	b.finish(acme.Result{At: noon, Name: acmeName, Key: "rsa", Mode: acme.ModeTest}, nil, nil)
	if ran := b.run(noon.Add(time.Second)); strings.Contains(ran, startedRun) {
		t.Fatalf("the run that took the test's result started %q", ran)
	}
	if ran := b.run(noon.Add(time.Minute)); !strings.Contains(ran, startedRun) || b.job().Mode != acme.ModeOrder || b.job().Key != certs.KeyRSA {
		t.Fatalf("with a test kept under %q, the run ran %q; want an order with the key %q", "rsa", ran, certs.KeyRSA)
	}
	if s := b.desk.Status().ACME; !s.Tested.Passed(b.desk.Request().ACME) || !s.Held.IsZero() {
		t.Errorf("the page is told %+v, held since %v; want the test as passed for the saved choices and nothing held", s.Tested, s.Held)
	}
}

// The CA is asked before every order, and its newest answer stands. One that
// names no subscriber agreement is reported so, for the page to offer
// certificates without one, and certificates that were enabled without one
// are ordered. One that names an agreement later is reported with it.
func TestACMEOrdersFromACAThatNamesNoAgreement(t *testing.T) {
	t.Parallel()
	const terms = "https://ca.example.net/terms"
	b, _ := acmeBox(t)
	b.acme(system.ACME{On: true, Name: acmeName})
	b.run(noon)
	b.finish(acme.Result{At: noon, Name: acmeName, Mode: acme.ModeTest, NoTerms: true}, nil, nil)
	// The run that takes the result of the test starts the order.
	ran := b.run(noon.Add(time.Second))
	if s := b.desk.Status().ACME; !s.NoTerms || s.Terms != "" {
		t.Errorf("after a CA named no agreement the page is told: none %v, the agreement %q", s.NoTerms, s.Terms)
	}
	if !strings.Contains(ran, startedRun) || b.job().Mode != acme.ModeOrder || b.job().Terms != "" {
		t.Fatalf("with certificates enabled without an agreement, the run ran %q for %+v; want an order", ran, b.job())
	}
	b.finish(acme.Result{At: noon.Add(2 * time.Minute), Name: acmeName, Mode: acme.ModeOrder, Terms: terms, Problem: system.Unaccepted(terms)}, nil, nil)
	b.run(noon.Add(3 * time.Minute))
	if s := b.desk.Status().ACME; s.NoTerms || s.Terms != terms || s.Ordered == nil || s.Ordered.Problem != system.Unaccepted(terms) {
		t.Errorf("after the CA named an agreement the page is told: none %v, the agreement %q, the order %+v", s.NoTerms, s.Terms, s.Ordered)
	}
}

// A request that v0.34.0 saved may name the provider that runs a program,
// which that release offered. It is read, so that the kiosk's other choices
// stay, and nothing is ordered through it: the page says why.
func TestACMEOrdersNothingThroughTheProviderThatRunsAProgram(t *testing.T) {
	t.Parallel()
	b, _ := acmeBox(t)
	b.acme(system.ACME{On: true, Name: acmeName, Provider: "exec", Terms: "https://ca.example.net/terms"})
	if err := b.desk.TestACME(); err != nil {
		t.Fatal(err)
	}
	// A file that root wrote for it under v0.34.0 is handed to no run.
	b.secret("exec"+providerFile, "EXEC_PATH=/root/update-dns\n")
	ran := b.run(noon) + b.run(noon.Add(time.Minute))
	const want = "The DNS provider exec is not offered, because it runs a program. Select another DNS provider on the TLS Certificate page."
	if got := b.desk.Status().ACME.Ready; got != want || strings.Contains(ran, startedRun) || strings.Contains(ran, "--code exec") {
		t.Errorf("with the provider exec the runs ran %q and reported %q; want no run of the client for it and %q", ran, got, want)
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

// Turned off, the client and its list of providers stay, for the next
// Administrator who opens the page, and so does the certificate in force;
// only the credentials that the client was handed go. Removing the request
// file to end a lockout turns it off as the page does, which the operator
// reference tells whoever runs the command.
func TestACMETurnedOffKeepsTheClient(t *testing.T) {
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
		first, listed := b.read(b.paths.Certificate), len(b.desk.Providers())
		if _, err := os.Stat(filepath.Join(b.paths.ACME, updateEnv)); err != nil || listed == 0 {
			t.Fatalf("before it is turned off %s, the client has the credentials: %v, and the page %d providers; want both", how, err, listed)
		}
		off(b)
		for minute := range 2 {
			ran := b.run(noon.Add(time.Duration(1+minute) * time.Minute))
			if ran != "" || b.client() != "" || b.read(b.paths.Certificate) != first {
				t.Errorf("turned off %s, the run of minute %d ran %q and asked the client %q; want no program, and the certificate as it was", how, 1+minute, ran, b.client())
			}
		}
		if _, err := os.Stat(b.paths.Lego); err != nil || b.desk.Status().ACME.Client != "lego 5.5.2" || len(b.desk.Providers()) != listed {
			t.Errorf("turned off %s: the client's program: %v, reported as %q, with %d providers listed; want it kept, with its %d providers",
				how, err, b.desk.Status().ACME.Client, len(b.desk.Providers()), listed)
		}
		if _, err := os.Stat(filepath.Join(b.paths.ACME, updateEnv)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("turned off %s, the client still has the credentials: %v", how, err)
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
		problem := k.client(t.Context(), b.paths, tools, noon)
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
	if ran := b.run(noon.Add(time.Minute)); strings.Contains(ran, "apk add") || !strings.HasPrefix(b.client(), "lego --version\nlego dnshelp\n") {
		t.Errorf("after the client's program was replaced, the run ran %q and asked the client %q; want its version and its providers asked for, and nothing installed",
			ran, b.client())
	}
	if ran := b.run(noon.Add(2 * time.Minute)); ran != "" || b.client() != "" {
		t.Errorf("the minute after the replaced program was asked, the run ran %q and asked the client %q, want no program", ran, b.client())
	}
	if err := os.Remove(b.paths.Lego); err != nil {
		t.Fatal(err)
	}
	if ran := b.run(noon.Add(3 * time.Minute)); !strings.Contains(ran, "apk add --quiet lego") || !strings.HasPrefix(b.client(), "lego --version\nlego dnshelp\n") {
		t.Errorf("after the client's program was removed, the run ran %q and asked the client %q; want it installed and asked for its version", ran, b.client())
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
	// A kiosk whose configuration cannot be used starts no test and no
	// order, whatever is asked, and hands no credentials to the client. The
	// client itself is installed all the same: its providers are listed
	// for the page.
	b.write(conf, "PLUGIN=x\n")
	b.acme(system.ACME{On: true, Name: acmeName, Terms: "https://ca.example.net/terms"})
	_ = b.desk.TestACME()
	ran := b.run(noon)
	if _, err := os.Stat(filepath.Join(b.paths.ACME, updateEnv)); strings.Contains(ran, "started") || !strings.Contains(b.desk.Status().ACME.Ready, "PLUGIN") ||
		!errors.Is(err, fs.ErrNotExist) || len(b.desk.Providers()) != listed() {
		t.Errorf("with a configuration that cannot be used, the run ran %q, reported %q, left the credentials file with %v and listed %d providers; "+
			"want no run started, the reason, no file and every provider", ran, b.desk.Status().ACME.Ready, err, len(b.desk.Providers()))
	}
}

// The page is told what a method is missing: a DNS provider's credentials,
// which the job hands to the ACME user and to nobody else; a provider lego
// has; port 80 for HTTP-01. Each job names only what its method uses, and
// only the provider in use has a file.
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
	held := func(name string) bool {
		_, err := os.Lstat(filepath.Join(b.paths.ACME, name))
		return err == nil
	}
	if ran, ready := step(system.ACME{}); ready != "" || !strings.Contains(ran, startedRun) {
		t.Fatalf("the RFC 2136 provider: %q, %q", ran, ready)
	}

	_ = os.Chmod(filepath.Join(b.paths.ACME, updateEnv), 0o644)
	if ran, ready := step(system.ACME{}); strings.Contains(ran, startedRun) ||
		ready != "Every user can read the credential file "+updateEnv+". Make it readable by root only (chmod 600)." {
		t.Errorf("a credential file every user can read: %q, %q", ran, ready)
	}
	_ = os.Chmod(filepath.Join(b.paths.ACME, updateEnv), 0o640)
	if err := os.Symlink(filepath.Join(b.paths.ACME, "roots.pem"), filepath.Join(b.paths.ACME, bindingFile)); err != nil {
		t.Fatal(err)
	}
	if _, ready := step(system.ACME{}); ready != "The credential file "+bindingFile+" must be a file, not a link or a folder." {
		t.Errorf("a link for the account binding: %q", ready)
	}
	_ = os.Remove(filepath.Join(b.paths.ACME, bindingFile))
	const missing = "Not configured. Enter the credentials of the DNS provider %s on the TLS Certificate page."
	if err := b.desk.SaveCredentials(system.DefaultProvider, nil, true); err != nil {
		t.Fatal(err)
	}
	if ran, ready := step(system.ACME{}); ready != fmt.Sprintf(missing, "dnsupdate") || strings.Contains(ran, startedRun) || held(updateEnv) {
		t.Errorf("no credentials: %q, %q, the provider's file still there: %v", ran, ready, held(updateEnv))
	}

	if _, ready := step(system.ACME{Provider: "nosuch"}); ready != "lego 5.5.2 has no DNS provider named nosuch." {
		t.Errorf("an unknown provider: %q", ready)
	}
	if _, ready := step(system.ACME{Provider: "cloudflare"}); ready != fmt.Sprintf(missing, "cloudflare") {
		t.Errorf("a provider without its credentials: %q", ready)
	}
	if s := b.kept(); s.Listed != "cloudflare" || len(s.Variables) != 13 || s.Variables[2].Name != "CF_DNS_API_TOKEN" || s.Variables[2].Optional ||
		s.Variables[8].Name != "CLOUDFLARE_BASE_URL" || !s.Variables[8].Optional {
		t.Errorf("the variables of another provider: %q for %+v", s.Listed, s.Variables)
	}
	b.enter("cloudflare", map[string]string{"CF_DNS_API_TOKEN": "token"})
	if ran, ready := step(system.ACME{Provider: "cloudflare"}); ready != "" || !strings.Contains(ran, startedRun) ||
		b.job().Provider != "cloudflare" || b.job().Credentials != filepath.Join(b.paths.ACME, "cloudflare"+providerFile) ||
		b.read(b.job().Credentials) != "CF_DNS_API_TOKEN=\"token\"\n" {
		t.Errorf("a provider of an API: %q, %q, %+v, with the file %q", ran, ready, b.job(), b.read(b.job().Credentials))
	}

	b.secret(bindingFile, "KID=kid\nHMAC=aG1hYw\n")
	if ran, ready := step(system.ACME{Method: system.MethodHTTP}); ready != "" || !strings.Contains(ran, startedRun) ||
		b.job().Method != system.MethodHTTP || b.job().Credentials != "" || b.job().Binding != filepath.Join(b.paths.ACME, bindingFile) ||
		!b.desk.Status().ACME.Binding || held("cloudflare"+providerFile) || !held(bindingFile) {
		t.Errorf("HTTP-01: %q, %q, %+v, a provider's file still there: %v", ran, ready, b.job(), held("cloudflare"+providerFile))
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
	// The service saves neither of the two beside the other. A request that
	// names both all the same, as an earlier release wrote it, orders nothing.
	if err := b.desk.SaveACME(system.ACME{Name: acmeName, Method: system.MethodHTTP}); err != system.PortClosed {
		t.Errorf("HTTP-01 saved with port 80 closed: %v, want it refused for the port", err)
	}
	at = at.Add(3 * time.Minute)
	b.run(at)
	request := b.desk.Request()
	request.Serial++
	request.ACME.Method, request.ACME.Test = system.MethodHTTP, request.Serial
	text, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	b.write(filepath.Join(b.paths.Data, system.Folder, system.RequestFile), string(text))
	at = at.Add(3 * time.Minute)
	if ran, status := b.run(at), b.desk.Status(); strings.Contains(ran, startedRun) || status.Problem != "" ||
		status.ACME.Ready != "Port 80 is disabled on the Web Server page. HTTP-01 validation requires it." {
		t.Errorf("HTTP-01 with port 80 closed: %q, %q, problem %q", ran, status.ACME.Ready, status.Problem)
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

// A client whose help lists no providers is not taken to know none: the
// provider's code counts as typed. A client that cannot be asked for a
// provider's variables is asked again by the next run, since no credentials
// can be entered without them; one that answered is not asked a second time.
func TestACMEClientIsAskedForAProvidersVariablesUntilItAnswers(t *testing.T) {
	t.Parallel()
	p := Paths{ACME: t.TempDir(), Lego: "/usr/bin/lego"}
	asked, fails := 0, true
	tools := toolset{Run: func(_ context.Context, name string, args ...string) (string, error) {
		asked++
		if got := strings.Join(append([]string{name}, args...), " "); got != "/usr/bin/lego dnshelp --code cloudflare" {
			t.Errorf("the client was run as %q", got)
		}
		if fails {
			return "level=ERROR msg=\"unknown\"\n", errors.New("exit status 1")
		}
		return legoSays["cloudflare"], nil
	}}
	k := &acmeKept{}
	k.Client = "lego 5.5.2"
	request := system.Request{ACME: system.ACME{Name: acmeName, Provider: "cloudflare"}}
	for range 2 {
		if problem := k.list(t.Context(), p, tools, "cloudflare"); problem != "Failed to list the variables of the DNS provider cloudflare: level=ERROR msg=\"unknown\"." {
			t.Errorf("a client that cannot be asked: %q", problem)
		}
	}
	if asked != 2 || k.Listed != "" || k.Variables != nil {
		t.Errorf("a client that failed twice was asked %d times and left the list %+v for %q; want 2 and none", asked, k.Variables, k.Listed)
	}
	fails = false
	for range 2 {
		if problem := k.list(t.Context(), p, tools, "cloudflare"); problem != "" {
			t.Errorf("a client that answers: %q", problem)
		}
	}
	if asked != 3 || k.Listed != "cloudflare" || len(k.Variables) != 13 {
		t.Errorf("a client that answered was asked %d times in all and left %d variables for %q; want 3, 13 and cloudflare", asked, len(k.Variables), k.Listed)
	}
	// Another method has no provider to ask about, and keeps the list.
	if problem := k.list(t.Context(), p, tools, ""); problem != "" || asked != 3 || k.Listed != "cloudflare" {
		t.Errorf("without a provider the client was asked %d times, with the problem %q", asked, problem)
	}
	if ready := k.ready(p, request); !strings.HasPrefix(ready, "Not configured. Enter the credentials of the DNS provider cloudflare ") {
		t.Errorf("a provider without credentials: %q", ready)
	}
	// A provider for which the client lists nothing has no field on the page.
	k.Variables = nil
	if ready := k.ready(p, request); ready != "lego 5.5.2 lists no variables for the DNS provider cloudflare, so its credentials cannot be entered." {
		t.Errorf("a provider without variables: %q", ready)
	}
	if err := os.WriteFile(filepath.Join(p.ACME, "cloudflare"+providerFile), []byte("CF_DNS_API_TOKEN=\"token\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if ready := k.ready(p, request); ready != "" {
		t.Errorf("a provider with its file: %q, want it ready", ready)
	}
}

// What lego's help says is read for the providers' codes and a provider's
// variables; anything else reads as nothing. The page gets no provider that
// needs a terminal or runs a program, and no variable that names a file or
// that the ACME client's run refuses.
func TestLegoHelpIsRead(t *testing.T) {
	t.Parallel()
	codes := providers(legoHelp(nil))
	if len(codes) != listed() || len(codes) < 200 || codes[0] != "abion" || codes[len(codes)-1] != "zonomi" ||
		slices.Contains(codes, "manual") || slices.Contains(codes, "exec") || !slices.Contains(codes, "dnsupdate") {
		t.Errorf("the providers: %q", codes)
	}
	for _, text := range []string{"", "a, b, c\n", "error: unknown command\n"} {
		if codes := providers(text); codes != nil {
			t.Errorf("%q gave providers %q", text, codes)
		}
	}
	names := func(listed []system.Variable, optional bool) string {
		var names []string
		for _, v := range listed {
			if v.Optional == optional {
				names = append(names, v.Name)
			}
		}
		return strings.Join(names, " ")
	}
	for code, want := range map[string][2]string{
		"dnsupdate": {"DNSUPDATE_NAMESERVER", "DNSUPDATE_DNS_TIMEOUT DNSUPDATE_POLLING_INTERVAL DNSUPDATE_PROPAGATION_TIMEOUT DNSUPDATE_SEQUENCE_INTERVAL " +
			"DNSUPDATE_TSIG_ALGORITHM DNSUPDATE_TSIG_GSS_PASSWORD DNSUPDATE_TSIG_GSS_REALM DNSUPDATE_TSIG_GSS_USERNAME DNSUPDATE_TSIG_KEY DNSUPDATE_TSIG_SECRET " +
			"DNSUPDATE_TTL DNSUPDATE_ZONES"},
		"cloudflare": {"CF_API_EMAIL CF_API_KEY CF_DNS_API_TOKEN CF_ZONE_API_TOKEN CLOUDFLARE_API_KEY CLOUDFLARE_DNS_API_TOKEN CLOUDFLARE_EMAIL CLOUDFLARE_ZONE_API_TOKEN",
			"CLOUDFLARE_BASE_URL CLOUDFLARE_HTTP_TIMEOUT CLOUDFLARE_POLLING_INTERVAL CLOUDFLARE_PROPAGATION_TIMEOUT CLOUDFLARE_TTL"},
		"route53": {"AWS_ACCESS_KEY_ID AWS_ASSUME_ROLE_ARN AWS_EXTERNAL_ID AWS_HOSTED_ZONE_ID AWS_PROFILE AWS_REGION AWS_SDK_LOAD_CONFIG AWS_SECRET_ACCESS_KEY " +
			"AWS_WAIT_FOR_RECORD_SETS_CHANGED", "AWS_MAX_RETRIES AWS_POLLING_INTERVAL AWS_PRIVATE_ZONE AWS_PROPAGATION_TIMEOUT AWS_TTL"},
		// A line of its credentials names no variable.
		"gcloud": {"GCE_PROJECT GCE_SERVICE_ACCOUNT", "GCE_ACCESS_TOKEN GCE_ALLOW_PRIVATE_ZONE GCE_IMPERSONATE_SERVICE_ACCOUNT GCE_POLLING_INTERVAL " +
			"GCE_PROPAGATION_TIMEOUT GCE_TTL GCE_ZONE_ID"},
		"exec": {"", ""},
	} {
		listed := variables(legoHelp([]string{"--code", code}))
		if names(listed, false) != want[0] || names(listed, true) != want[1] {
			t.Errorf("the variables of %s: %q and, optional, %q; want %q and %q", code, names(listed, false), names(listed, true), want[0], want[1])
		}
	}
	// A description is the client's, whole up to 200 characters.
	listed := variables(legoHelp([]string{"--code", "dnsupdate"}))
	if about := listed[0].About; about != `Network address in the form "host" or "host:port"` {
		t.Errorf("the description of %s: %q", listed[0].Name, about)
	}
	if about := listed[5].About; listed[5].Name != "DNSUPDATE_TSIG_ALGORITHM" || len(about) != aboutLength ||
		!strings.Contains(legoSays["dnsupdate"], `"DNSUPDATE_TSIG_ALGORITHM":        `+about) || strings.Contains(legoSays["dnsupdate"], about+"\n") {
		t.Errorf("the description of %s is %d characters long: %q", listed[5].Name, len(about), about)
	}
	if cut := variables("Credentials:\n  - \"A_KEY\":  " + strings.Repeat("é", aboutLength+1) + "\n"); len(cut) != 1 || cut[0].About != strings.Repeat("é", aboutLength) {
		t.Errorf("a description of %d letters with an accent: %+v, want it cut to %d of them", aboutLength+1, cut, aboutLength)
	}
	for text, want := range map[string]string{
		"Credentials:\n\nAdditional Configuration:\n  - \"A_WAIT\":\tA wait\n":                                " | A_WAIT",
		"Credentials:\n\n  - \"A_KEY\":\tA key\n\nAdditional Configuration:\n  - \"A_WAIT\":\tA wait\n":       "A_KEY | A_WAIT",
		"  - \"A_KEY\":  Before any section\nCredentials:\n  - \"B_KEY\":  A key\n":                           "B_KEY | ",
		"Credentials:\n  - \"A_KEY\":  A key\nMore information: see\n  - \"B_KEY\":  After the section\n":     "A_KEY | ",
		"Credentials:\n  - \"A_KEY\":  A key\n  - \"A_KEY\":  Again\n  - \"A_STORAGE_PATH\":  A file\n":       "A_KEY | ",
		"Credentials:\n  - \"PATH\":  x\n  - \"HOME\":  x\n  - \"LD_PRELOAD\":  x\n  - \"LEGO_SERVER\":  x\n": " | ",
		"Credentials:\n  - \"a_key\":  x\n  - \"A KEY\":  x\n  - \"" + strings.Repeat("A", 65) + "\":  x\n":   " | ",
	} {
		listed := variables(text)
		if got := names(listed, false) + " | " + names(listed, true); got != want {
			t.Errorf("%q: the variables %q, want %q", text, got, want)
		}
	}
}

// What an Administrator entered reaches the ACME client as the provider's
// file, readable by its group alone, written again only when a value
// changed, and removed when no order uses it: with another method, and when
// Let's Encrypt is turned off. No other provider's file stays beside it.
func TestEnteredCredentialsAreHandedToTheACMEClient(t *testing.T) {
	t.Parallel()
	b, _ := acmeBox(t)
	env := filepath.Join(b.paths.ACME, updateEnv)
	handed := func() os.FileInfo {
		t.Helper()
		info, err := os.Lstat(env)
		if err != nil || info.Mode() != 0o640 {
			t.Fatalf("the provider's file: %v, %v; want a file of mode 0640", info, err)
		}
		return info
	}
	b.acme(system.ACME{Name: acmeName})
	if ran := b.run(noon); !strings.Contains(ran, "chown root:"+b.paths.ACMEUser+" "+env) || b.read(env) != updateLines {
		t.Fatalf("the first run ran %q and wrote %q, want the file given to the ACME user's group with %q", ran, b.read(env), updateLines)
	}
	first := handed()
	if ran := b.run(noon.Add(time.Minute)); ran != "" || !os.SameFile(first, handed()) {
		t.Errorf("a minute later, with nothing entered since, the run ran %q, or wrote the file again", ran)
	}
	// What root left in the folder goes, but for its own files.
	b.secret("cloudflare"+providerFile, "CF_DNS_API_TOKEN=token\n")
	b.secret(updateEnv+".new", "DNSUPDATE_TSIG_SECRET=half\n")
	b.secret(bindingFile, "KID=kid\nHMAC=aG1hYw\n")
	b.enter(system.DefaultProvider, map[string]string{"DNSUPDATE_NAMESERVER": "192.0.2.54"})
	ran := b.run(noon.Add(2 * time.Minute))
	if want := strings.Replace(updateLines, "192.0.2.53", "192.0.2.54", 1); b.read(env) != want || os.SameFile(first, handed()) ||
		!strings.Contains(ran, "chown root:"+b.paths.ACMEUser+" "+env) {
		t.Errorf("after a value changed the run ran %q and the file holds %q, want %q in a new file given to the group", ran, b.read(env), want)
	}
	left, err := os.ReadDir(b.paths.ACME)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range left {
		names = append(names, entry.Name())
	}
	if want := []string{acmeConf, updateEnv, bindingFile, "roots.pem"}; !slices.Equal(names, want) {
		t.Errorf("root's folder holds %q, want %q", names, want)
	}
	gone := func(what string) {
		t.Helper()
		if _, err := os.Lstat(env); err == nil {
			t.Errorf("%s, the provider's file is still there", what)
		}
		if _, err := os.Lstat(filepath.Join(b.paths.ACME, bindingFile)); err != nil {
			t.Errorf("%s, the account binding is gone: %v", what, err)
		}
	}
	b.acme(system.ACME{Name: acmeName, Method: system.MethodHTTP})
	b.run(noon.Add(3 * time.Minute))
	gone("with HTTP-01")
	b.acme(system.ACME{Name: acmeName})
	b.run(noon.Add(4 * time.Minute))
	handed()
	// Without the request the service's file stays, and no order uses it.
	if err := os.Remove(filepath.Join(b.paths.Data, system.Folder, system.RequestFile)); err != nil {
		t.Fatal(err)
	}
	b.run(noon.Add(5 * time.Minute))
	gone("turned off")
	if b.desk.Credentials().Provider != system.DefaultProvider {
		t.Error("the root job removed the service's own file")
	}
	// Turned off on the page, the service keeps none either.
	b.acme(system.ACME{Name: acmeName})
	b.run(noon.Add(6 * time.Minute))
	handed()
	b.acme(system.ACME{})
	b.run(noon.Add(7 * time.Minute))
	gone("turned off on the page")
	if kept := b.desk.Credentials(); kept.Provider != "" || len(kept.Values) != 0 {
		t.Errorf("turned off on the page, the service still keeps credentials of %q", kept.Provider)
	}
}

// The service wrote its credentials file, so the root job trusts none of it:
// what the page's own check would refuse is refused again, with the variable
// and the reason and never a value, and what cannot be a file of the
// service's is not read. Nothing of it reaches the ACME client, whose file is
// removed, and nothing is ordered.
func TestCredentialsTheRootJobRefuses(t *testing.T) {
	t.Parallel()
	b, _ := acmeBox(t)
	b.acme(system.ACME{Name: acmeName})
	_ = b.desk.TestACME()
	env := filepath.Join(b.paths.ACME, updateEnv)
	file := filepath.Join(b.paths.Data, system.Folder, system.CredentialsFile)
	good := b.read(file)
	outside := filepath.Join(t.TempDir(), "elsewhere.json")
	b.write(outside, good)
	const value = "k3y-of-the-provider"
	stored := func(values string) func() {
		return func() { b.write(file, `{"provider": "dnsupdate", "values": {`+values+`}}`) }
	}
	const missing = "Not configured. Enter the credentials of the DNS provider dnsupdate on the TLS Certificate page."
	at := noon
	for _, c := range []struct {
		what  string
		write func()
		want  string
	}{
		{"a variable of another provider", stored(`"DNSUPDATE_NAMESERVER": "192.0.2.53", "CF_API_KEY": "` + value + `"`),
			"Failed to use the saved credentials: CF_API_KEY is not a variable of the DNS provider dnsupdate."},
		{"a variable that names a file", stored(`"DNSUPDATE_TSIG_FILE": "/var/lib/visitor/` + value + `"`),
			"Failed to use the saved credentials: Unknown variable of the DNS provider dnsupdate."},
		{"a variable that changes what runs", stored(`"LD_PRELOAD": "/var/lib/visitor/` + value + `"`),
			"Failed to use the saved credentials: Unknown variable of the DNS provider dnsupdate."},
		{"a second line in a value", stored(`"DNSUPDATE_NAMESERVER": "192.0.2.53\nLD_PRELOAD=` + value + `"`),
			"Failed to use the saved credentials: DNSUPDATE_NAMESERVER must be a single line without tabs or other control characters."},
		{"an empty value", stored(`"DNSUPDATE_NAMESERVER": ""`), "Failed to use the saved credentials: DNSUPDATE_NAMESERVER must not be empty."},
		{"a value over the limit", stored(`"DNSUPDATE_TSIG_SECRET": "` + strings.Repeat("x", system.MaxValue+1) + `"`),
			"Failed to use the saved credentials: DNSUPDATE_TSIG_SECRET must be at most 4,096 bytes."},
		{"a space after a value", stored(`"DNSUPDATE_TSIG_SECRET": "` + value + ` "`),
			"Failed to use the saved credentials: DNSUPDATE_TSIG_SECRET must not begin or end with a space."},
		{"a file that is not JSON", func() { b.write(file, `{"provider": "dnsupdate", "values": {"DNSUPDATE_TSIG_SECRET": "`+value) },
			"Failed to use the saved credentials: the file is not valid."},
		{"a file over the size limit", func() { b.write(file, good+strings.Repeat(" ", system.MaxFile+1-len(good))) },
			"Failed to use the saved credentials: the file exceeds the maximum size of 1 MB."},
		{"a link out of the service's folder", func() {
			if err := os.Symlink(outside, file); err != nil {
				t.Fatal(err)
			}
		}, "Failed to use the saved credentials: "},
		{"a named pipe", func() {
			if err := syscall.Mkfifo(file, 0o600); err != nil {
				t.Fatal(err)
			}
		}, "Failed to use the saved credentials: it is not a regular file."},
		// Left from the provider chosen before: no fault, and of no use.
		{"the credentials of another provider", func() { b.write(file, `{"provider": "cloudflare", "values": {"CF_API_KEY": "`+value+`"}}`) }, missing},
		{"no value at all", stored(""), missing},
	} {
		// Every case begins with the file that the ACME client was handed.
		_ = os.Remove(file)
		b.write(file, good)
		at = at.Add(3 * time.Minute)
		if b.run(at); b.read(env) != updateLines {
			t.Fatalf("%s: before it, the provider's file holds %q", c.what, b.read(env))
		}
		_ = os.Remove(file)
		c.write()
		at = at.Add(3 * time.Minute)
		ran := b.run(at)
		ready := b.desk.Status().ACME.Ready
		if _, err := os.Lstat(env); err == nil || strings.Contains(ran, startedRun) || !strings.HasPrefix(ready, c.want) || len(ready) > 200 {
			t.Errorf("%s: the run ran %q and reports %q, the provider's file still there: %v; want %q, no run and no file", c.what, ran, ready, err == nil, c.want)
		}
		for _, text := range []string{ready, b.read(filepath.Join(b.paths.Answers, system.StatusFile)), b.read(filepath.Join(b.paths.Web, stateFile))} {
			if strings.Contains(text, value) || strings.Contains(text, "xxxx") {
				t.Errorf("%s: a value is in what the root job reports or keeps: %q", c.what, text)
			}
		}
	}
	if b.read(outside) != good {
		t.Error("the file that the link led to was changed")
	}
	// A file of exactly the largest size is read.
	_ = os.Remove(file)
	b.write(file, good+strings.Repeat(" ", system.MaxFile-len(good)))
	if b.run(at.Add(3 * time.Minute)); b.read(env) != updateLines || b.desk.Status().ACME.Ready != "" {
		t.Errorf("a file of the largest size: the provider's file holds %q and the run reports %q, want what was entered and no problem", b.read(env), b.desk.Status().ACME.Ready)
	}
}

// A provider's file that cannot be removed or written is reported, and
// nothing is ordered with what is left.
func TestCredentialFileThatCannotBeChangedIsReported(t *testing.T) {
	t.Parallel()
	b, _ := acmeBox(t)
	var k acmeKept
	k.Variables = variables(legoSays[system.DefaultProvider])
	data, err := os.OpenRoot(b.paths.Data)
	if err != nil {
		t.Fatal(err)
	}
	defer data.Close()
	// A folder that is not empty can be neither removed nor replaced.
	b.write(filepath.Join(b.paths.ACME, "cloudflare"+providerFile, "inside"), "x")
	if problem := k.provision(data, b.paths, system.DefaultProvider); !strings.HasPrefix(problem, "Failed to remove the credential file cloudflare.env: ") ||
		b.read(filepath.Join(b.paths.ACME, updateEnv)) != updateLines {
		t.Errorf("another provider's file that cannot be removed: %q, and the provider's own holds %q", problem, b.read(filepath.Join(b.paths.ACME, updateEnv)))
	}
	if err := os.RemoveAll(filepath.Join(b.paths.ACME, "cloudflare"+providerFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(b.paths.ACME, updateEnv)); err != nil {
		t.Fatal(err)
	}
	b.write(filepath.Join(b.paths.ACME, updateEnv, "inside"), "x")
	if problem := k.provision(data, b.paths, system.DefaultProvider); !strings.HasPrefix(problem, "Failed to write the credential file dnsupdate.env: ") {
		t.Errorf("the provider's file that cannot be written: %q", problem)
	}
	if problem := k.provision(data, b.paths, ""); !strings.HasPrefix(problem, "Failed to remove the credential file dnsupdate.env: ") {
		t.Errorf("the provider's file that cannot be removed: %q", problem)
	}
}

// A request file that was removed starts its count again, and a test asked
// for in the new count runs although its serial is below the last one. The
// test of the earlier count is kept, and still counts for an order, but does
// not answer the one asked for now: the page takes a test whose serial has
// reached the request's as the one that reported.
func TestACMECountStartsAgain(t *testing.T) {
	t.Parallel()
	b, _ := acmeBox(t)
	b.acme(system.ACME{Name: acmeName})
	for range 3 {
		_ = b.desk.TestACME()
	}
	b.run(noon)
	earlier := b.job().Serial
	b.finish(acme.Result{At: noon, Serial: earlier, Name: acmeName, Mode: acme.ModeTest}, nil, nil)
	b.run(noon.Add(time.Minute))
	if tested := b.desk.Status().ACME.Tested; tested == nil || tested.Serial != earlier || earlier != b.desk.Request().ACME.Test {
		t.Fatalf("the test of the first count is reported as %+v, want the serial %d that asked for it", tested, earlier)
	}
	if err := os.Remove(filepath.Join(b.paths.Data, system.Folder, system.RequestFile)); err != nil {
		t.Fatal(err)
	}
	b.run(noon.Add(2 * time.Minute))
	b.acme(system.ACME{Name: acmeName})
	_ = b.desk.TestACME()
	asked := b.desk.Request().ACME.Test
	if asked == 0 || asked > earlier {
		t.Fatalf("the new count asks for its test at %d, want a serial up to the earlier count's %d", asked, earlier)
	}
	if tested := b.desk.Status().ACME.Tested; tested == nil || tested.Serial >= asked || !tested.Passed(b.desk.Request().ACME) {
		t.Errorf("after the count started again the kept test is %+v; want it kept as passed, under a serial below %d, the test now asked for", tested, asked)
	}
	if ran := b.run(noon.Add(3 * time.Minute)); !strings.Contains(ran, startedRun) {
		t.Errorf("a test of the new count ran %q", ran)
	}
	b.finish(acme.Result{At: noon.Add(4 * time.Minute), Serial: b.job().Serial, Name: acmeName, Mode: acme.ModeTest}, nil, nil)
	b.run(noon.Add(5 * time.Minute))
	if tested := b.desk.Status().ACME.Tested; tested == nil || tested.Serial != asked {
		t.Errorf("the test of the new count is reported as %+v, want the serial %d that asked for it", tested, asked)
	}
}

// A copied data directory is no new count. The test that its request names
// ran where it came from and is started by no run here, so the test that
// this container keeps stays the last report, under its serial: forgotten,
// the page would wait for a test that never comes.
func TestACMEKeepsItsTestOverACopiedRequest(t *testing.T) {
	t.Parallel()
	b, _ := acmeBox(t)
	b.acme(system.ACME{Name: acmeName})
	for range 3 {
		_ = b.desk.TestACME()
	}
	b.run(noon)
	kept := b.job().Serial
	b.finish(acme.Result{At: noon, Serial: kept, Name: acmeName, Mode: acme.ModeTest}, nil, nil)
	b.run(noon.Add(time.Minute))
	old := newBox(t)
	if err := errors.Join(old.desk.SaveACME(system.ACME{Name: acmeName}), old.desk.TestACME()); err != nil {
		t.Fatal(err)
	}
	folder := filepath.Join(b.paths.Data, system.Folder)
	if err := os.RemoveAll(folder); err != nil {
		t.Fatal(err)
	}
	b.write(filepath.Join(folder, system.RequestFile), old.read(filepath.Join(old.paths.Data, system.Folder, system.RequestFile)))
	ran := b.run(noon.Add(2 * time.Minute))
	copied := b.desk.Request()
	if tested := b.desk.Status().ACME.Tested; strings.Contains(ran, startedRun) || copied.ACME.Test == 0 || copied.Serial >= kept || tested == nil || tested.Serial != kept {
		t.Errorf("over a copied request %d, which names a test at %d, the run ran %q and reports the kept test as %+v; want no test started and the kept test under its serial %d",
			copied.Serial, copied.ACME.Test, ran, tested, kept)
	}
}

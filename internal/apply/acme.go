package apply

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/agentoranger/belvedere/internal/acme"
	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/system"
)

// The ACME client's package and the CA's two directories.
const (
	acmePackage = "lego"
	// legoMajor is the major version of lego whose command line this
	// release uses.
	legoMajor  = "5."
	production = "https://acme-v02.api.letsencrypt.org/directory"
	staging    = "https://acme-staging-v02.api.letsencrypt.org/directory"
	// dnsConf and tsigKey are the files root provisions in Paths.ACME.
	dnsConf = "dns.conf"
	tsigKey = "tsig.key"
	// renewDelay is how long a renewal an Administrator asks for waits after
	// the last run started, so that a button pressed in a loop cannot order
	// in a loop.
	renewDelay = 10 * time.Minute
	// lost is how long a run that was started may go without holding its
	// lock or reporting before it counts as failed.
	lost = 2 * time.Minute
	// retryInstall is how long a certificate that could not be installed
	// waits before it is tried again.
	retryInstall = time.Hour
)

// acmeKept is what the root job keeps between runs about certificates from
// Let's Encrypt: the report for the page and its own bookkeeping.
type acmeKept struct {
	system.ACMEState
	// Test and Renew are the serials of the last test and renewal asked for
	// that were handled.
	Test  int64 `json:"test_serial,omitempty"`
	Renew int64 `json:"renew_serial,omitempty"`
	// Package marks a client this job installed, and Program the size and
	// time of the program whose version Client holds.
	Package bool   `json:"package,omitempty"`
	Program string `json:"program,omitempty"`
	// Waiting is the mode of a run that was started and has not reported,
	// and Started when; Collected is the time of the last result taken.
	Waiting   string    `json:"waiting,omitempty"`
	Started   time.Time `json:"started,omitzero"`
	Collected time.Time `json:"collected,omitzero"`
	// Backoff is the wait after the last failed order.
	Backoff time.Duration `json:"backoff,omitempty"`
	// Handled is the digest of the last certificate from the client that
	// was installed or refused, and Refused when it was refused.
	Handled string    `json:"handled,omitempty"`
	Refused time.Time `json:"refused,omitzero"`
}

// acmeConfig is root's configuration of the DNS-01 challenge, from dns.conf.
// Only NAMESERVER and ZONE are required; the others name a CA other than
// Let's Encrypt, such as a private one or the lab's.
type acmeConfig struct {
	Nameserver, Zone string
	Resolvers        []string
	// Directory and Staging are the ACME directories of the two modes.
	Directory, Staging string
	// Trust is a PEM file of the authorities that the directory's TLS
	// certificate chains to, and Roots one of those that an issued chain
	// must chain to; without them, the system's are used.
	Trust, Roots string
	// Issuer is the CA's domain in CAA records, or empty for another CA
	// unless dns.conf names one.
	Issuer string
}

var settingsACME = []string{"NAMESERVER", "ZONE", "RESOLVERS", "DIRECTORY", "STAGING", "TRUST", "ROOTS", "CAA"}

// readACMEConfig reads dns.conf and checks the TSIG key file beside it. It
// returns why they cannot be used, worded for the TLS Certificate page.
func readACMEConfig(p Paths) (acmeConfig, string) {
	c := acmeConfig{Directory: production, Staging: staging, Issuer: system.Issuer}
	file, err := os.Open(filepath.Join(p.ACME, dnsConf))
	if errors.Is(err, os.ErrNotExist) {
		return c, "Not configured. As root, write " + filepath.Join(p.ACME, dnsConf) + " and " + tsigKey +
			" beside it, as the operator's guide describes under \"Certificates from Let's Encrypt\"."
	}
	if err != nil {
		return c, "Failed to read " + dnsConf + ": " + reason(err)
	}
	defer file.Close()
	values := map[string]string{}
	lines := bufio.NewScanner(io.LimitReader(file, 16<<10))
	for lines.Scan() {
		line := strings.TrimSpace(lines.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, _ := strings.Cut(line, "=")
		if !slices.Contains(settingsACME, key) {
			return c, "The file " + dnsConf + " has a line that is none of its settings: " + key + "."
		}
		values[key] = strings.Trim(strings.TrimSpace(value), `"`)
	}
	c.Nameserver, c.Zone = values["NAMESERVER"], strings.TrimSuffix(strings.ToLower(values["ZONE"]), ".")
	c.Resolvers = strings.Fields(values["RESOLVERS"])
	if c.Nameserver == "" || c.Zone == "" {
		return c, "The file " + dnsConf + " must set NAMESERVER and ZONE."
	}
	if v := values["DIRECTORY"]; v != "" {
		c.Directory, c.Staging, c.Issuer = v, v, values["CAA"]
	}
	if v := values["STAGING"]; v != "" {
		c.Staging = v
	}
	for _, u := range []string{c.Directory, c.Staging} {
		if !strings.HasPrefix(u, "https://") || strings.ContainsAny(u, " \"'") {
			return c, "An ACME directory in " + dnsConf + " is not an https:// address."
		}
	}
	for key, path := range map[string]*string{"TRUST": &c.Trust, "ROOTS": &c.Roots} {
		if v := values[key]; v != "" {
			// Only a file beside dns.conf, which only root can write.
			if v != filepath.Base(v) || v == "." || v == ".." {
				return c, "The file " + dnsConf + " must name " + key + " as a file beside it."
			}
			*path = filepath.Join(p.ACME, v)
		}
	}
	info, err := os.Lstat(filepath.Join(p.ACME, tsigKey))
	if err != nil || !info.Mode().IsRegular() {
		return c, "The TSIG key file " + tsigKey + " is missing."
	}
	if info.Mode().Perm()&0o007 != 0 {
		return c, "Every user can read the TSIG key file " + tsigKey + ". Make it readable by root only (chmod 600)."
	}
	return c, ""
}

// acme is the step of certificates from Let's Encrypt. It collects what a
// finished run found, installs a certificate that an order left and that is
// not installed yet, and starts a test or an order when one is due. It never
// waits for the CA or the DNS: the run does, detached, as its own user.
func (st *state) acme(ctx context.Context, p Paths, tools toolset, request system.Request, unread bool, now time.Time) {
	if unread {
		return
	}
	a, k := request.ACME, &st.ACME
	// A request file that was removed starts its count again, as updateRun
	// says, and the serials of the earlier count are forgotten.
	if k.Test > request.Serial || k.Renew > request.Serial {
		k.Test, k.Renew = 0, 0
	}
	c, why := readACMEConfig(p)
	k.Ready, k.Zone, k.Nameserver = why, c.Zone, c.Nameserver
	if a.Name == "" {
		// Turned off: the client goes, and the certificate in force stays
		// until another replaces it.
		k.Running = running(p)
		if k.Package && !k.Running {
			if _, err := tools.Run(ctx, "apk", "del", "--quiet", acmePackage); err == nil {
				k.Package, k.Client, k.Program = false, "", ""
			}
		}
		k.Handled, k.Next, k.Waiting = "", time.Time{}, ""
		return
	}
	if why != "" {
		return
	}
	if problem := k.client(ctx, p, tools); problem != "" {
		k.Ready = problem
		return
	}
	home, err := os.OpenRoot(p.ACMEHome)
	if err != nil {
		k.Ready = "Failed to open " + p.ACMEHome + ": " + reason(err)
		return
	}
	defer home.Close()
	k.Running = acme.Running(home)
	k.collect(home, now)
	if !a.On {
		// A certificate the client holds is installed again when it is
		// turned on again.
		k.Handled = ""
	} else if k.Tested.Passed(a) {
		st.install(ctx, p, tools, home, request, c, now)
	}
	if k.Running {
		return
	}
	if k.Waiting != "" {
		if now.Sub(k.Started) < lost {
			return
		}
		k.ended(k.Waiting, system.ACMERun{At: now, Serial: request.Serial, Name: a.Name, Key: a.Key,
			Problem: "The ACME client ended without reporting a result."}, time.Time{})
		k.Waiting = ""
	}
	mode := ""
	switch {
	case a.Test > k.Test:
		mode, k.Test = acme.ModeTest, a.Test
	case !a.On || !k.Tested.Passed(a) || st.Pending != nil:
	case a.Renew > k.Renew:
		if now.Sub(k.Started) >= renewDelay {
			mode, k.Renew = acme.ModeOrder, a.Renew
		}
	case !a.Paused && !now.Before(k.Next):
		mode = acme.ModeOrder
	}
	if mode != "" {
		k.start(p, tools, mode, request, c, now)
	}
}

// running reports whether a run holds its lock, for a home that may be gone.
func running(p Paths) bool {
	home, err := os.OpenRoot(p.ACMEHome)
	if err != nil {
		return false
	}
	defer home.Close()
	return acme.Running(home)
}

// client makes sure that the ACME user and its home exist, that the TSIG
// key is readable by that user and nobody else, and that the client is
// installed in a version this release knows. Each is done only when it is
// missing, and the client's version is asked again only when its program
// changed, so a minute in which all is in place runs no program.
func (k *acmeKept) client(ctx context.Context, p Paths, tools toolset) string {
	if _, err := os.Stat(p.ACMEHome); err != nil {
		if _, err := tools.Run(ctx, "id", "-u", p.ACMEUser); err != nil {
			if _, err := tools.Run(ctx, "addgroup", "-S", p.ACMEUser); err != nil {
				return "Failed to create the group " + p.ACMEUser + ": " + reason(err)
			}
			if _, err := tools.Run(ctx, "adduser", "-S", "-D", "-H", "-G", p.ACMEUser, "-h", p.ACMEHome, "-s", "/sbin/nologin", p.ACMEUser); err != nil {
				return "Failed to create the user " + p.ACMEUser + ": " + reason(err)
			}
		}
		if err := os.MkdirAll(p.ACMEHome, 0o700); err != nil {
			return "Failed to create " + p.ACMEHome + ": " + reason(err)
		}
		if _, err := tools.Run(ctx, "chown", p.ACMEUser+":"+p.ACMEUser, p.ACMEHome); err != nil {
			return "Failed to give " + p.ACMEHome + " to " + p.ACMEUser + ": " + reason(err)
		}
	}
	// The operator leaves the key readable by root only, and it becomes the
	// ACME user's to read once that user exists.
	group, _ := user.LookupGroup(p.ACMEUser)
	if info, err := os.Stat(filepath.Join(p.ACME, tsigKey)); err == nil &&
		(info.Mode().Perm() != 0o640 || group == nil || fmt.Sprint(info.Sys().(*syscall.Stat_t).Gid) != group.Gid) {
		if _, err := tools.Run(ctx, "chown", "root:"+p.ACMEUser, filepath.Join(p.ACME, tsigKey)); err != nil {
			return "Failed to give the TSIG key file to the group " + p.ACMEUser + ": " + reason(err)
		}
		if err := os.Chmod(filepath.Join(p.ACME, tsigKey), 0o640); err != nil {
			return "Failed to make the TSIG key file readable by " + p.ACMEUser + ": " + reason(err)
		}
	}
	stamp := stampOf(p.Lego)
	if stamp != "" && stamp == k.Program && k.Client != "" {
		return ""
	}
	if stamp == "" {
		if out, err := tools.Run(ctx, "apk", "add", "--quiet", acmePackage); err != nil {
			return "Failed to install the ACME client: " + lastLine(out)
		}
		k.Package, stamp = true, stampOf(p.Lego)
	}
	out, err := tools.Run(ctx, p.Lego, "--version")
	k.Client, k.Program = "", ""
	for _, field := range strings.Fields(out) {
		if version := strings.TrimPrefix(field, "v"); strings.HasPrefix(version, legoMajor) && err == nil {
			k.Client, k.Program = "lego "+version, stamp
		}
	}
	if k.Client == "" {
		return "The installed ACME client is not lego " + legoMajor + "x, whose command line this release uses."
	}
	return ""
}

// stampOf returns a program's size and modification time, or nothing if it
// is missing.
func stampOf(path string) string {
	info, err := os.Stat(path)
	if err != nil {
		return ""
	}
	return fmt.Sprint(info.Size(), " ", info.ModTime().UnixNano())
}

// start writes the job and starts the run as the ACME user.
func (k *acmeKept) start(p Paths, tools toolset, mode string, request system.Request, c acmeConfig, now time.Time) {
	a := request.ACME
	job := acme.Job{Mode: mode, Serial: request.Serial, Name: a.Name, Contact: a.Contact, Terms: a.Terms, Key: a.Key,
		Directory: c.Directory, Trust: c.Trust, Nameserver: c.Nameserver, Zone: c.Zone, TSIG: filepath.Join(p.ACME, tsigKey),
		Resolvers: c.Resolvers, Issuer: c.Issuer}
	if mode == acme.ModeTest {
		job.Directory = c.Staging
	}
	text, err := json.MarshalIndent(job, "", "\t")
	if err == nil {
		err = put(filepath.Join(p.Web, filepath.Base(acme.JobFile)), append(text, '\n'), 0o640, p.ACMEUser)
	}
	if err == nil {
		err = tools.Start("su", "-s", "/bin/sh", p.ACMEUser, "-c", "exec "+p.Binary+" acme")
	}
	if err != nil {
		k.ended(mode, system.ACMERun{At: now, Serial: request.Serial, Name: a.Name, Key: a.Key,
			Problem: "Failed to start the ACME client: " + reason(err)}, time.Time{})
		return
	}
	k.Waiting, k.Started, k.Running = mode, now, true
	if mode == acme.ModeOrder {
		// Until the run reports, the next order waits as after a success.
		k.Next = now.Add(day())
	}
}

// day is how long the next scheduled order waits after one that worked: a
// day and up to an hour more, so that kiosks do not reach the CA together.
// lego decides in that run whether a renewal is due, from the CA's
// renewal information or, without it, a third of the lifetime.
func day() time.Duration {
	return 24*time.Hour + time.Duration(rand.Int64N(int64(time.Hour)))
}

// collect takes the result of a run that finished since the last look. The
// ACME user wrote it, so it is read as the service's files are: through a
// root, never blocking, limited in size, and trusted no further than a
// report.
func (k *acmeKept) collect(home *os.Root, now time.Time) {
	text, err := readSmall(home, acme.ResultFile)
	var r acme.Result
	if err != nil || json.Unmarshal(text, &r) != nil || !r.At.After(k.Collected) || r.At.After(now.Add(time.Minute)) {
		return
	}
	k.Collected, k.Waiting = r.At, ""
	if system.Agreement(r.Terms) {
		k.Terms = r.Terms
	}
	if r.Mode == acme.ModeTest || r.Mode == acme.ModeOrder {
		k.ended(r.Mode, r.ACMERun, r.RetryAfter)
	}
}

// ended records a run's outcome. A failed order is tried again after an
// hour, then after twice as long each time up to a day, or when the CA
// said, whichever is later.
func (k *acmeKept) ended(mode string, run system.ACMERun, retry time.Time) {
	if mode == acme.ModeTest {
		k.Tested = &run
		return
	}
	k.Ordered = &run
	if run.Problem == "" {
		k.Succeeded, k.Failing, k.Backoff = run.At, time.Time{}, 0
		k.Next = run.At.Add(day())
		return
	}
	if k.Failing.IsZero() {
		k.Failing = run.At
	}
	k.Backoff = min(max(2*k.Backoff, time.Hour), 24*time.Hour)
	k.Next = run.At.Add(k.Backoff + time.Duration(rand.Int64N(int64(k.Backoff/10))))
	if retry.After(k.Next) && retry.Before(run.At.Add(7*24*time.Hour)) {
		k.Next = retry
	}
}

// install puts in force the certificate that the last order left, once,
// if it passes every check; one that does not is tried again an hour later,
// before anything is ordered again. It waits while a change waits for a
// browser, and goes through the same path as any other change.
func (st *state) install(ctx context.Context, p Paths, tools toolset, home *os.Root, request system.Request, c acmeConfig, now time.Time) {
	a, k := request.ACME, &st.ACME
	folder := filepath.Join(filepath.Base(acme.Folder("", acme.ModeOrder)), "certificates")
	name := acme.CertName(a.Name, a.Key)
	certificate, err := readSmall(home, filepath.Join(folder, name+".crt"))
	if err != nil || st.Pending != nil {
		return
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(certificate))
	if digest == k.Handled && (k.Refused.IsZero() || now.Sub(k.Refused) < retryInstall) {
		return
	}
	key, err := readSmall(home, filepath.Join(folder, name+".key"))
	if err != nil {
		return
	}
	k.Handled, k.Refused, k.Uninstalled = digest, time.Time{}, ""
	bundle, problem := issued(certificate, key, a, c, now)
	if problem == "" && bundle.Leaf.Equal(first(chainOf(p))) {
		return
	}
	if problem == "" {
		choices := system.Defaults().Web
		if st.Active != nil {
			choices = *st.Active
		}
		problem = st.apply(ctx, p, tools, choices, bundle, true, request.Serial, now)
	}
	if problem != "" {
		k.Refused, k.Uninstalled = now, problem
		return
	}
	k.Installed, k.Certificate = now, certs.Describe(bundle.Leaf, nil).Fingerprint
}

// issued checks a certificate from the client before it is installed: its
// key, its dates and its use (certs.Handed, as for any certificate root
// installs), that it names the hostname and nothing else, that its key is
// the type chosen, that it chains to a trusted root, and that nothing in
// its chain is from a staging environment.
func issued(certificate, key []byte, a system.ACME, c acmeConfig, now time.Time) (*certs.Bundle, string) {
	bundle, _, err := certs.Handed(append(append(slices.Clip(certificate), '\n'), key...), now)
	if err != nil {
		return nil, "The issued certificate is not valid: " + reason(err)
	}
	leaf := bundle.Leaf
	if !slices.Equal(leaf.DNSNames, []string{a.Name}) || len(leaf.IPAddresses) > 0 {
		return nil, "The issued certificate is not for " + a.Name + " alone."
	}
	switch public := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		if a.Key != system.KeyRSA {
			return nil, "The issued certificate's key is not the type chosen."
		}
	case *ecdsa.PublicKey:
		if a.Key == system.KeyRSA || public.Curve.Params().BitSize != 256 {
			return nil, "The issued certificate's key is not the type chosen."
		}
	}
	for _, cert := range append([]*x509.Certificate{leaf}, bundle.Chain...) {
		if issuer := strings.ToUpper(cert.Issuer.String()); strings.Contains(issuer, "STAGING") || strings.Contains(issuer, "FAKE LE") {
			return nil, "The issued certificate is from a staging environment, which browsers do not trust."
		}
	}
	options := x509.VerifyOptions{Intermediates: x509.NewCertPool(), DNSName: a.Name, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	for _, cert := range bundle.Chain {
		options.Intermediates.AddCert(cert)
	}
	if c.Roots != "" {
		text, err := os.ReadFile(c.Roots)
		if err != nil {
			return nil, "Failed to read the file of trusted roots: " + reason(err)
		}
		options.Roots = x509.NewCertPool()
		options.Roots.AppendCertsFromPEM(text)
	}
	if _, err := leaf.Verify(options); err != nil {
		return nil, "The issued certificate does not chain to a trusted root: " + reason(err)
	}
	return bundle, ""
}

// readSmall reads a regular file of the ACME user's as root reads the
// service's files: through a root, never blocking, and limited in size.
func readSmall(home *os.Root, name string) ([]byte, error) {
	file, err := home.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	if info, err := file.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("it is not a regular file")
	}
	text, err := io.ReadAll(io.LimitReader(file, 64<<10+1))
	if err == nil && len(text) > 64<<10 {
		err = errors.New("the file is too large")
	}
	return text, err
}

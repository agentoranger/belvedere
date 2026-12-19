// Package acme is the run that orders a certificate from Let's Encrypt:
// `visitor system acme`, which the root job starts detached as the user
// visitor-acme. It checks the configuration (the hostname, the delegation of
// its challenge name, CAA, the name server, the CA and its subscriber
// agreement, the clock) and then runs the ACME client, lego, which answers
// the DNS-01 challenge through an RFC 2136 update with a TSIG key. It
// installs nothing: the root job takes the certificate from lego's folder,
// checks it again and installs it (internal/apply).
//
// The run reads its job from a file that root writes, and writes what it
// found to another. It holds a lock while it runs, so that the root job
// knows it is running and never starts a second one. Nothing it writes
// holds a credential, a key or a challenge value: lego reads the TSIG key
// from its file itself.
package acme

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/agentoranger/belvedere/internal/atomicfile"
	"github.com/agentoranger/belvedere/internal/dnsq"
	"github.com/agentoranger/belvedere/internal/system"
)

// Home is the ACME user's home: its result, its lock, and lego's folders,
// one for each environment so that a staging account or certificate never
// mixes with a production one. JobFile is in root's folder, which the ACME
// user can read and not write.
const (
	Home       = "/var/lib/visitor-acme"
	JobFile    = "/etc/visitor/web/acme.json"
	ResultFile = "result.json"
	LockFile   = "lock"
)

// CertName is the name lego stores a certificate under, in
// <environment>/certificates/<name>.crt and .key: the hostname, and the key
// type when it is not the default, so that a change of either is a new
// certificate and never a renewal of the old one.
func CertName(name, key string) string {
	if key != "" {
		return name + "-" + key
	}
	return name
}

// The two modes of a run.
const (
	ModeTest  = "test"
	ModeOrder = "order"
)

// Job is what the root job asks of a run.
type Job struct {
	Mode   string `json:"mode"`
	Serial int64  `json:"serial"`
	Name   string `json:"name"`
	// Contact, Terms and Key are the Administrator's choices.
	Contact string `json:"contact,omitempty"`
	Terms   string `json:"terms,omitempty"`
	Key     string `json:"key,omitempty"`
	// Directory is the ACME directory of the run's environment, and Trust a
	// PEM file of the authorities its TLS certificate may chain to, for a
	// CA that is not public.
	Directory string `json:"directory"`
	Trust     string `json:"trust,omitempty"`
	// Nameserver accepts the updates of Zone, the delegated validation
	// zone; TSIG is the key file lego signs them with.
	Nameserver string   `json:"nameserver"`
	Zone       string   `json:"zone"`
	TSIG       string   `json:"tsig"`
	Resolvers  []string `json:"resolvers,omitempty"`
	// Issuer is the CA's domain as CAA records name it, or empty to skip
	// the CAA check for a CA that has none.
	Issuer string `json:"issuer,omitempty"`
}

// Result is what a run found.
type Result struct {
	system.ACMERun
	Mode string `json:"mode"`
	// Terms is the subscriber agreement the CA names, when the run reached
	// the CA.
	Terms string `json:"terms,omitempty"`
	// Issued marks a run after which lego holds a certificate it did not
	// hold before: a new one, or a renewal.
	Issued bool `json:"issued,omitempty"`
	// RetryAfter is when the CA said to try again, after a rate limit.
	RetryAfter time.Time `json:"retry_after,omitzero"`
}

// Folder returns lego's folder for a mode, under home: staging for a
// test, production for an order.
func Folder(home, mode string) string {
	if mode == ModeTest {
		return filepath.Join(home, "staging")
	}
	return filepath.Join(home, "production")
}

// Run reads the job, runs it and writes the result. It returns an error
// only when it could not run at all; what the run found is in the result.
func Run(ctx context.Context) error {
	home, err := os.OpenRoot(Home)
	if err != nil {
		return err
	}
	defer home.Close()
	lock, err := home.OpenFile(LockFile, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := lockFile(lock); err != nil {
		return errors.New("another run is in progress")
	}
	text, err := os.ReadFile(JobFile)
	var job Job
	if err == nil {
		err = json.Unmarshal(text, &job)
	}
	if err != nil {
		return fmt.Errorf("no job to run: %w", err)
	}
	result := job.run(ctx, tools{home: Home, lookup: dnsLookup{}, fetch: fetch, lego: lego, now: time.Now})
	return atomicfile.WriteJSON(home, ResultFile, result)
}

// Running reports whether a run holds the lock in home. The root job asks
// it before it starts a run, and opens the file without blocking, as the
// ACME user could have put a named pipe there.
func Running(home *os.Root) bool {
	lock, err := home.OpenFile(LockFile, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_SH|syscall.LOCK_NB) != nil {
		return true
	}
	_ = syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	return false
}

// tools are what a run reaches outside itself, so that tests can stand in
// for the DNS, the CA and lego.
type tools struct {
	home   string
	lookup lookup
	fetch  func(ctx context.Context, directory, trust string) (terms string, date time.Time, err error)
	lego   func(ctx context.Context, job Job) (output string, err error)
	now    func() time.Time
}

// lookup asks the DNS what the checks need.
type lookup interface {
	CNAME(ctx context.Context, servers []string, name string) (string, error)
	TXT(ctx context.Context, servers []string, name string) ([][]string, error)
	CAA(ctx context.Context, servers []string, name string) ([]dnsq.CAARecord, string, error)
	Authority(ctx context.Context, server, zone string) error
}

// run checks the configuration step by step and stops at the first step
// that fails. An order runs lego only when every check passed.
func (j Job) run(ctx context.Context, t tools) Result {
	r := Result{Mode: j.Mode, ACMERun: system.ACMERun{At: t.now().Round(0), Serial: j.Serial, Name: j.Name, Key: j.Key}}
	step := func(name, problem string) bool {
		r.Steps = append(r.Steps, system.Step{Name: name, Problem: problem})
		r.Problem = problem
		return problem == ""
	}
	resolvers := j.Resolvers
	if len(resolvers) == 0 {
		resolvers = dnsq.Resolvers()
	}
	challenge := "_acme-challenge." + j.Name
	target := ""
	_ = step("Hostname", system.PublicName(j.Name)) &&
		step("Delegation", func() string {
			var err error
			if target, err = t.lookup.CNAME(ctx, resolvers, challenge); err != nil {
				return "The name " + challenge + " could not be resolved: " + err.Error()
			}
			if target != j.Zone && !strings.HasSuffix(target, "."+j.Zone) {
				return "Create the DNS record " + challenge + " CNAME " + j.Name + "." + j.Zone + ", so that the challenge is answered in the validation zone " + j.Zone + "."
			}
			return ""
		}()) &&
		step("Challenge name", func() string {
			// lego replaces every TXT record at the name with its own, so a
			// name that holds another program's records is not used.
			records, err := t.lookup.TXT(ctx, resolvers, target)
			if err != nil {
				return "The TXT records of " + target + " could not be read: " + err.Error()
			}
			if len(records) > 0 {
				return "The name " + target + " holds TXT records that were not written by this kiosk. Point the CNAME record at a name that nothing else uses."
			}
			return ""
		}()) &&
		step("CAA", func() string {
			if j.Issuer == "" {
				return ""
			}
			records, at, err := t.lookup.CAA(ctx, resolvers, j.Name)
			if err != nil {
				return "The CAA records of " + j.Name + " could not be read: " + err.Error()
			}
			if ok, why := dnsq.Permits(records, j.Issuer, "", "dns-01"); !ok {
				return "The CAA records at " + at + " do not allow " + j.Issuer + " to issue: " + why
			}
			return ""
		}()) &&
		step("Name server", func() string {
			if err := t.lookup.Authority(ctx, j.Nameserver, j.Zone); err != nil {
				return "The name server " + j.Nameserver + " does not answer for the zone " + j.Zone + ": " + err.Error()
			}
			return ""
		}()) &&
		step("Certificate authority", func() string {
			terms, date, err := t.fetch(ctx, j.Directory, j.Trust)
			if err != nil {
				return "The certificate authority could not be reached: " + err.Error()
			}
			r.Terms = terms
			if skew := t.now().Sub(date); !date.IsZero() && (skew > 5*time.Minute || skew < -5*time.Minute) {
				return fmt.Sprintf("This container's clock differs from the certificate authority's by %s. Correct the host's clock.", skew.Round(time.Second))
			}
			if terms != "" && terms != j.Terms {
				return "The certificate authority's subscriber agreement is " + terms + ". Read it, and accept it on the TLS Certificate page."
			}
			return ""
		}()) &&
		step(map[string]string{ModeTest: "Test order", ModeOrder: "Order"}[j.Mode], func() string {
			before := fingerprint(t.home, j)
			out, err := t.lego(ctx, j)
			after := fingerprint(t.home, j)
			r.Issued = after != before && after != ""
			if err != nil {
				r.RetryAfter = retryAfter(out)
				return "The ACME client failed: " + said(out, err)
			}
			return ""
		}())
	return r
}

// fingerprint returns a digest of the certificate lego holds for a job, or
// nothing if it holds none.
func fingerprint(home string, j Job) string {
	text, err := os.ReadFile(filepath.Join(Folder(home, j.Mode), "certificates", CertName(j.Name, j.Key)+".crt"))
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%x", sha256.Sum256(text))
}

// lego runs the ACME client for a job. Its environment holds the name
// server and the path of the TSIG key file, never the key.
func lego(ctx context.Context, j Job) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	key := "EC256"
	if j.Key == system.KeyRSA {
		key = "RSA3072"
	}
	args := []string{"--log.format", "text", "run", "--path", Folder(Home, j.Mode), "--server", j.Directory, "--accept-tos",
		"--domains", j.Name, "--cert.name", CertName(j.Name, j.Key), "--key-type", key, "--dns", "dnsupdate", "--no-random-sleep"}
	// A test orders every time, which is what it tests; an order renews
	// only when lego finds the certificate due.
	if j.Mode == ModeTest {
		args = append(args, "--renew-force")
	}
	if j.Contact != "" {
		args = append(args, "--email", j.Contact)
	}
	if len(j.Resolvers) > 0 {
		args = append(args, "--dns.resolvers", strings.Join(j.Resolvers, ","))
	}
	cmd := exec.CommandContext(ctx, "lego", args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + Home, "DNSUPDATE_NAMESERVER=" + j.Nameserver, "DNSUPDATE_TSIG_FILE=" + j.TSIG}
	if j.Trust != "" {
		cmd.Env = append(cmd.Env, "LEGO_CA_CERTIFICATES="+j.Trust)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// quoted matches a quoted string, which in lego's output can be a challenge
// value or a token.
var quoted = regexp.MustCompile(`"[^"]{16,}"`)

// said returns the last line of lego's output that explains its failure,
// with quoted values removed and its length limited.
func said(out string, err error) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	line := strings.TrimSpace(lines[len(lines)-1])
	if line == "" {
		return err.Error()
	}
	line = quoted.ReplaceAllString(line, `"…"`)
	if len(line) > 300 {
		line = line[:300]
	}
	return line
}

// retryAfter finds when a rate limit ends in lego's output.
var retryPattern = regexp.MustCompile(`(?i)retry after (\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}) ?UTC`)

func retryAfter(out string) time.Time {
	m := retryPattern.FindStringSubmatch(out)
	if m == nil {
		return time.Time{}
	}
	at, _ := time.Parse("2006-01-02 15:04:05", strings.Replace(m[1], "T", " ", 1))
	return at
}

// fetch reads the ACME directory: the subscriber agreement it names, and
// the CA's clock from its Date header.
func fetch(ctx context.Context, directory, trust string) (string, time.Time, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if trust != "" {
		text, err := os.ReadFile(trust)
		if err != nil {
			return "", time.Time{}, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(text) {
			return "", time.Time{}, errors.New("no certificate in " + trust)
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	client := &http.Client{Timeout: 20 * time.Second, Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, directory, nil)
	if err != nil {
		return "", time.Time{}, err
	}
	response, err := client.Do(request)
	if err != nil {
		return "", time.Time{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", time.Time{}, fmt.Errorf("the directory answered %d", response.StatusCode)
	}
	var dir struct {
		Meta struct {
			Terms string `json:"termsOfService"`
		} `json:"meta"`
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 64<<10))
	if err != nil {
		return "", time.Time{}, err
	}
	if err := json.NewDecoder(bytes.NewReader(body)).Decode(&dir); err != nil {
		return "", time.Time{}, errors.New("the directory is not valid")
	}
	date, _ := http.ParseTime(response.Header.Get("Date"))
	return dir.Meta.Terms, date, nil
}

// dnsLookup asks the DNS through dnsq.
type dnsLookup struct{}

func (dnsLookup) CNAME(ctx context.Context, servers []string, name string) (string, error) {
	return dnsq.CNAME(ctx, servers, name)
}

func (dnsLookup) TXT(ctx context.Context, servers []string, name string) ([][]string, error) {
	return dnsq.TXT(ctx, servers, name)
}

func (dnsLookup) CAA(ctx context.Context, servers []string, name string) ([]dnsq.CAARecord, string, error) {
	return dnsq.CAA(ctx, servers, name)
}

// Authority asks the name server for the zone's SOA, which it must answer
// with authority.
func (dnsLookup) Authority(ctx context.Context, server, zone string) error {
	answer, err := dnsq.Query(ctx, server, zone, dnsq.TypeSOA)
	if err != nil {
		return err
	}
	if !answer.Authoritative || answer.RCode != dnsq.RCodeSuccess {
		return errors.New("it is not authoritative for the zone")
	}
	return nil
}

// lockFile takes the run's lock, or fails at once if another run holds it.
func lockFile(file *os.File) error {
	return syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}

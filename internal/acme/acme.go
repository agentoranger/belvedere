// Package acme is the run that orders a certificate from Let's Encrypt:
// `visitor system acme`, which the root job starts detached as the user
// visitor-acme. It checks what the method chosen needs (the hostname, its
// address or its challenge name, CAA, the name server, the CA and its
// subscriber agreement, the clock) and then runs the ACME client, lego,
// which answers the challenge: DNS-01 through a DNS provider, HTTP-01 with a
// file that Caddy serves on port 80, or DNS-PERSIST-01 with a record that an
// Administrator publishes once. It installs nothing: the root job takes the
// certificate from lego's folder, checks it again and installs it
// (internal/apply).
//
// The run reads its job from a file that root writes, and writes what it
// found to another. It holds a lock while it runs, so that the root job
// knows it is running and never starts a second one. Nothing it writes
// holds a credential, a key or a challenge value: the provider's credentials
// and the account binding pass from root's files to lego's environment and
// nowhere else.
package acme

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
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
	// Contact, Terms, Key, Method and Provider are the Administrator's
	// choices; Provider is set for DNS-01 only.
	Contact  string `json:"contact,omitempty"`
	Terms    string `json:"terms,omitempty"`
	Key      string `json:"key,omitempty"`
	Method   string `json:"method,omitempty"`
	Provider string `json:"provider,omitempty"`
	// Directory is the ACME directory of the run's environment, and Trust a
	// PEM file of the authorities its TLS certificate may chain to, for a
	// CA that is not public.
	Directory string `json:"directory"`
	Trust     string `json:"trust,omitempty"`
	// Credentials is the file of the DNS provider's variables, and Binding
	// the file of the external account binding, if root provisioned one;
	// both are root's, readable by the ACME user.
	Credentials string `json:"credentials,omitempty"`
	Binding     string `json:"binding,omitempty"`
	// Webroot is the folder Caddy serves challenge files from, for HTTP-01.
	Webroot   string   `json:"webroot,omitempty"`
	Resolvers []string `json:"resolvers,omitempty"`
	// Issuer is the CA's domain as CAA records name it, or empty to skip
	// the CAA check for a CA that has none.
	Issuer string `json:"issuer,omitempty"`
}

// choices returns the Administrator's choices the job carries, which name
// the method and its challenge type.
func (j Job) choices() system.ACME {
	return system.ACME{Name: j.Name, Key: j.Key, Method: j.Method, Provider: j.Provider}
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
	lego   func(ctx context.Context, job Job, env []string) (output string, err error)
	now    func() time.Time
}

// lookup asks the DNS what the checks need.
type lookup interface {
	CNAME(ctx context.Context, servers []string, name string) (string, error)
	TXT(ctx context.Context, servers []string, name string) ([][]string, error)
	CAA(ctx context.Context, servers []string, name string) ([]dnsq.CAARecord, string, error)
	Addresses(ctx context.Context, servers []string, name string) ([]netip.Addr, error)
	Authority(ctx context.Context, server, name string) error
}

// A check is one step of a run before the order: its name, and why it
// failed or empty. Each runs only when the one before it passed.
type check struct {
	name string
	run  func() string
}

// run checks what the method needs step by step and stops at the first
// step that fails. An order runs lego only when every check passed.
func (j Job) run(ctx context.Context, t tools) Result {
	r := Result{Mode: j.Mode, ACMERun: j.choices().For(t.now().Round(0), j.Serial)}
	resolvers := j.Resolvers
	if len(resolvers) == 0 {
		resolvers = dnsq.Resolvers()
	}
	// The credentials are read before any step, as lego would read them: a
	// file root has not written is no use to any step.
	env, problem := j.environment()
	checks := []check{{"Hostname", func() string { return system.PublicName(j.Name) }}}
	if j.Credentials != "" || j.Binding != "" {
		checks = append(checks, check{"Credentials", func() string { return problem }})
	}
	switch a := j.choices(); {
	case a.Method == system.MethodHTTP:
		checks = append(checks, check{"Address", func() string {
			addresses, err := t.lookup.Addresses(ctx, resolvers, j.Name)
			if err != nil {
				return "The addresses of " + j.Name + " could not be read: " + err.Error()
			}
			if len(addresses) == 0 {
				return "The name " + j.Name + " has no address record. Point it at the address where port 80 of this kiosk is reached."
			}
			return ""
		}})
	case a.DNSProvider() == system.DefaultProvider:
		checks = append(checks, j.updateChecks(ctx, t, resolvers, env)...)
	}
	checks = append(checks, check{"CAA", func() string {
		if j.Issuer == "" {
			return ""
		}
		records, at, err := t.lookup.CAA(ctx, resolvers, j.Name)
		if err != nil {
			return "The CAA records of " + j.Name + " could not be read: " + err.Error()
		}
		if ok, why := dnsq.Permits(records, j.Issuer, "", j.choices().Challenge()); !ok {
			return "The CAA records at " + at + " do not allow " + j.Issuer + " to issue: " + why
		}
		return ""
	}}, check{"Certificate authority", func() string {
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
	}}, check{map[string]string{ModeTest: "Test order", ModeOrder: "Order"}[j.Mode], func() string {
		before := fingerprint(t.home, j)
		out, err := t.lego(ctx, j, env)
		after := fingerprint(t.home, j)
		r.Issued = after != before && after != ""
		if err == nil {
			return ""
		}
		if r.Record = persistRecord(out); r.Record != "" {
			return "Publish the DNS record shown below, then test again. The CA checks it at every order, so it stays in place."
		}
		r.RetryAfter = retryAfter(out)
		return "The ACME client failed: " + said(out, err)
	}})
	for _, c := range checks {
		r.Problem = c.run()
		r.Steps = append(r.Steps, system.Step{Name: c.name, Problem: r.Problem})
		if r.Problem != "" {
			break
		}
	}
	return r
}

// updateChecks are the checks of an RFC 2136 update: lego replaces every
// TXT record at the challenge name, so the name holds nobody else's, and
// the name server root named answers for it with authority. The challenge
// name is usually a CNAME into a zone kept for validation, which both
// checks follow.
func (j Job) updateChecks(ctx context.Context, t tools, resolvers, env []string) []check {
	target := "_acme-challenge." + j.Name
	server := ""
	for _, variable := range env {
		if value, ok := strings.CutPrefix(variable, "DNSUPDATE_NAMESERVER="); ok {
			server = value
		}
	}
	if _, _, err := net.SplitHostPort(server); err != nil && server != "" {
		server = net.JoinHostPort(server, "53")
	}
	return []check{{"Challenge name", func() string {
		alias, err := t.lookup.CNAME(ctx, resolvers, target)
		if err != nil {
			return "The name " + target + " could not be resolved: " + err.Error()
		}
		target = cmp.Or(alias, target)
		records, err := t.lookup.TXT(ctx, resolvers, target)
		if err != nil {
			return "The TXT records of " + target + " could not be read: " + err.Error()
		}
		if len(records) > 0 {
			return "The name " + target + " holds TXT records that were not written by this kiosk. Point _acme-challenge." + j.Name +
				" with a CNAME record at a name that nothing else uses."
		}
		return ""
	}}, {"Name server", func() string {
		if server == "" {
			return "The file " + filepath.Base(j.Credentials) + " does not set DNSUPDATE_NAMESERVER."
		}
		if err := t.lookup.Authority(ctx, server, target); err != nil {
			return "The name server " + server + " does not answer for " + target + ": " + err.Error()
		}
		return ""
	}}}
}

// environment reads the variables lego needs from root's files: the DNS
// provider's credentials, and the account binding as lego's own variables.
// It returns why a file cannot be used, without its content.
func (j Job) environment() ([]string, string) {
	var env []string
	if j.Credentials != "" {
		values, err := readVariables(j.Credentials, func(name string) bool {
			// The variables that would change which program runs, or how lego
			// itself runs, are lego's and the system's, not a provider's.
			return name != "PATH" && name != "HOME" && !strings.HasPrefix(name, "LD_") && !strings.HasPrefix(name, "LEGO_")
		})
		if err != nil {
			return nil, "The file " + filepath.Base(j.Credentials) + " cannot be used: " + err.Error()
		}
		env = append(env, values...)
	}
	if j.Binding != "" {
		values, err := readVariables(j.Binding, func(name string) bool { return name == "KID" || name == "HMAC" })
		// Sorted, the two lines are HMAC and then KID, each once.
		if err != nil || len(values) != 2 || !strings.HasPrefix(values[0], "HMAC=") || !strings.HasPrefix(values[1], "KID=") {
			return nil, "The file " + filepath.Base(j.Binding) + " must set KID and HMAC, the key identifier and the MAC key of the account binding."
		}
		env = append(env, "LEGO_EAB=true", "LEGO_EAB_"+values[0], "LEGO_EAB_"+values[1])
	}
	return env, ""
}

// variableName matches the name of an environment variable a file may set.
var variableName = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)

// readVariables reads a file of NAME=value lines, as a shell's environment
// file holds them, with comments and blank lines, an optional export, and
// values in quotes. Every name must be one allowed. An error names the line
// and never its value.
func readVariables(path string, allowed func(string) bool) ([]string, error) {
	text, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("it cannot be read")
	}
	if len(text) > 16<<10 {
		return nil, errors.New("it is larger than 16 KB")
	}
	var values []string
	for i, line := range strings.Split(string(text), "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "export "))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		if !ok || !variableName.MatchString(name) || !allowed(name) {
			return nil, fmt.Errorf("line %d does not set a variable it may set", i+1)
		}
		if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
			value = value[1 : len(value)-1]
		}
		values = append(values, name+"="+value)
	}
	slices.Sort(values)
	return values, nil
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

// args returns lego's command line for a job. It holds no credential: those
// are in the environment, which only the ACME user and root can read.
func (j Job) args() []string {
	key := "EC256"
	if j.Key == system.KeyRSA {
		key = "RSA3072"
	}
	args := []string{"--log.format", "text", "run", "--path", Folder(Home, j.Mode), "--server", j.Directory, "--accept-tos",
		"--domains", j.Name, "--cert.name", CertName(j.Name, j.Key), "--key-type", key, "--no-random-sleep"}
	resolvers := ""
	switch a := j.choices(); a.Method {
	case system.MethodHTTP:
		args = append(args, "--http", "--http.webroot", j.Webroot)
	case system.MethodPersist:
		args, resolvers = append(args, "--dns-persist"), "--dns-persist.resolvers"
	default:
		args, resolvers = append(args, "--dns", a.DNSProvider()), "--dns.resolvers"
	}
	if len(j.Resolvers) > 0 && resolvers != "" {
		args = append(args, resolvers, strings.Join(j.Resolvers, ","))
	}
	// A test orders every time, which is what it tests; an order renews
	// only when lego finds the certificate due.
	if j.Mode == ModeTest {
		args = append(args, "--renew-force")
	}
	if j.Contact != "" {
		args = append(args, "--email", j.Contact)
	}
	return args
}

// lego runs the ACME client for a job, with the variables read from root's
// files. Its input is empty, so a step that would wait for a person at a
// terminal fails at once instead.
func lego(ctx context.Context, j Job, env []string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "lego", j.args()...)
	cmd.Env = append([]string{"PATH=/usr/bin:/bin", "HOME=" + Home}, env...)
	if j.Trust != "" {
		cmd.Env = append(cmd.Env, "LEGO_CA_CERTIFICATES="+j.Trust)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// recordLine matches the record lego asks to be published for
// DNS-PERSIST-01 when it cannot find it: "<name> IN TXT <value>".
var recordLine = regexp.MustCompile(`(?m)^(_validation-persist\.[a-z0-9.-]+\.?) IN TXT ([^\x00-\x1f\x7f]{1,1000}?)\r?$`)

// persistRecord returns the DNS-PERSIST-01 record that lego's output asks
// for, or nothing. It names the CA and the account, which are public, and
// no secret.
func persistRecord(out string) string {
	m := recordLine.FindStringSubmatch(out)
	if m == nil {
		return ""
	}
	return strings.TrimSuffix(m[1], ".") + " TXT " + m[2]
}

// logged matches lego's log line of an error, whose message is one quoted
// value: time=... level=ERROR msg=... error="...".
var logged = regexp.MustCompile(`^time=\S+ level=ERROR .*?\berror=("(?:[^"\\]|\\.)*")$`)

// token matches what in lego's output can be a challenge value, a token, a
// nonce or a key: a long run of base64 or base64url characters. Names,
// addresses and words are shorter, or broken by dots and spaces.
var token = regexp.MustCompile(`[A-Za-z0-9+/_=-]{32,}`)

// said returns the last line of lego's output, which explains its failure:
// for an error lego logged, its message. Tokens are masked and the length
// limited, so that the page shows why and nothing that could be used.
func said(out string, err error) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	line := strings.TrimSpace(lines[len(lines)-1])
	if line == "" {
		return err.Error()
	}
	if m := logged.FindStringSubmatch(line); m != nil {
		if message, err := strconv.Unquote(m[1]); err == nil {
			line = strings.Join(strings.Fields(message), " ")
		}
	}
	line = token.ReplaceAllString(line, "…")
	if runes := []rune(line); len(runes) > 300 {
		line = string(runes[:300])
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

func (dnsLookup) Addresses(ctx context.Context, servers []string, name string) ([]netip.Addr, error) {
	return dnsq.Addresses(ctx, servers, name)
}

// Authority asks the name server for the SOA record at name. A server that
// holds the zone answers with authority, also when the name has no records
// of its own yet, as a challenge name before its first record has none.
func (dnsLookup) Authority(ctx context.Context, server, name string) error {
	answer, err := dnsq.Query(ctx, server, name, dnsq.TypeSOA)
	if err != nil {
		return err
	}
	if !answer.Authoritative || answer.RCode != dnsq.RCodeSuccess && answer.RCode != dnsq.RCodeNXDomain {
		return errors.New("it is not authoritative for the zone that holds it")
	}
	return nil
}

// lockFile takes the run's lock, or fails at once if another run holds it.
func lockFile(file *os.File) error {
	return syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}

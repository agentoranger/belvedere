// Package acme is `visitor acme`, which the root job starts detached
// as the user visitor-acme to order a certificate from Let's Encrypt. It
// checks what the method needs, then runs lego for DNS-01 (a DNS
// provider), HTTP-01 (an answer of lego's own that Caddy passes on from
// port 80) or DNS-PERSIST-01 (a record an Administrator publishes once). It
// installs nothing: the root job checks and installs lego's certificate
// (internal/apply).
//
// The run holds a lock so the root job never starts a second one. Nothing
// it writes holds a credential, key or challenge value: the provider's
// credentials and the account binding go only into lego's environment.
package acme

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/agentoranger/belvedere/internal/atomicfile"
	"github.com/agentoranger/belvedere/internal/system"
)

// Home is the ACME user's home: its result, its lock, and one lego folder
// per environment, so staging never mixes with production. JobFile is in
// root's folder, which the ACME user can read and not write.
const (
	Home       = "/var/lib/visitor-acme"
	JobFile    = "/etc/visitor/web/acme.json"
	ResultFile = "result.json"
	LockFile   = "lock"
)

// CertName is lego's name for a certificate (<environment>/certificates/
// <name>.crt and .key): the hostname, plus a key type other than the
// default, so a change of either is a new certificate, never a renewal.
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
	// Trust is a PEM file of the authorities Directory's TLS certificate
	// may chain to, for a CA that is not public.
	Directory string `json:"directory"`
	Trust     string `json:"trust,omitempty"`
	// Credentials (the DNS provider's variables) and Binding (the external
	// account binding) are root's files, readable by the ACME user.
	Credentials string `json:"credentials,omitempty"`
	Binding     string `json:"binding,omitempty"`
	// Resolvers are the DNS servers to ask, each with its port, or none
	// for the system's.
	Resolvers []string `json:"resolvers,omitempty"`
}

func (j Job) choices() system.ACME {
	return system.ACME{Name: j.Name, Key: j.Key, Method: j.Method, Provider: j.Provider}
}

// Result is what a run found.
type Result struct {
	system.ACMERun
	Mode string `json:"mode"`
	// Terms is the subscriber agreement the CA names, when the run reached
	// the CA, and NoTerms marks a CA that it reached and that names none.
	Terms   string `json:"terms,omitempty"`
	NoTerms bool   `json:"no_terms,omitempty"`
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
	result := job.run(ctx, tools{txt: lookupTXT, fetch: fetch, lego: lego, now: time.Now})
	return atomicfile.WriteJSON(home, ResultFile, result)
}

// Running reports whether a run holds the lock in home. It opens the file
// without blocking, as the ACME user could have put a named pipe there.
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

// tools let tests stand in for the DNS, the CA and lego.
type tools struct {
	txt   func(ctx context.Context, servers []string, name string) ([]string, error)
	fetch func(ctx context.Context, directory, trust string) (terms string, date time.Time, err error)
	lego  func(ctx context.Context, job Job, env []string) (output string, err error)
	now   func() time.Time
}

// A check is one step before the order; run returns why it failed, or
// nothing.
type check struct {
	name string
	run  func() string
}

// run stops at the first check that fails, so lego runs only when every
// check passed. What the CA or lego reports by itself in the test order has
// no check here: a missing address record, a CAA record that forbids the CA,
// a name server without authority.
func (j Job) run(ctx context.Context, t tools) Result {
	r := Result{Mode: j.Mode, ACMERun: j.choices().For(t.now().Round(0), j.Serial)}
	// The credentials are read first: a file root has not written is no
	// use to any step.
	env, problem := j.environment()
	checks := []check{{"Hostname", func() string { return system.PublicName(j.Name) }}}
	if j.Credentials != "" || j.Binding != "" {
		checks = append(checks, check{"Credentials", func() string { return problem }})
	}
	if j.choices().DNSProvider() == system.DefaultProvider {
		// An RFC 2136 update replaces every TXT record at the challenge
		// name, so an order would destroy somebody else's without a word.
		checks = append(checks, check{"Challenge name", func() string {
			name := "_acme-challenge." + j.Name
			records, err := t.txt(ctx, j.Resolvers, name)
			if err != nil {
				return "The TXT records of " + name + " could not be read: " + err.Error()
			}
			if len(records) > 0 {
				return "The name " + name + " holds a TXT record already, directly or through its CNAME record, which an order would replace. " +
					"If an order of this kiosk that was interrupted left it, delete it. Otherwise point " + name + " with a CNAME record at a name that nothing else uses."
			}
			return ""
		}})
	}
	checks = append(checks, check{"Certificate authority", func() string {
		terms, date, err := t.fetch(ctx, j.Directory, j.Trust)
		if err != nil {
			return "The certificate authority could not be reached: " + err.Error()
		}
		r.Terms, r.NoTerms = terms, terms == ""
		if skew := t.now().Sub(date); !date.IsZero() && (skew > 5*time.Minute || skew < -5*time.Minute) {
			return fmt.Sprintf("This container's clock differs from the certificate authority's by %s. Correct the host's clock.", skew.Round(time.Second))
		}
		if terms != "" && terms != j.Terms {
			return system.Unaccepted(terms)
		}
		return ""
	}}, check{map[string]string{ModeTest: "Test order", ModeOrder: "Order"}[j.Mode], func() string {
		out, err := t.lego(ctx, j, env)
		if err == nil {
			return ""
		}
		if r.Record = persistRecord(out); r.Record != "" {
			return "Publish the DNS record displayed below, then test again. The CA checks the record at every order, so it must remain published."
		}
		r.RetryAfter = retryAfter(out)
		return "The ACME client failed: " + said(out, err, env)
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

// environment reads the variables lego needs from root's files: the DNS
// provider's credentials, and the account binding as lego's own variables.
// It returns why a file cannot be used, without its content.
func (j Job) environment() ([]string, string) {
	var env []string
	if j.Credentials != "" {
		// A provider may not set what changes which program runs or how lego
		// runs: the rule of the page's fields, which the root job wrote the
		// file by.
		values, err := readVariables(j.Credentials, system.Settable)
		if err != nil {
			return nil, "The file " + filepath.Base(j.Credentials) + " cannot be used: " + err.Error()
		}
		// lego would name the missing variable only in the order, which
		// follows the subscriber agreement; this step comes before it.
		if j.choices().DNSProvider() == system.DefaultProvider && !slices.ContainsFunc(values, func(variable string) bool {
			server, ok := strings.CutPrefix(variable, "DNSUPDATE_NAMESERVER=")
			return ok && server != ""
		}) {
			return nil, "The file " + filepath.Base(j.Credentials) + " does not set DNSUPDATE_NAMESERVER."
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

// readVariables reads a shell environment file of NAME=value lines, sorted.
// Every name must be allowed. An error names the line, never its value.
func readVariables(path string, allowed func(string) bool) ([]string, error) {
	text, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("it cannot be read")
	}
	if len(text) > system.MaxCredentials {
		return nil, errors.New("it is larger than 16 KB")
	}
	var values []string
	for i, line := range strings.Split(string(text), "\n") {
		line = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "export "))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		if !ok || !allowed(name) {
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

// args holds no credential: those are in the environment, which only the
// ACME user and root can read.
func (j Job) args() []string {
	// The client's names for the key types are the settings' words in
	// upper case, which the root job has checked.
	key := "EC256"
	if j.Key != "" {
		key = strings.ToUpper(j.Key)
	}
	args := []string{"--log.format", "text", "run", "--path", Folder(Home, j.Mode), "--server", j.Directory, "--accept-tos",
		"--domains", j.Name, "--cert.name", CertName(j.Name, j.Key), "--key-type", key, "--no-random-sleep"}
	resolvers := ""
	switch a := j.choices(); a.Method {
	case system.MethodHTTP:
		args = append(args, "--http", "--http.address", system.Challenges)
	case system.MethodPersist:
		args, resolvers = append(args, "--dns-persist"), "--dns-persist.resolvers"
	default:
		args, resolvers = append(args, "--dns", a.DNSProvider()), "--dns.resolvers"
	}
	if len(j.Resolvers) > 0 && resolvers != "" {
		args = append(args, resolvers, strings.Join(j.Resolvers, ","))
	}
	// A test always orders; an order renews only when lego finds it due.
	if j.Mode == ModeTest {
		args = append(args, "--renew-force")
	}
	if j.Contact != "" {
		args = append(args, "--email", j.Contact)
	}
	return args
}

// lego runs the ACME client with empty input, so a step that would wait
// for a person at a terminal fails at once.
func lego(ctx context.Context, j Job, env []string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "lego", j.args()...)
	cmd.Env = append([]string{"PATH=/usr/bin:/bin", "HOME=" + Home}, env...)
	if j.Trust != "" {
		cmd.Env = append(cmd.Env, "LEGO_CA_CERTIFICATES="+j.Trust)
	}
	// A program the client started, such as a DNS provider's, may keep the
	// output open after the client was stopped at the limit.
	cmd.WaitDelay = 5 * time.Second
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// recordLine matches the record lego asks to be published for
// DNS-PERSIST-01 when it cannot find it: "<name> IN TXT <value>".
var recordLine = regexp.MustCompile(`(?m)^(_validation-persist\.[a-z0-9.-]+\.?) IN TXT ([^\x00-\x1f\x7f]{1,1000}?)\r?$`)

// persistRecord returns the DNS-PERSIST-01 record lego's output asks for,
// or nothing. It names only the CA and the account, which are public.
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

// token matches a challenge value, token, nonce or key in lego's output:
// names, addresses and words are shorter, or broken by dots and spaces.
var token = regexp.MustCompile(`[A-Za-z0-9+/_=-]{32,}`)

// masked is the shortest value of a variable that is replaced in what lego
// said. A shorter one is a number or a word such as true, and replacing it
// would garble every message that holds the same letters.
const masked = 6

// hide replaces each value of env, the variables that lego was given, by its
// variable's name in brackets, also in the form in which an address holds it:
// lego repeats the request that failed, and a provider may take a credential
// in its address. The longest value goes first, so that a value within
// another one leaves no rest of it, and one pass replaces nothing in a name
// that it wrote.
func hide(line string, env []string) string {
	var found [][2]string
	for _, variable := range env {
		name, value, _ := strings.Cut(variable, "=")
		if len(value) < masked {
			continue
		}
		found = append(found, [2]string{value, "[" + name + "]"})
		if escaped := url.QueryEscape(value); escaped != value {
			found = append(found, [2]string{escaped, "[" + name + "]"})
		}
	}
	slices.SortStableFunc(found, func(a, b [2]string) int { return len(b[0]) - len(a[0]) })
	var pairs []string
	for _, f := range found {
		pairs = append(pairs, f[0], f[1])
	}
	return strings.NewReplacer(pairs...).Replace(line)
}

// said returns the last line of lego's output (for a logged error, its
// message), with the values of lego's variables replaced by their names,
// tokens masked and the length limited, so the page shows why and nothing
// that could be used.
func said(out string, err error, env []string) string {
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
	line = token.ReplaceAllString(hide(line, env), "…")
	if runes := []rune(line); len(runes) > 300 {
		line = string(runes[:300])
	}
	return line
}

// retryPattern finds when a rate limit ends in lego's output.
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
	if err := json.Unmarshal(body, &dir); err != nil {
		return "", time.Time{}, errors.New("the directory is not valid")
	}
	date, _ := http.ParseTime(response.Header.Get("Date"))
	return dir.Meta.Terms, date, nil
}

// lookupTXT returns the TXT records at name, also those its CNAME record
// leads to, as a resolver follows it. It asks the job's servers, as lego
// will, or the system's when the job names none.
func lookupTXT(ctx context.Context, servers []string, name string) ([]string, error) {
	// The final dot makes the name absolute: without it the resolver would
	// also ask for the name within the container's search domain.
	records, err := resolver(servers).LookupTXT(ctx, name+".")
	if failed := (*net.DNSError)(nil); errors.As(err, &failed) {
		if failed.IsNotFound {
			return nil, nil
		}
		// The whole error names one of the system's servers, which a job
		// with servers of its own never asked.
		return nil, errors.New(failed.Err)
	}
	return records, err
}

// resolver returns the system's resolver for no servers, and otherwise one
// that asks only those.
func resolver(servers []string) *net.Resolver {
	if len(servers) == 0 {
		return net.DefaultResolver
	}
	var tries atomic.Uint32
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		// The address given is one of the system's servers, each tried in
		// turn: every try goes to the next of the job's instead.
		var dialer net.Dialer
		return dialer.DialContext(ctx, network, servers[int(tries.Add(1)-1)%len(servers)])
	}}
}

func lockFile(file *os.File) error {
	return syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}

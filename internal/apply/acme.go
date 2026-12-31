package apply

import (
	"bufio"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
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
	// acmeConf is root's optional file of settings in Paths.ACME, for a CA
	// other than Let's Encrypt and for the resolvers; bindingFile holds an
	// external account binding. A DNS provider's credentials are in a file
	// named after its code, with providerFile's ending, which this job
	// writes from what an Administrator entered.
	acmeConf     = "acme.conf"
	bindingFile  = "eab.key"
	providerFile = ".env"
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
	// retryClient is how long the client's package, when it could not be
	// installed, waits before it is tried again: a kiosk that cannot reach
	// the package repository would otherwise wait for it in every run, under
	// the lock that every change needs.
	retryClient = 10 * time.Minute
)

// acmeKept is what the root job keeps between runs about certificates from
// Let's Encrypt: the report for the page and its own bookkeeping.
type acmeKept struct {
	system.ACMEState
	// Test and Renew are the serials of the last test and renewal asked for
	// that were handled.
	Test  int64 `json:"test_serial,omitempty"`
	Renew int64 `json:"renew_serial,omitempty"`
	// Program is the size and time of the program whose version Client
	// holds. Providers are the codes of the DNS providers it has, in its
	// order, and Variables the variables of the provider Listed that an
	// Administrator can set, as it lists them: provision takes no other. A
	// state that holds only their names, under other keys, is not read as
	// this list, or the client would never be asked for it. Cataloged is the
	// program whose providers the file for the page lists.
	Program   string            `json:"program,omitempty"`
	Providers []string          `json:"providers,omitempty"`
	Variables []system.Variable `json:"provider_variables,omitempty"`
	Listed    string            `json:"provider_listed,omitempty"`
	Cataloged string            `json:"cataloged,omitempty"`
	// Unfetched is why the client's package could not be installed, and
	// Tried when that was last tried.
	Unfetched string    `json:"client_unfetched,omitempty"`
	Tried     time.Time `json:"client_tried,omitzero"`
	// Waiting is the mode of a run that was started, at the report's
	// Started, and has not reported; Collected is the time of the last
	// result taken.
	Waiting   string    `json:"waiting,omitempty"`
	Collected time.Time `json:"collected,omitzero"`
	// Backoff is the wait after the last failed order.
	Backoff time.Duration `json:"backoff,omitempty"`
	// Handled is the digest of the last certificate from the client that
	// was installed or refused, and Refused when it was refused.
	Handled string    `json:"handled,omitempty"`
	Refused time.Time `json:"refused,omitzero"`
}

// acmeConfig is root's configuration, from acme.conf when there is one:
// every setting is optional. RESOLVERS names the DNS servers that lego and
// the check of the challenge name ask; the others name a CA other than Let's
// Encrypt, such as a private one or the lab's.
type acmeConfig struct {
	Resolvers []string
	// Directory and Staging are the ACME directories of the two modes.
	Directory, Staging string
	// Trust is a PEM file of the authorities that the directory's TLS
	// certificate chains to, and Roots one of those that an issued chain
	// must chain to; without them, the system's are used.
	Trust, Roots string
	// Binding is the file of the external account binding, if root wrote
	// one.
	Binding string
}

var settingsACME = []string{"RESOLVERS", "DIRECTORY", "STAGING", "TRUST", "ROOTS"}

// readACMEConfig reads acme.conf, if root wrote one, and notes the account
// binding beside it. It returns why the file cannot be used, worded for the
// TLS Certificate page.
func readACMEConfig(p Paths) (acmeConfig, string) {
	c := acmeConfig{Directory: production, Staging: staging}
	if info, err := os.Lstat(filepath.Join(p.ACME, bindingFile)); err == nil && info.Mode().IsRegular() {
		c.Binding = filepath.Join(p.ACME, bindingFile)
	}
	file, err := os.Open(filepath.Join(p.ACME, acmeConf))
	if errors.Is(err, os.ErrNotExist) {
		return c, ""
	}
	if err != nil {
		return c, "Failed to read " + acmeConf + ": " + reason(err)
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
			return c, "The file " + acmeConf + " has a line that is none of its settings: " + key + "."
		}
		values[key] = strings.Trim(strings.TrimSpace(value), "\"'")
	}
	for _, resolver := range strings.Fields(values["RESOLVERS"]) {
		if _, _, err := net.SplitHostPort(resolver); err != nil {
			resolver = net.JoinHostPort(resolver, "53")
		}
		c.Resolvers = append(c.Resolvers, resolver)
	}
	if v := values["DIRECTORY"]; v != "" {
		c.Directory, c.Staging = v, v
	}
	if v := values["STAGING"]; v != "" {
		c.Staging = v
	}
	for _, u := range []string{c.Directory, c.Staging} {
		if !strings.HasPrefix(u, "https://") || strings.ContainsAny(u, " \"'") {
			return c, "An ACME directory in " + acmeConf + " is not an https:// address."
		}
	}
	for key, path := range map[string]*string{"TRUST": &c.Trust, "ROOTS": &c.Roots} {
		if v := values[key]; v != "" {
			// Only a file beside acme.conf, which only root can write.
			if v != filepath.Base(v) || v == "." || v == ".." {
				return c, "The file " + acmeConf + " must name " + key + " as a file beside it."
			}
			*path = filepath.Join(p.ACME, v)
		}
	}
	return c, ""
}

// secret reports whether a file in Paths.ACME holds a credential: a DNS
// provider's variables, or a key such as the account binding.
func secret(name string) bool {
	return strings.HasSuffix(name, providerFile) || strings.HasSuffix(name, ".key")
}

// secure makes every credential file in Paths.ACME readable by the ACME user
// and nobody else (root:ACMEUser, 0640). This job and the operator leave
// each readable by root only; one that every user can read is refused, as
// its secret may already be known. A minute in which all is in place changes
// nothing.
func secure(ctx context.Context, p Paths, tools toolset) string {
	entries, err := os.ReadDir(p.ACME)
	if err != nil {
		return ""
	}
	group, _ := user.LookupGroup(p.ACMEUser)
	for _, entry := range entries {
		path := filepath.Join(p.ACME, entry.Name())
		info, err := os.Lstat(path)
		if !secret(entry.Name()) || err != nil {
			continue
		}
		if !info.Mode().IsRegular() {
			return "The credential file " + entry.Name() + " must be a file, not a link or a folder."
		}
		if info.Mode().Perm()&0o007 != 0 {
			return "Every user can read the credential file " + entry.Name() + ". Make it readable by root only (chmod 600)."
		}
		// Without the group's number at hand, a file at 0640 is taken as the
		// one this step gave to it.
		if info.Mode().Perm() == 0o640 && (group == nil || fmt.Sprint(info.Sys().(*syscall.Stat_t).Gid) == group.Gid) {
			continue
		}
		if _, err := tools.Run(ctx, "chown", "root:"+p.ACMEUser, path); err != nil {
			return "Failed to give the credential file " + entry.Name() + " to the group " + p.ACMEUser + ": " + reason(err)
		}
		if err := os.Chmod(path, 0o640); err != nil {
			return "Failed to make the credential file " + entry.Name() + " readable by " + p.ACMEUser + ": " + reason(err)
		}
	}
	return ""
}

// list asks the client which variables the DNS provider with this code
// reads, once for each provider and program: provision takes no other name,
// whatever the file for the page lists. It returns why they are not known.
// A client that could not be asked is asked again by the next run, since
// without its list no credentials are handed on.
func (k *acmeKept) list(ctx context.Context, p Paths, tools toolset, code string) string {
	if code == "" || k.Listed == code {
		return ""
	}
	// A request that v0.34.0 saved may name the provider that runs a program.
	if !system.ProviderCode(code) {
		return "The DNS provider " + code + " is not offered, because it runs a program. Select another DNS provider on the TLS Certificate page."
	}
	if len(k.Providers) > 0 && !slices.Contains(k.Providers, code) {
		return k.Client + " has no DNS provider named " + code + "."
	}
	out, err := tools.Run(ctx, p.Lego, "dnshelp", "--code", code)
	if err != nil {
		k.Variables, k.Listed = nil, ""
		return "Failed to list the variables of the DNS provider " + code + ": " + reason(errors.New(cmp.Or(lastLine(out), err.Error())))
	}
	k.Variables, k.Listed = variables(out), code
	return ""
}

// provision hands the credentials that an Administrator entered for the DNS
// provider with this code to the ACME client, as the provider's file in
// Paths.ACME, and removes every other provider's, so that a secret stays
// there only while orders use it. Without a code nothing is handed on. The
// file is written only when it changes: secure runs a program for a new one.
// It returns why the credentials cannot be used.
func (k *acmeKept) provision(data *os.Root, p Paths, code string) string {
	var body []byte
	problem := ""
	if code != "" {
		body, problem = k.entered(data, code)
	}
	entries, _ := os.ReadDir(p.ACME)
	for _, entry := range entries {
		// A put that was cut off leaves its copy, which holds the values too.
		name := strings.TrimSuffix(entry.Name(), ".new")
		if !strings.HasSuffix(name, providerFile) || body != nil && entry.Name() == code+providerFile {
			continue
		}
		if err := os.Remove(filepath.Join(p.ACME, entry.Name())); err != nil && problem == "" {
			problem = "Failed to remove the credential file " + entry.Name() + ": " + reason(err)
		}
	}
	if body == nil {
		return problem
	}
	if err := keep(filepath.Join(p.ACME, code+providerFile), body, 0o600); err != nil {
		return "Failed to write the credential file " + code + providerFile + ": " + reason(err)
	}
	return problem
}

// entered returns the content of the provider's file for the credentials
// that the service keeps, or nothing if it keeps none for this provider, and
// why what it keeps cannot be used. The service wrote the file, so it is
// read like a request and checked again here, against the variables that
// the client itself listed for the provider: a name of the service's choice
// would otherwise reach the environment of the ACME client.
func (k *acmeKept) entered(data *os.Root, code string) ([]byte, string) {
	text, err := handed(data, filepath.Join(system.Folder, system.CredentialsFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ""
	}
	var kept system.Credentials
	// The error of a file that does not parse can quote it, and so a value.
	if err == nil && json.Unmarshal(text, &kept) != nil {
		err = errors.New("the file is not valid")
	}
	if err == nil && kept.Provider != code {
		return nil, ""
	}
	if err == nil {
		err = kept.Check(k.Variables)
	}
	if err != nil {
		return nil, "Failed to use the saved credentials: " + reason(err)
	}
	if len(kept.Values) == 0 {
		return nil, ""
	}
	return kept.File(), ""
}

// ready returns why the method chosen cannot be used yet, or nothing: a DNS
// provider whose credentials nobody has entered, HTTP-01 with port 80
// closed, or hostnames that one certificate for one name cannot serve.
// DNS-PERSIST-01 needs nothing here.
func (k *acmeKept) ready(p Paths, request system.Request) string {
	// Which choices of the two pages cannot both hold is the request's to
	// say, as for the service that saves none of them.
	both := request.Conflicts()
	if slices.Contains(both, system.SplitOrdered) {
		return "The Web Server page separates the Admin and Kiosk hostnames, which one certificate must cover. A certificate is ordered here for one hostname."
	}
	if slices.Contains(both, system.PortClosed) {
		return "Port 80 is disabled on the Web Server page. HTTP-01 validation requires it."
	}
	code := request.ACME.DNSProvider()
	if code == "" {
		return ""
	}
	if info, err := os.Lstat(filepath.Join(p.ACME, code+providerFile)); err == nil && info.Mode().IsRegular() {
		return ""
	}
	if len(k.Variables) == 0 {
		return k.Client + " lists no variables for the DNS provider " + code + ", so its credentials cannot be entered."
	}
	return "Not configured. Enter the credentials of the DNS provider " + code + " on the TLS Certificate page."
}

// providers returns the DNS provider codes that `lego dnshelp` lists, on
// one line separated by commas, without the one that needs a terminal and
// the one that runs a program. A list that does not look like one is
// nothing.
func providers(out string) []string {
	var codes []string
	for line := range strings.Lines(out) {
		var found []string
		for field := range strings.SplitSeq(line, ",") {
			if code := strings.TrimSpace(field); system.ProviderCode(code) {
				found = append(found, code)
			}
		}
		if len(found) > len(codes) {
			codes = found
		}
	}
	if len(codes) < 10 {
		return nil
	}
	return codes
}

// variableLine matches a line of a section of `lego dnshelp --code`, a name
// in quotes and its description: - "NAME":  description. A section also
// lists what is no variable, in the same form.
var variableLine = regexp.MustCompile(`^\s*-\s*"([^"]*)":\s*(.*?)\s*$`)

// aboutLength is the length, in characters, to which the client's
// description of a variable is cut, and nameLength that for a provider's
// name: the file for the page carries every one of them to the service.
const (
	aboutLength = 200
	nameLength  = 80
)

// named returns a provider's name from the first line of its help, which
// reads "Configuration for NAME.", or nothing if the help begins otherwise.
func named(out string) string {
	line, _, _ := strings.Cut(out, "\n")
	name, found := strings.CutPrefix(strings.TrimSpace(line), "Configuration for ")
	if !found {
		return ""
	}
	letters := []rune(strings.TrimSuffix(name, "."))
	return string(letters[:min(len(letters), nameLength)])
}

// catalog writes the file that lists every DNS provider of the client for
// the TLS Certificate page, each with its name and its variables, once for
// each program of the client and again when the file is gone. It asks the
// client about one provider after the other, so it comes last in a run, and
// gives up, to start again in the next run, when the client does not answer,
// when its program changes meanwhile, or as soon as asked reports that a
// request waits: an Administrator's change is not held up by a list. The
// file is whole or not written.
func (k *acmeKept) catalog(ctx context.Context, p Paths, tools toolset, save func() error, asked func() bool) {
	stamp, file := stampOf(p.Lego), filepath.Join(p.Answers, system.ProvidersFile)
	if stamp == "" || stamp != k.Program || k.Client == "" {
		return
	}
	if info, err := os.Lstat(file); k.Cataloged == stamp && err == nil && info.Mode().IsRegular() {
		return
	}
	// While the state cannot be saved, the client would be asked about every
	// provider again each minute.
	if save() != nil {
		return
	}
	// A client that could not list its providers when its version was read
	// is asked again.
	if len(k.Providers) == 0 {
		if out, err := tools.Run(ctx, p.Lego, "dnshelp"); err == nil {
			k.Providers = providers(out)
		}
	}
	listed := make([]system.Provider, 0, len(k.Providers))
	for _, code := range k.Providers {
		out, err := tools.Run(ctx, p.Lego, "dnshelp", "--code", code)
		if err != nil || asked() {
			return
		}
		listed = append(listed, system.Provider{Code: code, Name: named(out), Variables: variables(out)})
	}
	text, err := json.Marshal(listed)
	if err != nil || len(listed) == 0 || stampOf(p.Lego) != stamp || put(file, append(text, '\n'), 0o644, "") != nil {
		return
	}
	k.Cataloged = stamp
	_ = save()
}

// variables returns the variables a provider's help lists that an
// Administrator can set, in its order: those under Credentials, then those
// under Additional Configuration, which are optional.
func variables(out string) []system.Variable {
	var listed []system.Variable
	in, optional := false, false
	for line := range strings.Lines(out) {
		text := strings.TrimSpace(line)
		m := variableLine.FindStringSubmatch(text)
		switch {
		case text == "Credentials:" || text == "Additional Configuration:":
			in, optional = true, text != "Credentials:"
		case !in || text == "":
		case m == nil:
			in = false
		case system.Settable(m[1]) && !slices.ContainsFunc(listed, func(v system.Variable) bool { return v.Name == m[1] }):
			about := []rune(m[2])
			listed = append(listed, system.Variable{Name: m[1], About: string(about[:min(len(about), aboutLength)]), Optional: optional})
		}
	}
	return listed
}

// acme is the step of certificates from Let's Encrypt. It hands the DNS
// provider's credentials to the client, collects what a finished run found,
// installs a certificate that an order left and that is not installed yet,
// and starts a test or an order when one is due. It never waits for the CA
// or the DNS: the run does, detached, as its own user.
func (st *state) acme(ctx context.Context, p Paths, data *os.Root, tools toolset, request system.Request, unread bool, now time.Time) {
	if unread {
		return
	}
	a, k := request.ACME, &st.ACME
	// A run that v0.34.0 kept names its RSA key by that release's word, which
	// a request is read without: a test that passed there still counts, or
	// nothing would be ordered until an Administrator asked for another.
	for _, run := range []*system.ACMERun{k.Tested, k.Ordered} {
		if run != nil && run.Key == system.EarlierRSA {
			run.Key = certs.KeyRSA
		}
	}
	// A request file that was removed starts its count again, as updateRun
	// says, and the serials of the earlier count are forgotten. So are those
	// of its runs, which stay as what they found: a kept test would otherwise
	// read as the report of a test that the new count asks for.
	if k.Test > request.Serial || k.Renew > request.Serial {
		k.Test, k.Renew = 0, 0
		for _, run := range []*system.ACMERun{k.Tested, k.Ordered} {
			if run != nil {
				run.Serial = 0
			}
		}
	}
	// A time kept while the clock was ahead would hold everything up until
	// the clock reaches it. No result or start is newer than now, and no
	// order waits longer than the week a CA may ask for.
	for _, kept := range []*time.Time{&k.Collected, &k.Started} {
		if kept.After(now.Add(time.Minute)) {
			*kept = time.Time{}
		}
	}
	if k.Next.After(now.Add(8 * 24 * time.Hour)) {
		k.Next = now
	}
	c, why := readACMEConfig(p)
	// The client is installed on every kiosk, whether or not certificates
	// from Let's Encrypt are set up: the TLS Certificate page lists its DNS
	// providers before anything is saved.
	k.Ready, k.Binding = cmp.Or(why, k.client(ctx, p, tools, now)), c.Binding != ""
	if a.Name == "" {
		// Turned off: the credentials that the client was handed go, and
		// the certificate in force stays until another replaces it.
		k.Running = running(p)
		k.Ready = cmp.Or(k.Ready, k.provision(data, p, ""))
		k.off()
		k.Next, k.Waiting = time.Time{}, ""
		return
	}
	// The order matters: the client lists the variables that provision
	// accepts, and secure gives the file that provision wrote to the client.
	for _, problem := range []func() string{
		func() string { return k.list(ctx, p, tools, a.DNSProvider()) },
		func() string { return k.provision(data, p, a.DNSProvider()) },
		func() string { return secure(ctx, p, tools) },
		func() string { return k.ready(p, request) },
	} {
		if k.Ready == "" {
			k.Ready = problem()
		}
	}
	var home *os.Root
	if k.Ready == "" {
		var err error
		if home, err = os.OpenRoot(p.ACMEHome); err != nil {
			k.Ready = "Failed to open " + p.ACMEHome + ": " + reason(err)
		}
	}
	if k.Ready != "" {
		// Nothing can be ordered, and a run that started before still ends.
		k.Running = running(p)
		k.hold(a.On && !a.Paused, now)
		return
	}
	defer home.Close()
	k.Running = acme.Running(home)
	k.collect(home, now)
	k.hold(a.On && !a.Paused && !k.Tested.Passed(a), now)
	if !a.On {
		k.off()
	} else if k.Tested.Passed(a) && !k.Running {
		// A run replaces the certificate and its key one after the other.
		st.install(ctx, p, tools, home, request, c, now)
	}
	if k.Running {
		return
	}
	if k.Waiting != "" {
		if now.Sub(k.Started) < lost {
			return
		}
		run := a.For(now, request.Serial)
		run.Problem = "The ACME client ended without reporting a result."
		k.ended(k.Waiting, run, time.Time{})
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
	case !a.Paused && (!now.Before(k.Next) || k.Ordered != nil && !k.Ordered.SameCertificate(a)):
		// Another hostname or key type is another certificate, which does
		// not wait for the schedule of the one before it.
		mode = acme.ModeOrder
	}
	if mode != "" {
		k.start(p, tools, mode, request, c, func() error { return st.remember(p) }, now)
	}
}

// off forgets what went wrong while the client was on, which nobody has to
// act on now, and the certificate handled last, so that one the client still
// holds is installed again when it is turned on again.
func (k *acmeKept) off() {
	k.Failing, k.Backoff, k.Uninstalled, k.Held = time.Time{}, 0, "", time.Time{}
	k.Handled, k.Refused = "", time.Time{}
}

// hold notes since when nothing can be ordered although the client is turned
// on, as when its setup is broken or a test of saved choices failed, so that
// an Administrator is told before the certificate runs out.
func (k *acmeKept) hold(held bool, now time.Time) {
	if !held {
		k.Held = time.Time{}
	} else if k.Held.IsZero() {
		k.Held = now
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

// client makes sure the ACME user and its home exist, and that the client is
// installed in a version this release knows. Each is done only when missing,
// and the client is asked again only when its program changed, so a minute in
// which all is in place runs no program. Turning certificates from Let's
// Encrypt off removes none of it.
func (k *acmeKept) client(ctx context.Context, p Paths, tools toolset, now time.Time) string {
	if _, err := os.Stat(p.ACMEHome); err != nil {
		if _, err := tools.Run(ctx, "id", "-u", p.ACMEUser); err != nil {
			// A run stopped between the two has made the group already.
			if _, err := user.LookupGroup(p.ACMEUser); err != nil {
				if _, err := tools.Run(ctx, "addgroup", "-S", p.ACMEUser); err != nil {
					return "Failed to create the group " + p.ACMEUser + ": " + reason(err)
				}
			}
			if _, err := tools.Run(ctx, "adduser", "-S", "-D", "-H", "-G", p.ACMEUser, "-h", p.ACMEHome, "-s", "/sbin/nologin", p.ACMEUser); err != nil {
				return "Failed to create the user " + p.ACMEUser + ": " + reason(err)
			}
		}
	}
	if err := owned(ctx, tools, p.ACMEHome, p.ACMEUser); err != nil {
		return "Failed to create " + p.ACMEHome + ": " + reason(err)
	}
	stamp := stampOf(p.Lego)
	if stamp != "" && stamp == k.Program && k.Client != "" {
		return ""
	}
	if stamp == "" {
		// A time of a clock that ran ahead holds nothing up.
		if k.Unfetched != "" && !now.Before(k.Tried) && now.Sub(k.Tried) < retryClient {
			return k.Unfetched
		}
		if out, err := tools.Run(ctx, "apk", "add", "--quiet", acmePackage); err != nil {
			k.Unfetched, k.Tried = "Failed to install the ACME client: "+lastLine(out), now
			return k.Unfetched
		}
		stamp = stampOf(p.Lego)
	}
	k.Unfetched, k.Tried = "", time.Time{}
	out, err := tools.Run(ctx, p.Lego, "--version")
	k.Client, k.Program = "", ""
	for field := range strings.FieldsSeq(out) {
		if version := strings.TrimPrefix(field, "v"); strings.HasPrefix(version, legoMajor) && err == nil {
			k.Client, k.Program = "lego "+version, stamp
		}
	}
	if k.Client == "" {
		return "The installed ACME client is not lego " + legoMajor + "x, whose command line this release uses."
	}
	out, err = tools.Run(ctx, p.Lego, "dnshelp")
	k.Providers, k.Variables, k.Listed = nil, nil, ""
	if err == nil {
		k.Providers = providers(out)
	}
	return ""
}

// owned makes a folder that only the user may enter if it is missing. It gets
// its name last, so a run stopped halfway leaves none that the user cannot
// write to.
func owned(ctx context.Context, tools toolset, path, user string) error {
	if _, err := os.Stat(path); err == nil {
		return nil
	}
	fresh := path + ".new"
	if err := os.MkdirAll(fresh, 0o700); err != nil {
		return err
	}
	if _, err := tools.Run(ctx, "chown", user+":"+user, fresh); err != nil {
		return err
	}
	return os.Rename(fresh, path)
}

// stampOf returns a file's size and modification time, or nothing if it is
// missing.
func stampOf(path string) string {
	info, err := os.Stat(path)
	if err != nil {
		return ""
	}
	return fmt.Sprint(info.Size(), " ", info.ModTime().UnixNano())
}

// start writes the job and starts the run as the ACME user. The start is
// saved before it is made, as an update run's is: a state that cannot be
// saved would start the same run again as soon as it ended.
func (k *acmeKept) start(p Paths, tools toolset, mode string, request system.Request, c acmeConfig, save func() error, now time.Time) {
	a := request.ACME
	job := acme.Job{Mode: mode, Serial: request.Serial, Name: a.Name, Contact: a.Contact, Terms: a.Terms, Key: a.Key,
		Method: a.Method, Provider: a.Provider, Directory: c.Directory, Trust: c.Trust, Binding: c.Binding,
		Resolvers: c.Resolvers}
	if mode == acme.ModeTest {
		job.Directory = c.Staging
	}
	if code := a.DNSProvider(); code != "" {
		job.Credentials = filepath.Join(p.ACME, code+providerFile)
	}
	text, err := json.MarshalIndent(job, "", "\t")
	if err == nil {
		err = put(filepath.Join(p.Web, filepath.Base(acme.JobFile)), append(text, '\n'), 0o640, p.ACMEUser)
	}
	before := *k
	if err == nil {
		k.Waiting, k.Started, k.Running = mode, now, true
		if mode == acme.ModeOrder {
			// Until the run reports, the next order waits as after a
			// success.
			k.Next = now.Add(day())
		}
		if err = save(); err == nil {
			err = tools.Start("su", "-s", "/bin/sh", p.ACMEUser, "-c", "exec "+p.Binary+" acme")
		}
	}
	if err != nil {
		*k = before
		run := a.For(now, request.Serial)
		run.Problem = "Failed to start the ACME client: " + reason(err)
		k.ended(mode, run, time.Time{})
	}
}

// day is how long the next scheduled order waits after one that worked: a
// day and up to an hour more, so that kiosks do not reach the CA together.
// lego decides in that run whether a renewal is due, from the CA's
// renewal information or, without it, a third of the lifetime.
func day() time.Duration {
	return 24*time.Hour + time.Duration(rand.Int64N(int64(time.Hour)))
}

// maxResult is the size up to which a run's result is taken. Its lines are
// cut where they are written, so a real one is a few kilobytes; the status
// that carries it to the service must stay under system.MaxFile, or the
// service reads no status at all.
const maxResult = 64 << 10

// collect takes the result of a run that finished since the last look. The
// ACME user wrote it, so it is read like the service's files and trusted no
// further than a report.
func (k *acmeKept) collect(home *os.Root, now time.Time) {
	text, err := handed(home, acme.ResultFile)
	var r acme.Result
	if err != nil || len(text) > maxResult || json.Unmarshal(text, &r) != nil || !r.At.After(k.Collected) || r.At.After(now.Add(time.Minute)) {
		return
	}
	k.Collected, k.Waiting = r.At, ""
	// The CA is asked before every order, so its newest answer stands: an
	// agreement to accept, or none.
	switch {
	case system.Agreement(r.Terms):
		k.Terms, k.NoTerms = r.Terms, false
	case r.NoTerms:
		k.Terms, k.NoTerms = "", true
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

// install puts in force, once, the certificate the last order left if it
// passes every check; one that does not is tried again an hour later. It
// waits while a change waits for a browser, and takes the same path as any
// other change.
func (st *state) install(ctx context.Context, p Paths, tools toolset, home *os.Root, request system.Request, c acmeConfig, now time.Time) {
	a, k := request.ACME, &st.ACME
	folder := filepath.Join(filepath.Base(acme.Folder("", acme.ModeOrder)), "certificates")
	name := acme.CertName(a.Name, a.Key)
	certificate, err := handed(home, filepath.Join(folder, name+".crt"))
	if err != nil || st.Pending != nil {
		return
	}
	// An expired certificate is what an earlier order left, as after the
	// client was turned off for a time, and not what the order that now
	// replaces it brings.
	if chain, _ := certs.ReadChain(certificate); first(chain) != nil && now.After(first(chain).NotAfter) {
		return
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(certificate))
	if digest == k.Handled && (k.Refused.IsZero() || now.Sub(k.Refused) < retryInstall) {
		return
	}
	key, err := handed(home, filepath.Join(folder, name+".key"))
	if err != nil {
		return
	}
	k.Handled, k.Refused, k.Uninstalled = digest, time.Time{}, ""
	bundle, problem := issued(certificate, key, a, c, now)
	// A run stopped before it saved its state leaves one already in force.
	if problem == "" && !bundle.Leaf.Equal(first(chainOf(p))) {
		problem = st.apply(ctx, p, tools, st.inForce(p), bundle, true, request.Serial, now)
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
	bundle, err := certs.Handed(append(append(slices.Clip(certificate), '\n'), key...), now)
	if err != nil {
		return nil, "The issued certificate is not valid: " + reason(err)
	}
	leaf := bundle.Leaf
	if !slices.Equal(leaf.DNSNames, []string{a.Name}) || len(leaf.IPAddresses) > 0 {
		return nil, "The issued certificate is not for " + a.Name + " alone."
	}
	if chosen, _ := certs.KeyFor(a.Key); !chosen.Is(leaf.PublicKey) {
		return nil, "The issued certificate's key is not of the selected type."
	}
	for _, cert := range append([]*x509.Certificate{leaf}, bundle.Chain...) {
		if issuer := strings.ToUpper(cert.Issuer.String()); strings.Contains(issuer, "STAGING") || strings.Contains(issuer, "FAKE LE") {
			return nil, "The issued certificate is from a staging environment, which browsers do not trust."
		}
	}
	if err := trusted(leaf, bundle.Chain, a.Name, c.Roots, now); err != nil {
		return nil, "The issued certificate does not chain to a trusted root: " + reason(err)
	}
	return bundle, ""
}

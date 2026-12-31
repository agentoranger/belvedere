package system

import (
	"bytes"
	"cmp"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/agentoranger/belvedere/internal/atomicfile"
	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/web"
)

// Desk is the service's side of the hand-over.
type Desk struct {
	root               *os.Root
	answers, installed string
	// mu makes the read, serial increment and write of a change atomic.
	mu sync.Mutex
	// listed is the ACME client's list of DNS providers as last read, and
	// the time and size of the file it was read from: every TLS Certificate
	// page shows the list, and the file changes only with the client.
	listed struct {
		sync.Mutex
		written   time.Time
		size      int64
		providers []Provider
	}
}

// Open returns the service's side of the hand-over. root is the data
// directory, answers is the folder where the root job writes its responses,
// and installed the one that has the whole installation in it, whose
// components a page lists.
func Open(root *os.Root, answers, installed string) (*Desk, error) {
	if err := root.MkdirAll(Folder, 0o700); err != nil {
		return nil, err
	}
	return &Desk{root: root, answers: answers, installed: installed}, nil
}

func (d *Desk) read(name string) ([]byte, error) {
	return d.root.ReadFile(filepath.Join(Folder, name))
}

// write replaces a file in the folder atomically.
func (d *Desk) write(name string, body []byte) error {
	return atomicfile.Write(d.root, filepath.Join(Folder, name), body)
}

// Request returns the current request, or the defaults if there is no
// request or it cannot be read.
func (d *Desk) Request() Request {
	request, _ := d.stored(d.Status)
	return request
}

// stored returns the request, and the defaults for none, which depend on
// the root job's status: status reads it, and is asked only then. If it
// returns the defaults because the file could not be read or parsed, it also
// returns the reason.
func (d *Desk) stored(status func() Status) (Request, error) {
	text, err := d.read(RequestFile)
	if errors.Is(err, fs.ErrNotExist) {
		// On an installation that an earlier release set up, the root job
		// reports choices that name no Strict-Transport-Security header: they
		// are in force, and no save of another setting changes the header.
		request := Defaults()
		if active := status().Web.Active; active != nil && active.HSTS == "" {
			request.Web = request.Web.Earlier()
		}
		return request, nil
	}
	if err != nil {
		return Defaults(), err
	}
	request, err := ReadRequest(text)
	if err != nil {
		return Defaults(), err
	}
	return request, nil
}

// State is the request and the root job's status, read once each, so that
// everything a page shows comes from one reading of the two files.
type State struct {
	Request Request
	Status  Status
	// Unread is true if Request holds the defaults for a request that cannot
	// be read. The root job then does nothing that a request asks for.
	Unread bool
}

// Look reads the request and the status. The request of an installation
// without one is read from the same status that the state holds: read again,
// it could be the root job's next answer.
func (d *Desk) Look() State {
	status := d.Status()
	request, err := d.stored(func() Status { return status })
	return State{Request: request, Status: status, Unread: err != nil}
}

// Waiting reports whether root has not yet answered the current request.
func (s State) Waiting() bool {
	return s.Request.Serial > 0 && s.Status.Serial < s.Request.Serial
}

// LogDays returns the logs' retention period: the one requested, else the one
// the root job reports, or 0 before its first report.
func (s State) LogDays() int {
	return cmp.Or(s.Request.LogDays, s.Status.LogDays)
}

// change applies edit to the request and stores it under the next serial.
func (d *Desk) change(edit func(*Request) error) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	// A request in a newer format, or one that could not be read this time,
	// is not overwritten with the defaults plus one change. A damaged
	// request is.
	request, err := d.stored(d.Status)
	if _, unread := errors.AsType[*fs.PathError](err); unread || errors.Is(err, ErrNewer) {
		return err
	}
	if err := edit(&request); err != nil {
		return err
	}
	request.Serial++
	request.Version = request.needs()
	if request, err = request.Clean(); err != nil {
		return err
	}
	return atomicfile.WriteJSON(d.root, filepath.Join(Folder, RequestFile), request)
}

// SaveWeb requests the given web server settings. The root job tries choices
// that failed, or that no browser confirmed, only once; saving the same
// choices again asks for another try, which Retry records. Saving other
// choices clears both marks, so the request stays readable by earlier
// releases.
func (d *Desk) SaveWeb(web Web) error {
	return d.change(func(r *Request) error {
		r.Confirm, r.Retry = 0, 0
		if fresh, err := web.Clean(); err == nil && reflect.DeepEqual(fresh, r.Web) {
			r.Retry = r.Serial + 1
		}
		r.Web = web
		return r.conflict()
	})
}

// errAsked ends a change that would only ask again for what the root job has
// not answered yet.
var errAsked = errors.New("asked already")

// once sets one of the request's serials that ask the root job to do
// something once, unless the root job has not answered the last time it was
// set: a button pressed again asks for no second run.
func (d *Desk) once(serial func(*Request) *int64) error {
	answered := d.Status().Serial
	err := d.change(func(r *Request) error {
		if at := serial(r); *at > answered {
			return errAsked
		} else {
			*at = r.Serial + 1
		}
		return nil
	})
	if errors.Is(err, errAsked) {
		return nil
	}
	return err
}

// VerifyNow asks the root job to prove now what the web server serves. It
// changes nothing of the web server.
func (d *Desk) VerifyNow() error {
	return d.once(func(r *Request) *int64 { return &r.VerifyNow })
}

// RefreshNow asks the root job to ask the web server's program again what it
// can do, also when the program's file is the one it asked before.
func (d *Desk) RefreshNow() error {
	return d.once(func(r *Request) *int64 { return &r.RefreshNow })
}

// Configuration returns the configuration that the web server runs, as the
// root job copied it, or "" until it has.
func (d *Desk) Configuration() string {
	text, err := d.answer(ConfigFile)
	if err != nil {
		return ""
	}
	return string(text)
}

// Confirm records that a browser reached the web server after the change
// with the given serial took effect. The root job keeps a change that
// waits for this only once it is recorded.
func (d *Desk) Confirm(serial int64) error {
	return d.change(func(r *Request) error {
		if serial <= 0 || serial > r.Serial {
			return web.Problem("No change is waiting for confirmation.")
		}
		r.Confirm = serial
		return nil
	})
}

// SaveACME saves the choices for certificates from Let's Encrypt. The
// requests to test and to renew stay as they were, except when the choices
// are cleared, which turns the feature off and forgets them too, with the
// DNS provider's credentials: nothing on the page would remove a secret
// that nothing reads.
func (d *Desk) SaveACME(a ACME) error {
	err := d.change(func(r *Request) error {
		a.Test, a.Renew = 0, 0
		if a.Name != "" {
			a.Test, a.Renew = r.ACME.Test, r.ACME.Renew
		}
		r.ACME = a
		return r.conflict()
	})
	if saved, _ := a.Clean(); err != nil || saved.Name != "" {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.dropCredentials()
}

// Credentials returns the DNS provider's credentials that are stored, or the
// zero value for none.
func (d *Desk) Credentials() Credentials {
	var stored Credentials
	if _, err := atomicfile.ReadJSON(d.root, filepath.Join(Folder, CredentialsFile), &stored); err != nil {
		return Credentials{}
	}
	return stored
}

// Providers returns the DNS providers that the root job listed from the
// installed ACME client, or none until it has. The list is the caller's to
// read, not to change. It is read again only when its file has changed. A
// variable that is an alias of another one is not in it.
func (d *Desk) Providers() []Provider {
	file, err := os.OpenInRoot(d.answers, ProvidersFile)
	if err != nil {
		return nil
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || info.Size() > MaxFile {
		return nil
	}
	d.listed.Lock()
	defer d.listed.Unlock()
	if !info.ModTime().Equal(d.listed.written) || info.Size() != d.listed.size {
		var providers []Provider
		// A file that does not parse counts as no list.
		if text, err := io.ReadAll(io.LimitReader(file, MaxFile)); err != nil || json.Unmarshal(text, &providers) != nil {
			providers = nil
		}
		d.listed.written, d.listed.size, d.listed.providers = info.ModTime(), info.Size(), withoutAliases(providers)
	}
	return d.listed.providers
}

// aliasOf begins the ACME client's description of a variable that is a
// second name of another one, which it names next.
const aliasOf = "Alias to "

// withoutAliases leaves out every variable that the client describes as an
// alias of another variable of the same provider: it is the same setting
// under an older name, and a form with both would ask for it twice. The
// file, and the root job's own list of what the client may be handed, keep
// them.
func withoutAliases(providers []Provider) []Provider {
	for i, p := range providers {
		var kept []Variable
		for _, v := range p.Variables {
			of, alias := strings.CutPrefix(v.About, aliasOf)
			if !alias || !slices.ContainsFunc(p.Variables, func(other Variable) bool { return other.Name == of }) {
				kept = append(kept, v)
			}
		}
		providers[i].Variables = kept
	}
	return providers
}

// SaveCredentials stores values for variables of a DNS provider, of those
// that the ACME client lists for it. An empty value keeps the one that is
// stored. With replace, or over the values of another provider, only the
// values given are stored. A stored value of a variable that is listed no
// longer is dropped, because the root job refuses a file that has one. The
// file is removed with its last value.
func (d *Desk) SaveCredentials(provider string, values map[string]string, replace bool) error {
	listed := d.Providers()
	at := slices.IndexFunc(listed, func(p Provider) bool { return p.Code == provider })
	switch {
	case !ProviderCode(provider):
		return web.Problem("Unknown DNS provider.")
	case len(listed) == 0:
		return web.Problem("The DNS providers are not listed yet. Enter the credentials after they are listed.")
	case at < 0:
		return web.Problem("The ACME client lists no DNS provider " + provider + ".")
	}
	declared := listed[at].Variables
	d.mu.Lock()
	defer d.mu.Unlock()
	kept := Credentials{Provider: provider, Values: map[string]string{}}
	if stored := d.Credentials(); stored.Provider == provider && !replace {
		for _, variable := range declared {
			if value, ok := stored.Values[variable.Name]; ok {
				kept.Values[variable.Name] = value
			}
		}
	}
	for name, value := range values {
		if value != "" {
			kept.Values[name] = value
		}
	}
	if err := kept.Check(declared); err != nil {
		return err
	}
	if len(kept.Values) == 0 {
		return d.dropCredentials()
	}
	return atomicfile.WriteJSON(d.root, filepath.Join(Folder, CredentialsFile), kept)
}

func (d *Desk) dropCredentials() error {
	if err := d.root.Remove(filepath.Join(Folder, CredentialsFile)); !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// TestACME asks the root job to test the configuration for Let's Encrypt
// with an order from the CA's staging environment, which installs nothing.
func (d *Desk) TestACME() error {
	return d.change(func(r *Request) error { r.ACME.Test = r.Serial + 1; return r.conflict() })
}

// RenewACME asks the root job to renew the certificate from Let's Encrypt
// now if the CA's schedule says that a renewal is due.
func (d *Desk) RenewACME() error {
	return d.change(func(r *Request) error { r.ACME.Renew = r.Serial + 1; return nil })
}

// SaveUpdates requests the given update schedule.
func (d *Desk) SaveUpdates(updates Updates) error {
	return d.change(func(r *Request) error { r.Updates = updates; return nil })
}

// UpdateNow requests an immediate update run.
func (d *Desk) UpdateNow() error {
	return d.change(func(r *Request) error { r.UpdateNow = r.Serial + 1; return nil })
}

// CheckNow requests a check for a newer release, which changes nothing.
func (d *Desk) CheckNow() error {
	return d.change(func(r *Request) error { r.Check = r.Serial + 1; return nil })
}

// SaveLogDays requests the given retention period for the logs.
func (d *Desk) SaveLogDays(days int) error {
	return d.change(func(r *Request) error { r.LogDays = days; return nil })
}

// Offer hands a certificate and its key to root in one file, so root never
// finds one without the other. The file is written before the request that
// announces it, and its first line names that request's serial; root takes it
// only with a request it has not answered and never before the one it names,
// so root's answer to that request says what became of the certificate. The
// key stays in the data directory, which only the service can read, until
// root takes it: seconds, or as long as a running update run takes.
func (d *Desk) Offer(bundle *certs.Bundle) error {
	// The root job refuses the same certificate. Here the Administrator
	// reads why at once.
	if bare := d.Request().Web.Uncovered(bundle.Leaf); len(bare) > 0 {
		return web.Problem("The certificate does not cover " + strings.Join(bare, ", ") + ". The Admin and Kiosk hostnames are separate, and one certificate must cover every listed hostname.")
	}
	certificate, key, err := bundle.PEM()
	if err != nil {
		return err
	}
	err = d.change(func(r *Request) error {
		return d.write(Offered, slices.Concat(fmt.Appendf(nil, "%s%d\n", announces, r.Serial+1), certificate, key))
	})
	if err != nil {
		// Without its request, the offer would wait for the next request of
		// any kind, which bears the serial it names.
		_ = d.root.Remove(filepath.Join(Folder, Offered))
	}
	return err
}

// Pending returns the signing request whose certificate is not in force yet,
// and its key.
func (d *Desk) Pending() (request []byte, key crypto.Signer, ok bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.pending()
}

func (d *Desk) pending() (request []byte, key crypto.Signer, ok bool) {
	request, err := d.read(pendingCSR)
	if err != nil {
		return nil, nil, false
	}
	text, err := d.read(pendingKey)
	if err != nil {
		return nil, nil, false
	}
	key, err = certs.ReadKey(text)
	return request, key, err == nil
}

// SetPending stores a signing request and its key until the certificate
// issued for it is in force. The two are one change: of two requests made at
// once, the key of one must not stay beside the other.
func (d *Desk) SetPending(key crypto.Signer, request []byte) error {
	text, err := certs.KeyPEM(key)
	if err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return errors.Join(d.write(pendingKey, text), d.write(pendingCSR, request))
}

// Settle deletes the signing request and its key once the certificate issued
// for it is in force for good. A change that is refused or undone would
// otherwise leave that certificate without its key.
func (d *Desk) Settle() error {
	d.mu.Lock() // no other change is requested meanwhile
	defer d.mu.Unlock()
	// Nearly always there is no signing request, and nothing more to read
	// for a page that asks every two seconds.
	_, key, ok := d.pending()
	if !ok {
		return nil
	}
	// The root job copies the served certificate before it writes its status,
	// so the status is read first. A problem there may be an undo that is not
	// finished yet.
	state := d.Look()
	open := state.Waiting() || state.Status.Web.Pending != nil || state.Status.Problem != ""
	leaf, _ := d.Served()
	if leaf == nil || open || !certs.SamePublic(leaf.PublicKey, key.Public()) {
		return nil
	}
	return d.dropPending()
}

// DropPending deletes the signing request and its key.
func (d *Desk) DropPending() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.dropPending()
}

func (d *Desk) dropPending() error {
	var errs []error
	for _, name := range []string{pendingKey, pendingCSR} {
		if err := d.root.Remove(filepath.Join(Folder, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// answer reads one of root's response files.
func (d *Desk) answer(name string) ([]byte, error) {
	text, _, err := readIn(d.answers, name)
	return text, err
}

// readIn reads a file in one of root's folders, and when it was written. A
// symbolic link cannot lead outside the folder.
func readIn(folder, name string) (text []byte, written time.Time, err error) {
	file, err := os.OpenInRoot(folder, name)
	if err != nil {
		return nil, time.Time{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, time.Time{}, err
	}
	text, err = io.ReadAll(io.LimitReader(file, MaxFile))
	return text, info.ModTime(), err
}

// Status returns root's status, or the zero value if there is none yet.
func (d *Desk) Status() Status {
	var status Status
	if text, err := d.answer(StatusFile); err == nil {
		// A file that does not parse counts as no status.
		_ = json.Unmarshal(text, &status)
	}
	return status
}

// Served returns the certificate the web server serves, and the chain it
// sends with it. It returns nothing until the root job has copied them.
func (d *Desk) Served() (leaf *x509.Certificate, chain []*x509.Certificate) {
	text, err := d.answer(ServedFile)
	if err != nil {
		return nil, nil
	}
	list, err := certs.ReadChain(text)
	if err != nil || len(list) == 0 {
		return nil, nil
	}
	return list[0], list[1:]
}

// runEnded lists the suffixes, after the timestamp, of an update run's last
// line. Output without one belongs to a run in progress or one that stopped
// without reporting.
var runEnded = []string{" Update completed", " Update failed", " Update check completed", " Update check failed"}

// ended reports whether a line of an update run's output is its last line.
func ended(line string) bool {
	return slices.ContainsFunc(runEnded, func(end string) bool { return strings.HasSuffix(line, end) })
}

// Silence is the longest a running update run goes without writing a line:
// fetching Caddy's newest modules may take nine minutes. Older output without
// a final line belongs to a run that stopped.
const Silence = 10 * time.Minute

// Progress is the state of an update run or an update check.
type Progress struct {
	// Output is the output of the running or the last run; empty while a run
	// starts, since the existing output is the previous run's.
	Output string
	// Busy reports a run that was requested or is in progress.
	Busy bool
	// Starting reports a run that has not written a line yet.
	Starting bool
}

// Progress reads the run's output and reports whether a run is in progress
// in the state the caller read.
func (d *Desk) Progress(state State, now time.Time) Progress {
	var p Progress
	request, status := state.Request, state.Status
	// A run was requested, and the root job has not processed the request.
	p.Busy = request.UpdateNow > status.Serial || request.Check > status.Serial
	// A run started a moment ago may not have begun its output yet.
	starting := !status.Started.IsZero() && now.Sub(status.Started) < 10*time.Second
	file, err := os.OpenInRoot(d.answers, OutputFile)
	if err != nil {
		p.Busy = p.Busy || starting
		p.Starting = p.Busy
		return p
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return p
	}
	// Past MaxFile, show only the end, where the outcome is, from the first
	// complete line.
	cut := info.Size() > MaxFile
	if cut {
		if _, err := file.Seek(-MaxFile, io.SeekEnd); err != nil {
			return p
		}
	}
	text, _ := io.ReadAll(io.LimitReader(file, MaxFile))
	if cut {
		_, rest, _ := bytes.Cut(text, []byte("\n"))
		text = rest
	}
	p.Output = strings.TrimRight(string(text), "\n")
	last := p.Output[strings.LastIndexByte(p.Output, '\n')+1:]
	// Output of this run means the run is in progress until it writes its
	// final line or goes silent.
	before := info.ModTime().Before(status.Started)
	writing := !before && !ended(last) && now.Sub(info.ModTime()) < Silence
	p.Busy = p.Busy || writing || before && starting
	p.Starting = p.Busy && (!writing || p.Output == "")
	if p.Starting {
		p.Output = ""
	}
	return p
}

// The update run writes its outcome as lines: the time it ended, in the
// layout outcomeTime, then its notes, then the word that raises an alert, on
// a line of its own. A test holds the script to all three.
const (
	outcomeTime   = "2006-01-02 15:04:05 -0700"
	outcomeFailed = "update_failed"
)

// Outcome is what the last update run left behind.
type Outcome struct {
	// Ended is when the run ended, or zero if the file names no time.
	Ended time.Time
	// Notes are the run's notes for a person, one per line.
	Notes []string
	// Failed reports a run that failed, which raises an alert.
	Failed bool
}

// Outcome returns the outcome of the last update run. No file means that no
// run has finished yet. An error means the file cannot be read, which a
// healthy update never leaves behind, so the run counts as failed.
func (d *Desk) Outcome() (Outcome, error) {
	var outcome Outcome
	text, err := d.answer(UpdateFile)
	if errors.Is(err, fs.ErrNotExist) {
		return outcome, nil
	}
	if err != nil {
		outcome.Failed = true
		return outcome, err
	}
	for line := range strings.Lines(string(text)) {
		switch line = strings.TrimSpace(line); line {
		case "":
		case outcomeFailed:
			outcome.Failed = true
		default:
			outcome.Notes = append(outcome.Notes, line)
		}
	}
	if len(outcome.Notes) > 0 {
		if at, err := time.Parse(outcomeTime, outcome.Notes[0]); err == nil {
			outcome.Ended, outcome.Notes = at, outcome.Notes[1:]
		}
	}
	return outcome, nil
}

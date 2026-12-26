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
	root    *os.Root
	answers string
	// mu makes the read, serial increment and write of a change atomic.
	mu sync.Mutex
}

// Open returns the service's side of the hand-over. root is the data
// directory, and answers is the folder where the root job writes its
// responses.
func Open(root *os.Root, answers string) (*Desk, error) {
	if err := root.MkdirAll(Folder, 0o700); err != nil {
		return nil, err
	}
	return &Desk{root: root, answers: answers}, nil
}

func (d *Desk) read(name string) ([]byte, error) {
	return d.root.ReadFile(filepath.Join(Folder, name))
}

// write replaces a file in the folder atomically. A file truncated by a
// power failure would be read as no request.
func (d *Desk) write(name string, body []byte) error {
	return atomicfile.Write(d.root, filepath.Join(Folder, name), body)
}

// Request returns the current request, or what stands in for it if there is
// none or it cannot be read (stored).
func (d *Desk) Request() Request {
	request, _ := d.stored()
	return request
}

// stored returns the request. For none it returns the defaults, in FIPS mode
// if that is in force: the root job keeps the mode when the file is lost, and
// the next request, of whatever kind, must not end it. If it returns these
// because the file could not be read or parsed, it also returns the reason.
func (d *Desk) stored() (Request, error) {
	text, err := d.read(RequestFile)
	if err == nil {
		var request Request
		if request, err = ReadRequest(text); err == nil {
			return request, nil
		}
	}
	if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	request := Defaults()
	if active := d.Status().Web.Active; active != nil && active.FIPS == FIPSRequired {
		request.Web = request.Web.RequireFIPS()
	}
	return request, err
}

// State is the request and the root job's status, read once each, so that
// everything a page shows comes from one reading of the two files.
type State struct {
	Request Request
	Status  Status
}

// Look reads the request and the status.
func (d *Desk) Look() State {
	return State{Request: d.Request(), Status: d.Status()}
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
	request, err := d.stored()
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
	text, err := json.MarshalIndent(request, "", "\t")
	if err != nil {
		return err
	}
	return d.write(RequestFile, append(text, '\n'))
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
		return nil
	})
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
// are cleared, which turns the feature off and forgets them too.
func (d *Desk) SaveACME(a ACME) error {
	return d.change(func(r *Request) error {
		a.Test, a.Renew = 0, 0
		if a.Name != "" {
			a.Test, a.Renew = r.ACME.Test, r.ACME.Renew
		}
		r.ACME = a
		return nil
	})
}

// TestACME asks the root job to test the configuration for Let's Encrypt
// with an order from the CA's staging environment, which installs nothing.
func (d *Desk) TestACME() error {
	return d.change(func(r *Request) error { r.ACME.Test = r.Serial + 1; return nil })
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
	// The root job copies the served certificate before it writes its status,
	// so the status is read first. A problem there may be an undo that is not
	// finished yet.
	state := d.Look()
	open := state.Waiting() || state.Status.Web.Pending != nil || state.Status.Problem != ""
	leaf, _ := d.Served()
	_, key, ok := d.pending()
	if !ok || leaf == nil || open || !certs.SamePublic(leaf.PublicKey, key.Public()) {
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

// answer reads one of root's response files. A symbolic link cannot lead
// outside the folder.
func (d *Desk) answer(name string) ([]byte, error) {
	file, err := os.OpenInRoot(d.answers, name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return io.ReadAll(io.LimitReader(file, MaxFile))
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
// line: four from this release, and two from a release before 0.17, whose run
// is the one that installs this release. Output without one belongs to a run
// in progress or one that stopped without reporting.
var runEnded = []string{" Update completed", " Update failed", " Update check completed", " Update check failed",
	" the run ended, well", " the run ended, failed"}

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
// layout outcomeTime, then its notes, then the words that raise an alert,
// each on a line of its own. A test holds the script to all three.
const (
	outcomeTime   = "2006-01-02 15:04:05 -0700"
	outcomeFailed = "update_failed"
	// outcomeExpiring is the word a release before 0.24 wrote for a
	// certificate near expiry, which the root job now reports; it is skipped.
	outcomeExpiring = "certificate_expiring"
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
// healthy update never leaves behind.
func (d *Desk) Outcome() (Outcome, error) {
	var outcome Outcome
	text, err := d.answer(UpdateFile)
	if errors.Is(err, fs.ErrNotExist) {
		return outcome, nil
	}
	if err != nil {
		return outcome, err
	}
	for line := range strings.Lines(string(text)) {
		switch line = strings.TrimSpace(line); line {
		case "":
		case outcomeFailed:
			outcome.Failed = true
		case outcomeExpiring:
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

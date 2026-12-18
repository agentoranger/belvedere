// Package system defines the container settings an Administrator can change
// from the service: the TLS settings of the web server in front of it and
// the host names it responds to, the certificate it serves, and when the
// update run starts.
//
// The service does not run as root and changes none of these itself. It
// writes the requested settings, as choices from fixed lists, to a folder
// in its data directory. The root job (internal/apply, started by cron
// every minute) reads the choices, validates each one again, generates the
// configuration from them, and writes a status file that the service reads.
// No text an Administrator typed reaches the web server's configuration,
// except a host name that passed ValidName.
package system

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/agentoranger/belvedere/internal/atomicfile"
	"github.com/agentoranger/belvedere/internal/certs"
)

// Problem is the reason a choice was rejected, worded for display on the
// page.
type Problem = certs.Problem

// Option is one value of a fixed list, with the label and note the page
// shows for it.
type Option struct {
	Value string
	Label string
	Note  string
}

// Groups are the key exchange groups that Caddy 2.11 supports, in the web
// server's order of preference: the post-quantum hybrid, then the classical
// groups from fastest to slowest.
var Groups = []Option{
	{"x25519mlkem768", "X25519 with ML-KEM-768", "Recommended. Post-quantum hybrid. Supported by current browsers."},
	{"x25519", "X25519", "Classical. Fast. Supported by all current browsers."},
	{"secp256r1", "P-256", "For clients that do not support X25519."},
	{"secp384r1", "P-384", "Slower. Required by some compliance profiles."},
	{"secp521r1", "P-521", "Slowest. Rarely required."},
}

// Suites are the TLS 1.2 cipher suites that Caddy 2.11 supports, limited to
// forward secrecy with authenticated encryption. TLS 1.3 has three suites
// of its own, all secure, and no server built with Go allows choosing them.
var Suites = []Option{
	{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "ECDHE-ECDSA with AES-128-GCM", ""},
	{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "ECDHE-RSA with AES-128-GCM", ""},
	{"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "ECDHE-ECDSA with AES-256-GCM", ""},
	{"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "ECDHE-RSA with AES-256-GCM", ""},
	{"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "ECDHE-ECDSA with ChaCha20-Poly1305", ""},
	{"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "ECDHE-RSA with ChaCha20-Poly1305", ""},
}

// Encodings are the compression methods the web server may use for a
// response, best first.
var Encodings = []Option{
	{"zstd", "Zstandard", "Smallest output and fastest. Used by browsers that support it."},
	{"gzip", "gzip", "Supported by all browsers."},
}

// Days are the days of the week, with the values the schedule uses.
var Days = []Option{
	{"mon", "Monday", ""}, {"tue", "Tuesday", ""}, {"wed", "Wednesday", ""}, {"thu", "Thursday", ""},
	{"fri", "Friday", ""}, {"sat", "Saturday", ""}, {"sun", "Sunday", ""},
}

// Delays are the choices, in minutes, for the maximum random delay before a
// scheduled update run starts.
var Delays = []int{0, 15, 30, 60, 120}

// Web holds the web server's protocol settings and the host names it
// responds to.
type Web struct {
	// TLS12 enables TLS 1.2 as well. TLS 1.3 is always on.
	TLS12 bool `json:"tls12"`
	// Groups and Suites hold values from the lists above, in list order.
	Groups []string `json:"groups"`
	Suites []string `json:"suites"`
	// HTTP3 enables HTTP/3 over QUIC as well, on UDP port 443.
	HTTP3    bool     `json:"http3"`
	Compress []string `json:"compress"`
	// Restrict limits responses to requests for one of Names. Without it,
	// the web server responds to every name and address that reaches it.
	Restrict bool     `json:"restrict"`
	Names    []string `json:"names"`
}

// Updates is the schedule for automatic update runs.
type Updates struct {
	Automatic bool `json:"automatic"`
	// Hour is the hour of the day, in the container's time zone, after which
	// the run starts on each of Days.
	Hour int `json:"hour"`
	// Delay is the maximum number of minutes a scheduled run waits before it
	// starts. The run picks the delay at random, so the installations of one
	// release do not all reach the mirrors at once. It is one of Delays.
	Delay int      `json:"delay"`
	Days  []string `json:"days"`
}

// Format is the request format version that this release reads and writes.
// A release that adds something to the request that an older release would
// need to understand increments it. The first format is 0 and is omitted
// from the file, so releases from before the version field existed can read
// what this release writes.
const Format = 0

// ErrNewer is returned for a request in a format newer than Format, which
// means the installation was rolled back to an older release. The request
// holds an Administrator's choices that this release cannot read, so
// neither the service nor root acts on it.
const ErrNewer = Problem("These settings were saved by a newer release of Belvedere than the one installed. No changes are applied and automatic updates are suspended until Belvedere is updated.")

// Request holds everything the service requests from root, in one file.
type Request struct {
	// Version is the format version of the request.
	Version int `json:"version,omitempty"`
	// Serial counts the changes, so root's status can name the request it
	// answers.
	Serial  int64   `json:"serial"`
	Web     Web     `json:"web"`
	Updates Updates `json:"updates"`
	// UpdateNow is the serial at which an update run was last requested.
	UpdateNow int64 `json:"update_now"`
	// Check is the serial at which a check for a newer release, which
	// changes nothing, was last requested.
	Check int64 `json:"check"`
}

func values(options []Option) []string {
	list := make([]string, len(options))
	for i, option := range options {
		list[i] = option.Value
	}
	return list
}

// Defaults returns the request of an unchanged installation: TLS 1.3 only,
// the post-quantum hybrid ahead of the classical groups, HTTP/1.1 and
// HTTP/2, responses for every name, and an update run every night after
// 02:00.
func Defaults() Request {
	return Request{
		Web: Web{
			Groups:   []string{"x25519mlkem768", "x25519", "secp256r1", "secp384r1"},
			Suites:   values(Suites),
			Compress: values(Encodings),
		},
		Updates: Updates{Automatic: true, Hour: 2, Delay: 30, Days: values(Days)},
	}
}

// pick returns the chosen values that are in the list, in list order and
// without duplicates, and reports whether every chosen value was in the
// list.
func pick(options []Option, chosen []string) ([]string, bool) {
	list := []string{}
	for _, option := range options {
		if slices.Contains(chosen, option.Value) {
			list = append(list, option.Value)
		}
	}
	for _, value := range chosen {
		if !slices.Contains(list, value) {
			return nil, false
		}
	}
	return list, true
}

// MaxNames is the maximum number of names the web server can be restricted
// to.
const MaxNames = 16

// Clean returns the choices in canonical form, or the problem with them.
func (w Web) Clean() (Web, error) {
	var ok bool
	if w.Groups, ok = pick(Groups, w.Groups); !ok {
		return w, Problem("Unknown key exchange group.")
	}
	if len(w.Groups) == 0 {
		return w, Problem("At least one key exchange group must be enabled.")
	}
	if w.Suites, ok = pick(Suites, w.Suites); !ok {
		return w, Problem("Unknown cipher suite.")
	}
	if w.TLS12 && len(w.Suites) == 0 {
		return w, Problem("At least one TLS 1.2 cipher suite must be enabled when TLS 1.2 is enabled.")
	}
	if w.Compress, ok = pick(Encodings, w.Compress); !ok {
		return w, Problem("Unknown compression method.")
	}
	names := []string{}
	for _, name := range w.Names {
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" || slices.Contains(names, name) {
			continue
		}
		if !ValidName(name) {
			return w, Problem("Invalid hostname or IPv4 address: \"" + name + "\". Omit https:// and any path, for example visitor.example.com.")
		}
		names = append(names, name)
		// The limit is checked inside the loop, so a list of any length
		// costs no more work than this.
		if len(names) > MaxNames {
			return w, Problem(fmt.Sprintf("A maximum of %d hostnames and addresses is allowed.", MaxNames))
		}
	}
	w.Names = names
	if w.Restrict && len(names) == 0 {
		return w, Problem("At least one hostname or address is required to restrict access.")
	}
	return w, nil
}

// ValidName reports whether name is a host name or an IPv4 address that may
// appear in the web server's configuration.
func ValidName(name string) bool {
	if ip := net.ParseIP(name); ip != nil {
		return ip.To4() != nil && !strings.Contains(name, ":")
	}
	return certs.ValidName(name) && !strings.Contains(name, "*")
}

// Clean returns the schedule in canonical form, or the problem with it.
func (u Updates) Clean() (Updates, error) {
	var ok bool
	if u.Days, ok = pick(Days, u.Days); !ok {
		return u, Problem("Unknown day of the week.")
	}
	if u.Hour < 0 || u.Hour > 23 {
		return u, Problem("Invalid start time.")
	}
	if !slices.Contains(Delays, u.Delay) {
		return u, Problem("Unknown random delay.")
	}
	if u.Automatic && len(u.Days) == 0 {
		return u, Problem("At least one day is required for automatic updates.")
	}
	return u, nil
}

// Clean returns the whole request in canonical form.
func (r Request) Clean() (Request, error) {
	var err error
	if r.Web, err = r.Web.Clean(); err != nil {
		return r, err
	}
	if r.Updates, err = r.Updates.Clean(); err != nil {
		return r, err
	}
	if r.Version < 0 || r.Version > Format || r.Serial < 0 || r.UpdateNow < 0 || r.UpdateNow > r.Serial || r.Check < 0 || r.Check > r.Serial {
		return r, Problem("Invalid request file: serial numbers are out of order.")
	}
	return r, nil
}

// Due reports whether the schedule starts a run now: it is on, today is one
// of its days, its hour has been reached, and no run has been started today.
// started is the date of the last scheduled start, as 2006-01-02.
func (u Updates) Due(now time.Time, started string) bool {
	day := Days[(int(now.Weekday())+6)%7].Value
	return u.Automatic && slices.Contains(u.Days, day) && now.Hour() >= u.Hour && started != now.Format(time.DateOnly)
}

// Next returns the time of the next scheduled run, or false if the schedule
// never starts one.
func (u Updates) Next(now time.Time) (time.Time, bool) {
	if !u.Automatic {
		return time.Time{}, false
	}
	for ahead := range 8 {
		day := now.AddDate(0, 0, ahead)
		at := time.Date(day.Year(), day.Month(), day.Day(), u.Hour, 0, 0, 0, now.Location())
		if at.After(now) && slices.Contains(u.Days, Days[(int(at.Weekday())+6)%7].Value) {
			return at, true
		}
	}
	return time.Time{}, false
}

// The paths of the web server's files, all three named in the
// configuration. The root job writes the certificate and the key; the service
// creates the socket.
const (
	CertificateFile = "/etc/visitor/tls/cert.pem"
	KeyFile         = "/etc/visitor/tls/key.pem"
	Socket          = "/run/visitor/visitor.sock"
)

// Caddyfile returns the web server's complete configuration for these
// choices, which must already be clean. deploy/caddy/Caddyfile is this text
// for the defaults, and a test checks that they match.
func (w Web) Caddyfile() string {
	var b strings.Builder
	b.WriteString(`# Caddy terminates TLS and hands every request to the service on its Unix
# socket. This text is made by the service's own code from the choices on the
# Web server page (internal/system): the file in the repository is what the
# defaults make, and an installation whose choices differ runs the same text
# with its own lines in the marked places.
#
# The security headers are set by the service, where its tests cover them.
# No request is logged, not even one that failed: a search's URL holds what
# an admin typed, which can be a visitor's name. The service's own log names
# the route instead.
{
	# No admin endpoint: nothing on the container can reconfigure Caddy. A
	# change to this file takes a restart, which root's own run does.
	admin off
	persist_config off
	# The certificate is two files. Caddy asks no certificate authority for
	# anything.
	auto_https off
	servers {
		# A choice: HTTP/3 as well, which opens UDP port 443.
		protocols h1 h2`)
	if w.HTTP3 {
		b.WriteString(" h3")
	}
	b.WriteString(`
	}
	log {
		output file /var/log/caddy/caddy.log {
			roll_size 10MiB
			roll_keep 5
		}
		# Caddy writes a request that ended in an error to this logger, with
		# its URL and its headers. No access log is configured, so this is
		# the only logger that would write a request down.
		exclude http.log.error
	}
}

https:// {
	tls ` + CertificateFile + ` ` + KeyFile + ` {
		# Choices: TLS 1.2 as well, the key exchange groups, and the cipher
		# suites of TLS 1.2.
		protocols `)
	if w.TLS12 {
		b.WriteString("tls1.2 ")
	}
	b.WriteString("tls1.3\n\t\tcurves " + strings.Join(w.Groups, " ") + "\n")
	if w.TLS12 {
		b.WriteString("\t\tciphers " + strings.Join(w.Suites, " ") + "\n")
	}
	b.WriteString("\t}\n")
	if w.Restrict {
		b.WriteString("\t# A choice: a request for any other name is not answered.\n\t@stranger not host " +
			strings.Join(w.Names, " ") + "\n\tabort @stranger\n")
	}
	if len(w.Compress) > 0 {
		b.WriteString("\tencode " + strings.Join(w.Compress, " ") + "\n")
	}
	b.WriteString(`	reverse_proxy unix/` + Socket + ` {
		# While the service starts again, for a release or a restore, a request
		# waits for it here and is answered by the new start: a tablet and a
		# page that follows an update run ride the restart out.
		lb_try_duration 15s
	}
}

http:// {
	redir https://{host}{uri} permanent
}
`)
	return b.String()
}

// The hand-over files, in the folder Folder of the data directory.
const (
	Folder      = "system"
	RequestFile = "request.json"
	// Offered is a certificate with its chain and its key, in one file, for
	// root to install. Root deletes it after reading it, whether or not it
	// was accepted.
	Offered = "offer.pem"
	// PendingKey and PendingCSR are a signing request that is waiting for
	// the CA's certificate. They never leave the folder.
	PendingKey = "pending.key"
	PendingCSR = "pending.csr"
	// MaxFile is the maximum size of any of these files.
	MaxFile = 1 << 20
)

// The files of root's response, in a folder the service can read but not
// write.
const (
	StatusFile = "system.json"
	// ServedFile is a copy of the certificate the web server serves, without
	// its key.
	ServedFile = "certificate.pem"
	// UpdateFile holds the notes of the last update run, one per line.
	UpdateFile = "status"
	// OutputFile holds the complete output of the running or the last update
	// run, as it was written. The Updates page shows it while the run is in
	// progress.
	OutputFile = "log"
)

// runEnded lists the suffixes, after the timestamp, of the last line of an
// update run's output: the four that a run of this release writes, and the
// two that a run of a release before 0.17 wrote (that run is the one that
// installs this release). Output without such a line belongs to a run that
// is in progress or that stopped without reporting.
var runEnded = []string{" Update completed", " Update failed", " Update check completed", " Update check failed",
	" the run ended, well", " the run ended, failed"}

// Ended reports whether a line of an update run's output is its last line.
func Ended(line string) bool {
	return slices.ContainsFunc(runEnded, func(end string) bool { return strings.HasSuffix(line, end) })
}

// Silence is the longest a running update run can go without writing a
// line: its longest quiet step is the minute it waits for a release server
// to respond. Older output without a final line belongs to a run that
// stopped.
const Silence = 10 * time.Minute

// Status is root's response to a request.
type Status struct {
	// Serial is the serial of the request this status answers.
	Serial int64 `json:"serial"`
	// At is when the root job first wrote this status. A run with nothing new
	// to report leaves the file unchanged.
	At time.Time `json:"at"`
	// Problem explains why the requested change is not in place. Root
	// restored the previous state.
	Problem string `json:"problem,omitempty"`
	// Caddy is the web server's version.
	Caddy string `json:"caddy,omitempty"`
	// Zone is the container's time zone, in which the schedule is read.
	Zone string `json:"zone,omitempty"`
	// Started is when the root job last started an update run or an update
	// check.
	Started time.Time `json:"started,omitzero"`
	// Repository is the web address of the repository the update run
	// follows, if it is on GitHub, where a release's changelog can be found.
	Repository string `json:"repository,omitempty"`
}

// ReadRequest parses a request strictly: an unknown field, any data after
// the request, or a choice outside the lists is an error. Both the service
// and root use it. A request that names no delay gets the default of 30
// minutes, because zero would mean no delay at all.
//
// The format version is read first, on its own. A request in a newer format
// is not read further, because the meaning of its fields is unknown here;
// ReadRequest returns ErrNewer.
func ReadRequest(text []byte) (Request, error) {
	var form struct {
		Version int `json:"version"`
	}
	if json.Unmarshal(text, &form) == nil && form.Version > Format {
		return Request{}, ErrNewer
	}
	request := Request{Updates: Updates{Delay: Defaults().Updates.Delay}}
	decoder := json.NewDecoder(bytes.NewReader(text))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		return Request{}, Problem("Invalid request file.")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return Request{}, Problem("Invalid request file.")
	}
	return request.Clean()
}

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

// Request returns the current request, or the defaults if there is no
// request or it cannot be read.
func (d *Desk) Request() Request {
	request, _ := d.stored()
	return request
}

// stored returns the request. If it returns the defaults because the file
// could not be parsed, it also returns the reason.
func (d *Desk) stored() (Request, error) {
	text, err := d.read(RequestFile)
	if err != nil {
		return Defaults(), nil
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
}

// Look reads the request and the status.
func (d *Desk) Look() State {
	return State{Request: d.Request(), Status: d.Status()}
}

// Waiting reports whether root has not yet answered the current request.
func (s State) Waiting() bool {
	return s.Request.Serial > 0 && s.Status.Serial < s.Request.Serial
}

// change applies edit to the request and stores it under the next serial.
func (d *Desk) change(edit func(*Request) error) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	// A request in a newer format is not overwritten with the defaults plus
	// one change. A damaged request is.
	request, err := d.stored()
	if errors.Is(err, ErrNewer) {
		return err
	}
	if err := edit(&request); err != nil {
		return err
	}
	request.Serial++
	request.Version = Format
	if request, err = request.Clean(); err != nil {
		return err
	}
	text, err := json.MarshalIndent(request, "", "\t")
	if err != nil {
		return err
	}
	return d.write(RequestFile, append(text, '\n'))
}

// SaveWeb requests the given web server settings.
func (d *Desk) SaveWeb(web Web) error {
	return d.change(func(r *Request) error { r.Web = web; return nil })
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

// Offer hands a certificate and its key to root in one file, so root never
// finds one without the other. The file is written before the request that
// announces it, and its first line names that request's serial. Root takes
// the file only together with a request it has not answered, and never
// while the request it names is still to come, so root's answer to the
// announcing request says what became of the certificate. The key stays in
// the data directory, which only the service can read, until the root job
// takes it: a few seconds, or as long as a running update run takes.
func (d *Desk) Offer(bundle *certs.Bundle) error {
	certificate, key, err := bundle.PEM()
	if err != nil {
		return err
	}
	return d.change(func(r *Request) error {
		return d.write(Offered, slices.Concat(fmt.Appendf(nil, "%s%d\n", announces, r.Serial+1), certificate, key))
	})
}

// announces starts the first line of an offered certificate's file, which
// ends with the serial of the request that announces the offer. A reader of
// PEM skips text in front of the first block.
const announces = "request "

// Announced returns the serial of the request that announces an offered
// certificate, or 0 for a file that names none.
func Announced(offer []byte) int64 {
	line, _, _ := bytes.Cut(offer, []byte("\n"))
	text, named := strings.CutPrefix(string(line), announces)
	serial, err := strconv.ParseInt(text, 10, 64)
	if !named || err != nil || serial < 0 {
		return 0
	}
	return serial
}

// Pending returns the signing request that is waiting for the CA's
// certificate, and its key.
func (d *Desk) Pending() (request []byte, key crypto.Signer, ok bool) {
	request, err := d.read(PendingCSR)
	if err != nil {
		return nil, nil, false
	}
	text, err := d.read(PendingKey)
	if err != nil {
		return nil, nil, false
	}
	key, err = certs.ReadKey(text)
	return request, key, err == nil
}

// SetPending stores a signing request and its key until the CA's
// certificate arrives.
func (d *Desk) SetPending(key crypto.Signer, request []byte) error {
	text, err := certs.KeyPEM(key)
	if err != nil {
		return err
	}
	return errors.Join(d.write(PendingKey, text), d.write(PendingCSR, request))
}

// DropPending deletes the signing request and its key.
func (d *Desk) DropPending() error {
	var errs []error
	for _, name := range []string{PendingKey, PendingCSR} {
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

// Status returns root's status. If there is none yet, it returns the zero
// value.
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

// Progress is the state of an update run or an update check.
type Progress struct {
	// Output is the output of the running or the last run. A run that is
	// starting has written nothing yet; the existing output belongs to the
	// previous run and is not shown as this run's.
	Output string
	// Busy reports a run that was requested and has not started yet, or a
	// run that is in progress.
	Busy bool
	// Starting reports a run that is starting and has not written a line
	// yet.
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
	// For output larger than MaxFile, only the end is shown, because that
	// is where the outcome is, starting at the first complete line.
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
	// The output belongs either to the previous run or to this run. If it
	// is this run's, the run is in progress until it writes its final line
	// or goes silent.
	before := info.ModTime().Before(status.Started)
	writing := !before && !Ended(last) && now.Sub(info.ModTime()) < Silence
	p.Busy = p.Busy || writing || before && starting
	p.Starting = p.Busy && (!writing || p.Output == "")
	if p.Starting {
		p.Output = ""
	}
	return p
}

// UpdateNotes returns the notes of the last update run, one per line. No
// file means that no run has finished yet. An error means the file cannot
// be read, which a healthy update never leaves behind.
func (d *Desk) UpdateNotes() ([]string, error) {
	text, err := d.answer(UpdateFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var lines []string
	for line := range strings.Lines(string(text)) {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	return lines, nil
}

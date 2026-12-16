// Package system is what an Administrator may ask of the container around
// the service: how the web server in front of it speaks TLS and which names
// it answers, which certificate it serves, and when the update run starts.
//
// The service is not root and changes none of that itself. It writes down
// what is wanted, as a few choices out of fixed lists, in a folder of its
// data directory. Root's own run (internal/apply, started by cron each
// minute) reads the choices, checks every one of them again, makes the
// configuration from them, and answers in a file the service reads. No text
// an Administrator typed reaches the web server's configuration other than
// a host name that passed ValidName.
package system

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/agentoranger/belvedere/internal/certs"
)

// Problem is a choice that was not taken, in words for the page.
type Problem = certs.Problem

// Option is one value of a fixed list, with what the page says about it.
type Option struct {
	Value string
	Label string
	Note  string
}

// Groups are the key exchange groups Caddy 2.11 takes, in the order the web
// server prefers them: the post-quantum hybrid, then the classical groups
// from the fastest to the slowest.
var Groups = []Option{
	{"x25519mlkem768", "X25519 with ML-KEM-768", "Recommended. Post-quantum hybrid. Supported by current browsers."},
	{"x25519", "X25519", "Classical. Fast. Supported by all current browsers."},
	{"secp256r1", "P-256", "For clients that do not support X25519."},
	{"secp384r1", "P-384", "Slower. Required by some compliance profiles."},
	{"secp521r1", "P-521", "Slowest. Rarely required."},
}

// Suites are the cipher suites of TLS 1.2 that Caddy 2.11 takes: forward
// secret, authenticated encryption, nothing else. TLS 1.3 has three suites
// of its own, all sound, which no server built with Go lets anyone choose.
var Suites = []Option{
	{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "ECDHE-ECDSA with AES-128-GCM", ""},
	{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "ECDHE-RSA with AES-128-GCM", ""},
	{"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "ECDHE-ECDSA with AES-256-GCM", ""},
	{"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "ECDHE-RSA with AES-256-GCM", ""},
	{"TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "ECDHE-ECDSA with ChaCha20-Poly1305", ""},
	{"TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "ECDHE-RSA with ChaCha20-Poly1305", ""},
}

// Encodings are the ways the web server may compress an answer, best first.
var Encodings = []Option{
	{"zstd", "Zstandard", "Smallest output and fastest. Used by browsers that support it."},
	{"gzip", "gzip", "Supported by all browsers."},
}

// Days are the days of the week, as the schedule names them.
var Days = []Option{
	{"mon", "Monday", ""}, {"tue", "Tuesday", ""}, {"wed", "Wednesday", ""}, {"thu", "Thursday", ""},
	{"fri", "Friday", ""}, {"sat", "Saturday", ""}, {"sun", "Sunday", ""},
}

// Delays are the most minutes a scheduled update run may wait before it
// starts, for an Administrator to choose among.
var Delays = []int{0, 15, 30, 60, 120}

// Web is how the web server speaks and whom it answers.
type Web struct {
	// TLS12 also takes TLS 1.2. TLS 1.3 is always on.
	TLS12 bool `json:"tls12"`
	// Groups and Suites are values of the lists above, in the lists' order.
	Groups []string `json:"groups"`
	Suites []string `json:"suites"`
	// HTTP3 also answers over QUIC, on UDP port 443.
	HTTP3    bool     `json:"http3"`
	Compress []string `json:"compress"`
	// Restrict answers only requests for one of Names. Without it the web
	// server answers under every name and address that reaches it.
	Restrict bool     `json:"restrict"`
	Names    []string `json:"names"`
}

// Updates is when the update run starts by itself.
type Updates struct {
	Automatic bool `json:"automatic"`
	// Hour is the hour of the day, on the container's clock, after which the
	// run starts on each of Days.
	Hour int `json:"hour"`
	// Delay is the most minutes a scheduled run waits before it starts. The
	// run picks the time at random, so that the installations of one release
	// do not all reach the mirrors at once. It is one of Delays.
	Delay int      `json:"delay"`
	Days  []string `json:"days"`
}

// Format is the form of the request this release writes and reads. A release
// that gives the request something an older one would have to understand
// raises it. The first form is 0 and is not written, so the releases from
// before the request named its form read what this one writes.
const Format = 0

// ErrNewer is a request in a form newer than Format: an installation that
// was set back to an older release. It holds someone's choices, and this
// release cannot read them, so neither side does anything with it.
const ErrNewer = Problem("These settings were saved by a newer release of Belvedere than the one installed. No changes are applied and automatic updates are suspended until Belvedere is updated.")

// Request is everything that is asked of root, as one file.
type Request struct {
	// Version is the form the request is written in.
	Version int `json:"version,omitempty"`
	// Serial counts the changes, so that root's answer names what it answers.
	Serial  int64   `json:"serial"`
	Web     Web     `json:"web"`
	Updates Updates `json:"updates"`
	// UpdateNow is the serial at which an update run was last asked for.
	UpdateNow int64 `json:"update_now"`
	// Check is the serial at which a look for a newer release, which changes
	// nothing, was last asked for.
	Check int64 `json:"check"`
}

func values(options []Option) []string {
	list := make([]string, len(options))
	for i, option := range options {
		list[i] = option.Value
	}
	return list
}

// Defaults is an installation nobody has changed: TLS 1.3 alone, the
// post-quantum hybrid ahead of the classical groups, HTTP/1.1 and HTTP/2,
// every name answered, and an update run each night after two.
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

// pick returns the chosen values that are in the list, in the list's order
// and once each, and whether every chosen value was one of the list's.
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

// MaxNames is how many names the web server can be held to.
const MaxNames = 16

// Clean returns the choices in their one form, or what is wrong with them.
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
		// Counted as they come: a list of any length costs no more than this.
		if len(names) > MaxNames {
			return w, Problem("A maximum of 16 hostnames and addresses is allowed.")
		}
	}
	w.Names = names
	if w.Restrict && len(names) == 0 {
		return w, Problem("At least one hostname or address is required to restrict access.")
	}
	return w, nil
}

// ValidName reports whether a text is a host name or an IPv4 address that
// may stand in the web server's configuration.
func ValidName(name string) bool {
	if ip := net.ParseIP(name); ip != nil {
		return ip.To4() != nil && !strings.Contains(name, ":")
	}
	return certs.ValidName(name) && !strings.Contains(name, "*")
}

// Clean returns the schedule in its one form, or what is wrong with it.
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

// Clean returns the whole request in its one form.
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
// of its days, its hour has come, and no run was started for today yet.
// started is the day of the last scheduled start, as 2006-01-02.
func (u Updates) Due(now time.Time, started string) bool {
	day := Days[(int(now.Weekday())+6)%7].Value
	return u.Automatic && slices.Contains(u.Days, day) && now.Hour() >= u.Hour && started != now.Format(time.DateOnly)
}

// Next returns when the schedule next starts a run, and false when it never
// does.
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

// Where the web server's files are, all three named by the configuration.
// Root's run writes the certificate and the key; the socket is the service's.
const (
	CertificateFile = "/etc/visitor/tls/cert.pem"
	KeyFile         = "/etc/visitor/tls/key.pem"
	Socket          = "/run/visitor/visitor.sock"
)

// Caddyfile returns the web server's whole configuration for these choices,
// which have to be clean. deploy/caddy/Caddyfile is this text for the
// defaults, and a test holds it to that.
func (w Web) Caddyfile() string {
	var b strings.Builder
	b.WriteString(`# Caddy terminates TLS and hands every request to the service on its Unix
# socket. This text is made by the service's own code from the choices on the
# Web server page (internal/system): the file in the repository is what the
# defaults make, and an installation whose choices differ runs the same text
# with its own lines in the marked places.
#
# The security headers are set by the service, where its tests cover them.
# No access log is kept: a search's URL holds what an admin typed, which can
# be a visitor's name. The service's own log names the route instead.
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

// The files of the hand-over, in the folder Folder of the data directory.
const (
	Folder      = "system"
	RequestFile = "request.json"
	// Offered is a certificate with its chain and its key, in one file, for
	// root to take. Root removes it once it has looked at it, taken or not.
	Offered = "offer.pem"
	// PendingKey and PendingCSR are a signing request that waits for its
	// authority's answer. They never leave the folder.
	PendingKey = "pending.key"
	PendingCSR = "pending.csr"
	// MaxFile is the most any of them holds.
	MaxFile = 1 << 20
)

// The files of root's answer, in a folder the service may read and not
// write.
const (
	StatusFile = "system.json"
	// ServedFile is a copy of the certificate the web server has, without
	// its key.
	ServedFile = "certificate.pem"
	// UpdateFile is what the last update run left: its notes, line by line.
	UpdateFile = "status"
	// OutputFile is everything the update run under way, or the last one,
	// wrote as it went: the Updates page shows it while the run works.
	OutputFile = "log"
)

// runEnded is what the line an update run ends its output with ends in,
// behind its time: one of the four a run of this release writes, or of the
// two a run of a release before 0.17 wrote, which is the run that brings
// this release in. A run whose output lacks it is under way, or stopped
// without a word.
var runEnded = []string{" Update completed", " Update failed", " Update check completed", " Update check failed",
	" the run ended, well", " the run ended, failed"}

// Ended reports whether a line of an update run's output is its last.
func Ended(line string) bool {
	return slices.ContainsFunc(runEnded, func(end string) bool { return strings.HasSuffix(line, end) })
}

// Silence is how long a run that is under way goes without writing a line,
// at the very most: its longest quiet step is the minute it waits for a
// release to answer. Output that is older and has no end is a run that
// stopped.
const Silence = 10 * time.Minute

// Status is root's answer.
type Status struct {
	// Serial is the request this answers.
	Serial int64 `json:"serial"`
	// At is when root's run first gave this answer: a run that has nothing
	// else to say leaves the file as it is.
	At time.Time `json:"at"`
	// Problem says why what was asked for is not in place. Root put back
	// what there was before.
	Problem string `json:"problem,omitempty"`
	// Caddy is the web server's version.
	Caddy string `json:"caddy,omitempty"`
	// Zone is the container's clock, which the schedule is read on.
	Zone string `json:"zone,omitempty"`
	// Started is when an update run, or a look for an update, was last started
	// from here.
	Started time.Time `json:"started,omitzero"`
	// Repository is the web address of the repository the update run
	// follows, where that is one on GitHub: a release's changelog is there.
	Repository string `json:"repository,omitempty"`
}

// ReadRequest reads a request, strictly: an unknown field, anything after
// the request or a choice outside the lists is an error. Both sides read
// with it. A request that names no delay has the default, the half hour:
// zero would mean no delay at all.
//
// The form is read first and by itself. Of a newer one nothing else is
// read, since what its fields mean is not known here: it is ErrNewer.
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
	// mu makes a change read, count and write as one.
	mu sync.Mutex
}

// Open returns the service's side. root is the data directory, and answers
// the folder root's run answers in.
func Open(root *os.Root, answers string) (*Desk, error) {
	if err := root.MkdirAll(Folder, 0o700); err != nil {
		return nil, err
	}
	return &Desk{root: root, answers: answers}, nil
}

func (d *Desk) read(name string) ([]byte, error) {
	return d.root.ReadFile(filepath.Join(Folder, name))
}

// write puts a file in place whole or not at all, and on the disk before it
// has its name: a file cut short by a power cut would read as no request.
func (d *Desk) write(name string, body []byte) error {
	path := filepath.Join(Folder, name)
	file, err := d.root.OpenFile(path+".new", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = file.Write(body)
	if err = errors.Join(err, file.Sync(), file.Close()); err != nil {
		return err
	}
	return d.root.Rename(path+".new", path)
}

// Request returns what is asked for now. With no request, or one that
// cannot be read, that is the defaults: root's run reads it the same way.
func (d *Desk) Request() Request {
	request, _ := d.stored()
	return request
}

// stored is the request and why it is the defaults, where it is those
// because the file could not be read.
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

// Waiting reports whether root has yet to answer the request as it is now.
func (d *Desk) Waiting() bool {
	request := d.Request()
	return request.Serial > 0 && d.Status().Serial < request.Serial
}

// change stores the request after edit changed it, under the next serial.
func (d *Desk) change(edit func(*Request) error) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	// A request this release cannot read for its age is not written over
	// with the defaults and one change. A damaged one is.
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

// SaveWeb asks for the web server's choices.
func (d *Desk) SaveWeb(web Web) error {
	return d.change(func(r *Request) error { r.Web = web; return nil })
}

// SaveUpdates asks for the schedule.
func (d *Desk) SaveUpdates(updates Updates) error {
	return d.change(func(r *Request) error { r.Updates = updates; return nil })
}

// UpdateNow asks for an update run at once.
func (d *Desk) UpdateNow() error {
	return d.change(func(r *Request) error { r.UpdateNow = r.Serial + 1; return nil })
}

// CheckNow asks for a look at whether there is anything newer, which
// changes nothing.
func (d *Desk) CheckNow() error {
	return d.change(func(r *Request) error { r.Check = r.Serial + 1; return nil })
}

// Offer hands a certificate and its key to root, as one file, so that root
// never finds the one without the other. The key is in the data directory,
// which only the service reads, until root's run has taken it: seconds, or
// as long as an update run that is under way takes.
func (d *Desk) Offer(bundle *certs.Bundle) error {
	certificate, key, err := bundle.PEM()
	if err != nil {
		return err
	}
	return d.change(func(*Request) error {
		return d.write(Offered, append(certificate, key...))
	})
}

// Pending returns the signing request that waits for its answer, and its
// key.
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

// SetPending keeps a signing request and its key until the answer comes.
func (d *Desk) SetPending(key crypto.Signer, request []byte) error {
	text, err := certs.KeyPEM(key)
	if err != nil {
		return err
	}
	return errors.Join(d.write(PendingKey, text), d.write(PendingCSR, request))
}

// DropPending forgets the signing request and its key.
func (d *Desk) DropPending() error {
	var errs []error
	for _, name := range []string{PendingKey, PendingCSR} {
		if err := d.root.Remove(filepath.Join(Folder, name)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// answer reads one of root's files. A link there leads nowhere else.
func (d *Desk) answer(name string) ([]byte, error) {
	file, err := os.OpenInRoot(d.answers, name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return io.ReadAll(io.LimitReader(file, MaxFile))
}

// Status returns root's answer. No answer yet is the zero value.
func (d *Desk) Status() Status {
	var status Status
	if text, err := d.answer(StatusFile); err == nil {
		// A file that does not parse is no answer.
		_ = json.Unmarshal(text, &status)
	}
	return status
}

// Served returns the certificate the web server has, and the chain it sends
// with it. Nothing is returned until root's run has copied it.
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

// Progress is where an update run, or a look for an update, stands.
type Progress struct {
	// Output is what the run under way, or the last one, wrote. A run that
	// is on its way has written nothing yet: what is there is the last
	// run's, and is not shown as this one's.
	Output string
	// Busy is a run that was asked for and has yet to start, or one that is
	// under way.
	Busy bool
	// Starting is a run that is on its way and has yet to write a line.
	Starting bool
}

// Progress reads the run's output and says whether a run is under way.
func (d *Desk) Progress(now time.Time) Progress {
	var p Progress
	request, status := d.Request(), d.Status()
	// Asked for, and root's run has yet to look.
	p.Busy = request.UpdateNow > status.Serial || request.Check > status.Serial
	// Started a moment ago, the run has yet to begin its output.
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
	// A run that wrote more than a page holds is shown by its end, where
	// the outcome is, from the first whole line on.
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
	// The output is still the run's before, or this run's: then the run is
	// under way until it wrote its end, or went silent.
	before := info.ModTime().Before(status.Started)
	writing := !before && !Ended(last) && now.Sub(info.ModTime()) < Silence
	p.Busy = p.Busy || writing || before && starting
	p.Starting = p.Busy && (!writing || p.Output == "")
	if p.Starting {
		p.Output = ""
	}
	return p
}

// UpdateNotes returns what the last update run left, line by line. No file
// means that no run has finished yet. An error is a file that cannot be
// read, which is not what a healthy update leaves.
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

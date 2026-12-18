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
// except a host name that passed Web.Clean.
package system

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/web"
)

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
const ErrNewer = web.Problem("These settings were saved by a newer release of Belvedere than the one installed. No changes are applied and automatic updates are suspended until Belvedere is updated.")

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

// maxNames is the maximum number of names the web server can be restricted
// to.
const maxNames = 16

// Clean returns the choices in canonical form, or the problem with them.
func (w Web) Clean() (Web, error) {
	var ok bool
	if w.Groups, ok = pick(Groups, w.Groups); !ok {
		return w, web.Problem("Unknown key exchange group.")
	}
	if len(w.Groups) == 0 {
		return w, web.Problem("At least one key exchange group must be enabled.")
	}
	if w.Suites, ok = pick(Suites, w.Suites); !ok {
		return w, web.Problem("Unknown cipher suite.")
	}
	if w.TLS12 && len(w.Suites) == 0 {
		return w, web.Problem("At least one TLS 1.2 cipher suite must be enabled when TLS 1.2 is enabled.")
	}
	if w.Compress, ok = pick(Encodings, w.Compress); !ok {
		return w, web.Problem("Unknown compression method.")
	}
	names := []string{}
	for _, name := range w.Names {
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" || slices.Contains(names, name) {
			continue
		}
		if !validName(name) {
			return w, web.Problem("Invalid hostname or IPv4 address: \"" + name + "\". Omit https:// and any path, for example visitor.example.com.")
		}
		names = append(names, name)
		// The limit is checked inside the loop, so a list of any length
		// costs no more work than this.
		if len(names) > maxNames {
			return w, web.Problem(fmt.Sprintf("A maximum of %d hostnames and addresses is allowed.", maxNames))
		}
	}
	w.Names = names
	if w.Restrict && len(names) == 0 {
		return w, web.Problem("At least one hostname or address is required to restrict access.")
	}
	return w, nil
}

// validName reports whether name is a host name or an IPv4 address that may
// appear in the web server's configuration. An IPv4 address consists of
// digits and dots, as a host name may. No host name contains a colon, which
// rules out an IPv6 address, and a certificate's wildcard is not a name the
// web server can match.
func validName(name string) bool {
	return certs.ValidName(name) && !strings.Contains(name, "*")
}

// Clean returns the schedule in canonical form, or the problem with it.
func (u Updates) Clean() (Updates, error) {
	var ok bool
	if u.Days, ok = pick(Days, u.Days); !ok {
		return u, web.Problem("Unknown day of the week.")
	}
	if u.Hour < 0 || u.Hour > 23 {
		return u, web.Problem("Invalid start time.")
	}
	if !slices.Contains(Delays, u.Delay) {
		return u, web.Problem("Unknown random delay.")
	}
	if u.Automatic && len(u.Days) == 0 {
		return u, web.Problem("At least one day is required for automatic updates.")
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
	// No page sends such a request. The root job reports it, after "Failed to
	// read the request: ", as it reports a file that is no request.
	if r.Version < 0 || r.Version > Format || r.Serial < 0 || r.UpdateNow < 0 || r.UpdateNow > r.Serial || r.Check < 0 || r.Check > r.Serial {
		return r, web.Problem("the serial numbers in the request file are out of order.")
	}
	return r, nil
}

// dayOf returns the value in Days of a time's day of the week. Days begins
// with Monday, and a time's weekday counts from Sunday.
func dayOf(at time.Time) string {
	return Days[(int(at.Weekday())+6)%7].Value
}

// Due reports whether the schedule starts a run now: it is on, today is one
// of its days, its hour has been reached, and no run has been started today.
// started is the date of the last scheduled start, as 2006-01-02.
func (u Updates) Due(now time.Time, started string) bool {
	return u.Automatic && slices.Contains(u.Days, dayOf(now)) && now.Hour() >= u.Hour && started != now.Format(time.DateOnly)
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
		if at.After(now) && slices.Contains(u.Days, dayOf(at)) {
			return at, true
		}
	}
	return time.Time{}, false
}

// The hand-over files, in the folder Folder of the data directory.
const (
	Folder      = "system"
	RequestFile = "request.json"
	// Offered is a certificate with its chain and its key, in one file, for
	// root to install. Root deletes it after reading it, whether or not it
	// was accepted.
	Offered = "offer.pem"
	// pendingKey and pendingCSR are a signing request that is waiting for
	// the CA's certificate. They never leave the folder.
	pendingKey = "pending.key"
	pendingCSR = "pending.csr"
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
	// UpdateFile holds the outcome of the last update run, which Outcome
	// reads.
	UpdateFile = "status"
	// OutputFile holds the complete output of the running or the last update
	// run, as it was written. The Updates page shows it while the run is in
	// progress.
	OutputFile = "log"
)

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
		return Request{}, web.Problem("the request file is not valid.")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return Request{}, web.Problem("the request file is not valid.")
	}
	return request.Clean()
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
	serial, err := strconv.ParseUint(text, 10, 63)
	if !named || err != nil {
		return 0
	}
	return int64(serial)
}

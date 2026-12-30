// Package system defines the container settings an Administrator can change
// from the service: the web server's TLS settings and host names, the
// certificate it serves, when the update run starts, and how long the logs
// are kept.
//
// The service does not run as root and changes none of these itself. It
// writes the choices, from fixed lists and limits, to a folder in its data
// directory; the root job (internal/apply, run by cron every minute) validates
// each one again, generates the configuration and writes a status file the
// service reads. No text an Administrator typed reaches the web server's
// configuration, except a host name that passed Web.Clean.
//
// It also reads what the installation is made of, from the builds of the
// update run and the lists that the run leaves of what is newer.
package system

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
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

// Groups are the key exchange groups that Go's TLS stack implements: the
// post-quantum hybrids, then the classical groups from fastest to slowest.
// The order is only the page's: Go ignores it and picks a hybrid whenever the
// client supports one. The page offers only the names the installed Caddy
// accepts (Capabilities).
var Groups = []Option{
	{"x25519mlkem768", "X25519 + ML-KEM-768", ""},
	{"secp256r1mlkem768", "NIST P-256 + ML-KEM-768", "On a NIST curve."},
	{"secp384r1mlkem1024", "NIST P-384 + ML-KEM-1024", "On a NIST curve, at a higher security level."},
	{"x25519", "X25519 (Curve25519)", ""},
	{"secp256r1", "NIST P-256 (secp256r1)", ""},
	{"secp384r1", "NIST P-384 (secp384r1)", ""},
	{"secp521r1", "NIST P-521 (secp521r1)", ""},
}

// GroupName returns a group's name in the IANA TLS Supported Groups registry,
// which browsers and scanners show. Caddy's names are the registry's in
// lowercase.
func GroupName(value string) string {
	switch value {
	case "x25519mlkem768":
		return "X25519MLKEM768"
	case "secp256r1mlkem768":
		return "SecP256r1MLKEM768"
	case "secp384r1mlkem1024":
		return "SecP384r1MLKEM1024"
	}
	return value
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
	{"zstd", "Zstandard", "Preferred when supported."},
	{"gzip", "gzip", "Broad browser compatibility."},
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
	// PQC is the post-quantum mode (Modes), FIPS is FIPSRequired or empty,
	// and HTTP is HTTPOff, HTTPChallenges or empty. HeaderTimeout and
	// IdleTimeout are seconds from their lists. Each empty value keeps the
	// behaviour of a request saved before these existed.
	PQC           string `json:"pqc,omitempty"`
	FIPS          string `json:"fips,omitempty"`
	HTTP          string `json:"http,omitempty"`
	HeaderTimeout int    `json:"header_timeout,omitempty"`
	IdleTimeout   int    `json:"idle_timeout,omitempty"`
	// StrictSNI refuses a request whose Host header is not the server name
	// of its TLS connection.
	StrictSNI bool `json:"strict_sni,omitempty"`
	// NoHTTP1 and NoHTTP2 take HTTP/1.1 and HTTP/2 away from port 443, never
	// both: a client learns of HTTP/3 only over one of them. Port 80 answers
	// over HTTP/1.1 whatever they say.
	NoHTTP1 bool `json:"no_http1,omitempty"`
	NoHTTP2 bool `json:"no_http2,omitempty"`
	// HSTS is HSTSOn or HSTSOff, HSTSAge the header's max-age in seconds,
	// from HSTSAges, and HSTSSubdomains its includeSubDomains. Without HSTS
	// the other two are unset, and the header is web.EarlierHSTS; the choices
	// that amount to that header are stored in this form, so that saving
	// them changes nothing. HSTSOff keeps the other two for the page.
	HSTS           string `json:"hsts,omitempty"`
	HSTSAge        int    `json:"hsts_age,omitempty"`
	HSTSSubdomains bool   `json:"hsts_subdomains,omitempty"`
	// AdminRestrict limits the staff pages, and KioskRestrict the kiosk's
	// page and its API, to clients whose address is in the list beside it:
	// addresses and CIDR ranges as Networks writes them. A list is kept while
	// its audience is open to all networks.
	AdminRestrict bool     `json:"admin_restrict,omitempty"`
	AdminNetworks []string `json:"admin_networks,omitempty"`
	KioskRestrict bool     `json:"kiosk_restrict,omitempty"`
	KioskNetworks []string `json:"kiosk_networks,omitempty"`
	// TrustProxies has the web server take the client's address from the
	// X-Forwarded-For header of a request that one of Proxies sent. Without
	// it the client is the connection's address, whatever a header says.
	TrustProxies bool     `json:"trust_proxies,omitempty"`
	Proxies      []string `json:"proxies,omitempty"`
	// Listen is ListenIPv4, ListenIPv6, ListenSelected or empty, which is
	// every address of the container. Addresses are the selected ones, kept
	// while another choice is made.
	Listen    string   `json:"listen,omitempty"`
	Addresses []string `json:"addresses,omitempty"`
	// Split gives each listed hostname to one audience: AdminNames serve the
	// staff pages alone and KioskNames the kiosk alone, and together they are
	// Names. Both lists are kept while the hostnames are not separate.
	Split      bool     `json:"split,omitempty"`
	AdminNames []string `json:"admin_names,omitempty"`
	KioskNames []string `json:"kiosk_names,omitempty"`
	// Clients is the client authentication of hostnames that serve both
	// audiences, and AdminClients and KioskClients that of each audience's
	// hostnames while they are separate: ClientsOptional, ClientsRequired or
	// empty. Authorities are the CA certificates that a client's certificate
	// is verified against, each with where it is trusted.
	Clients      string      `json:"clients,omitempty"`
	AdminClients string      `json:"admin_clients,omitempty"`
	KioskClients string      `json:"kiosk_clients,omitempty"`
	Authorities  []Authority `json:"authorities,omitempty"`
}

// Updates is the schedule for automatic update runs.
type Updates struct {
	Automatic bool `json:"automatic"`
	// Hour is the hour of the day, in the container's time zone, after which
	// the run starts on each of Days.
	Hour int `json:"hour"`
	// Delay is the maximum number of minutes a scheduled run waits before it
	// starts. The root job picks the wait at random, so the installations of
	// one release do not all reach the mirrors at once. It is one of Delays.
	Delay int      `json:"delay"`
	Days  []string `json:"days"`
}

// Format is the newest request format this release reads and writes; a
// release that adds something an older release would need to understand
// increments it. A request records the lowest format that holds it
// (Request.needs), and format 0 is omitted from the file, so a request that
// uses nothing new stays readable by earlier releases.
//
// Format 1 adds the post-quantum and FIPS modes, the HTTP listener, the two
// timeouts, the browser's confirmation, the retry, and the choices for
// certificates from Let's Encrypt. Format 2 adds the logs' retention period.
// Format 3 adds port 80 for challenges only, the matching server name, the
// HSTS header, the two requests of the Verification card, the networks of
// each audience, the trusted proxies, the listening addresses, separate
// hostnames for the two audiences, client certificates, an IPv6 address
// among the hostnames, the key algorithms other than the default, and
// certificates from a CA that names no subscriber agreement. Format 4 adds
// HTTP/1.1 and HTTP/2 as choices.
const Format = 4

// ErrNewer is returned for a request in a format newer than Format, as after
// a rollback to an older release. Neither the service nor root acts on it.
const ErrNewer = web.Problem("These settings were saved by a newer release of Belvedere than the one installed. No change is applied and no update runs until that release is installed again from the console.")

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
	// Confirm is the serial of the change that a browser confirmed over a
	// connection made under it. A change that can shut a browser out waits
	// for it (Effective.Narrows).
	Confirm int64 `json:"confirm,omitempty"`
	// Retry is the serial at which the same web choices were saved again,
	// which asks the root job to try choices it tried already.
	Retry int64 `json:"retry,omitempty"`
	// ACME holds the choices for certificates from Let's Encrypt.
	ACME ACME `json:"acme,omitzero"`
	// LogDays is how many days the service log and the update log are kept,
	// or 0 to leave the period in force (Status.LogDays) as it is.
	LogDays int `json:"log_days,omitempty"`
	// VerifyNow is the serial at which a fresh proof of what the web server
	// serves was last requested, and RefreshNow the serial at which the web
	// server's program was last to be asked again what it can do. Neither
	// changes the web server.
	VerifyNow  int64 `json:"verify_now,omitempty"`
	RefreshNow int64 `json:"refresh_now,omitempty"`
}

// Values returns the values of a list of options.
func Values(options []Option) []string {
	list := make([]string, len(options))
	for i, option := range options {
		list[i] = option.Value
	}
	return list
}

// Defaults returns the request of an unchanged installation: TLS 1.3 only,
// the post-quantum hybrid ahead of the classical groups, HTTP/1.1 and
// HTTP/2, responses for every name, HSTS for one year without subdomains,
// and an update run every night after 02:00. An installation that an earlier
// release set up keeps that release's header instead (Web.Earlier).
func Defaults() Request {
	r := Request{
		Web: Web{
			Groups:   []string{"x25519mlkem768", "x25519", "secp256r1", "secp384r1"},
			Suites:   Values(Suites),
			Compress: Values(Encodings),
			HSTS:     HSTSOn,
			HSTSAge:  31536000,
		},
		Updates: Updates{Automatic: true, Hour: 2, Delay: 30, Days: Values(Days)},
	}
	r.Version = r.needs()
	return r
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
	if err := w.checkModes(); err != nil {
		return w, err
	}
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
	names, err := hostnames("Hostnames and IP addresses", w.Names)
	if err != nil {
		return w, err
	}
	// The list of an installation without one is stored as an empty list,
	// as every release has stored it.
	if w.Names = names; names == nil {
		w.Names = []string{}
	}
	if w.Restrict && len(names) == 0 {
		return w, web.Problem("At least one hostname or address is required to restrict access.")
	}
	// A client names no server for an address, so no request for a listed
	// address could match its connection's server name.
	if at := slices.IndexFunc(names, Address); w.Restrict && w.StrictSNI && at >= 0 {
		return w, web.Problem("Require matching TLS server name (SNI) refuses every request for the address " + names[at] +
			": a client sends no server name for an address. Remove the address from the list, or clear the requirement.")
	}
	if w.StrictTransport() == web.EarlierHSTS {
		w = w.Earlier()
	}
	return w.cleanNetworks()
}

// hostnames returns a list of hostnames and addresses in canonical form,
// without duplicates and nil for none, or the problem with an entry. what
// names the list as the page does: two of the three are checked while their
// fields are out of view.
func hostnames(what string, list []string) ([]string, error) {
	var names []string
	for _, name := range list {
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" || slices.Contains(names, name) {
			continue
		}
		// An IPv6 address is taken with or without the brackets that a URL
		// has around it, and kept as net/netip writes it, which is how a
		// browser sends it. The parser of host names is shared with outbound
		// destinations and stays as it is.
		if address, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(name, "["), "]")); err == nil && address.Is6() && address.Zone() == "" {
			name = address.Unmap().String()
		} else if !certs.HostName(name) {
			return nil, web.Problem(what + ": invalid hostname or IP address \"" + name + "\". Omit https://, the port, and any path, for example visitor.example.com.")
		}
		if slices.Contains(names, name) {
			continue
		}
		names = append(names, name)
		// The limit is checked inside the loop, so a list of any length
		// costs no more work than this.
		if len(names) > maxNames {
			return nil, web.Problem(fmt.Sprintf("%s: a maximum of %d hostnames and addresses is allowed.", what, maxNames))
		}
	}
	return names, nil
}

// cleanNetworks checks the choices about addresses: who may send requests,
// whose word names the client, and where the web server listens. An empty
// list is stored as none, so that choices which were never made read the same
// in every form.
func (w Web) cleanNetworks() (Web, error) {
	for _, list := range []struct {
		what    string
		entries *[]string
		needed  bool
	}{
		{"Admin networks", &w.AdminNetworks, w.AdminRestrict},
		{"Kiosk networks", &w.KioskNetworks, w.KioskRestrict},
		{"Trusted proxies", &w.Proxies, w.TrustProxies},
	} {
		clean, err := Networks(list.what, *list.entries)
		switch {
		case err != nil:
			return w, err
		case list.needed && len(clean) == 0:
			return w, web.Problem(list.what + ": at least one address or network is required.")
		}
		if *list.entries = clean; len(clean) == 0 {
			*list.entries = nil
		}
	}
	// Whoever is trusted here names the client of every request it sends: a
	// range of every address would let any client name itself.
	if all := Universal(w.Proxies); all != "" {
		return w, web.Problem("Trusted proxies: " + all + " is every address. List the addresses of the proxies themselves.")
	}
	if w.Listen != "" && w.Listen != ListenIPv4 && w.Listen != ListenIPv6 && w.Listen != ListenSelected {
		return w, web.Problem("Unknown choice of listening addresses.")
	}
	addresses, err := listening(w.Addresses)
	switch {
	case err != nil:
		return w, err
	case w.Listen == ListenSelected && len(addresses) == 0:
		return w, web.Problem("At least one address is required to listen on selected addresses.")
	}
	if w.Addresses = addresses; len(addresses) == 0 {
		w.Addresses = nil
	}
	return w.cleanHosts()
}

// Address reports whether a name of the list is an IP address, for which a
// TLS client sends no server name.
func Address(name string) bool {
	_, err := netip.ParseAddr(name)
	return err == nil
}

// HTTP01 reports whether certificates from Let's Encrypt are set up with
// HTTP-01 validation, which the certificate authority makes on port 80.
func (a ACME) HTTP01() bool {
	return a.Name != "" && a.Method == MethodHTTP
}

// PortClosed is why choices with port 80 disabled and HTTP-01 validation
// cannot both be saved. Each of the two pages names the other, on which one
// of the two is changed first.
const PortClosed = web.Problem("Let's Encrypt validates the hostname by HTTP-01, which requires port 80. " +
	"On the Web Server page, select Redirect to HTTPS or ACME challenges only for port 80. " +
	"To disable port 80, first select another validation method on the TLS Certificate page, or disable Let's Encrypt there.")

// Conflicts returns why the web server's choices and those for certificates
// from Let's Encrypt cannot both be saved: PortClosed, SplitOrdered for
// separate hostnames beside an order for one, both, or none. The service
// saves no such pair, and the root job applies none.
func (r *Request) Conflicts() []web.Problem {
	var both []web.Problem
	if r.Web.HTTP == HTTPOff && r.ACME.HTTP01() {
		both = append(both, PortClosed)
	}
	if r.Web.Split && r.ACME.Name != "" {
		both = append(both, SplitOrdered)
	}
	return both
}

// conflict returns the first of Conflicts as the error of a change, or nil.
func (r *Request) conflict() error {
	if both := r.Conflicts(); len(both) > 0 {
		return both[0]
	}
	return nil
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

// CheckLogDays returns the problem with a retention period for the logs. The
// lower limit keeps the recent log, which would otherwise be deleted by root
// for whoever holds an Administrator's session.
func CheckLogDays(days int) error {
	if days < 30 || days > 3650 {
		return web.Problem("Log retention period must be a whole number of days from 30 to 3,650.")
	}
	return nil
}

// Clean returns the whole request in canonical form.
func (r Request) Clean() (Request, error) {
	// The format is judged on the request as it is stored, which is how the
	// release that wrote it judged it: this release reads the word of an
	// earlier one for a key as its own, which that release would not read.
	held := r.needs()
	var err error
	if r.Web, err = r.Web.Clean(); err != nil {
		return r, err
	}
	if r.Updates, err = r.Updates.Clean(); err != nil {
		return r, err
	}
	if r.ACME, err = r.ACME.Clean(); err != nil {
		return r, err
	}
	if r.LogDays != 0 {
		if err := CheckLogDays(r.LogDays); err != nil {
			return r, err
		}
	}
	// No page sends such a request. The root job reports it, after "Failed to
	// read the saved settings: ", as it reports a file that is no request.
	counted := []int64{r.Confirm, r.Retry, r.UpdateNow, r.Check, r.ACME.Test, r.ACME.Renew, r.VerifyNow, r.RefreshNow}
	if r.Version < held || r.Version > Format || r.Serial < 0 || slices.ContainsFunc(counted, func(at int64) bool { return at < 0 || at > r.Serial }) {
		return r, web.Problem("the serial numbers in the request file are out of order.")
	}
	return r, nil
}

// needs returns the lowest request format that holds the request.
func (r Request) needs() int {
	w := r.Web
	switch {
	case w.NoHTTP1 || w.NoHTTP2:
		return 4
	case w.HTTP == HTTPChallenges || w.StrictSNI || w.HSTS != "" || r.VerifyNow != 0 || r.RefreshNow != 0,
		w.AdminRestrict || w.KioskRestrict || w.TrustProxies || w.Listen != "",
		len(w.AdminNetworks)+len(w.KioskNetworks)+len(w.Proxies)+len(w.Addresses) > 0,
		w.Split || w.Clients != "" || w.AdminClients != "" || w.KioskClients != "",
		len(w.AdminNames)+len(w.KioskNames)+len(w.Authorities) > 0,
		// A release before format 3 reads neither as valid, and would take the
		// request for a damaged one, which the next change overwrites: a word
		// of this release for a key algorithm, certificates without an
		// accepted agreement, and an IPv6 address among the hostnames, which
		// alone holds a colon.
		r.ACME.Key != "" && r.ACME.Key != EarlierRSA, r.ACME.On && r.ACME.Terms == "",
		slices.ContainsFunc(w.Names, func(name string) bool { return strings.Contains(name, ":") }):
		return 3
	case r.LogDays != 0:
		return 2
	case w.PQC != "" || w.FIPS != "" || w.HTTP != "" || w.HeaderTimeout != 0 || w.IdleTimeout != 0 || r.Confirm != 0 || r.Retry != 0 || r.ACME.on():
		return 1
	}
	return 0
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

// Unstarted is the started of Due before the root job's first run, which
// takes a day whose hour has passed as started, so that an installation does
// not update in the minute the root job first runs on it.
func (u Updates) Unstarted(now time.Time) string {
	if now.Hour() >= u.Hour {
		return now.Format(time.DateOnly)
	}
	return ""
}

// Next returns when the schedule next starts a run, with the same started: the
// next minute if one is due, since the root job takes it up then. It returns
// false if none starts within 15 days: the only day of a schedule may have had
// its run, or lack the hour, and the next is a week later. It asks Due for each
// quarter of an hour, at which the hours of every time zone begin, because a
// night that sets the clocks forward may skip the start time.
func (u Updates) Next(now time.Time, started string) (time.Time, bool) {
	for at := now.Truncate(time.Minute).Add(time.Minute); at.Sub(now) <= 15*24*time.Hour; at = at.Truncate(15 * time.Minute).Add(15 * time.Minute) {
		if u.Due(at, started) {
			return at, true
		}
	}
	return time.Time{}, false
}

// Waited reports whether the run of day, which waits for its random delay
// until due, starts now. day is the started of Due. A run that could not start
// at due, as while the container was off, starts later on that day, and after
// midnight only within an hour of due, since the schedule may not name the new
// day.
func (u Updates) Waited(now time.Time, day string, due time.Time) bool {
	return u.Automatic && !due.IsZero() && !now.Before(due) && (day == now.Format(time.DateOnly) || now.Sub(due) < time.Hour)
}

// The hand-over files, in the folder Folder of the data directory.
const (
	Folder      = "system"
	RequestFile = "request.json"
	// Offered is a certificate with its chain and its key, in one file, for
	// root to install. Root deletes it after reading it, whether or not it
	// was accepted.
	Offered = "offer.pem"
	// pendingKey and pendingCSR are a signing request whose certificate is
	// not in force yet. They never leave the folder.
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
	// ConfigFile is a copy of the configuration that the web server runs,
	// which the root job generated and holds no secret.
	ConfigFile = "Caddyfile"
	// UpdateFile holds the outcome of the last update run, which Outcome
	// reads.
	UpdateFile = "status"
	// OutputFile holds the complete output of the running or the last update
	// run, which the Updates page shows while the run is in progress.
	OutputFile = "log"
)

// Status is root's response to a request.
type Status struct {
	// Serial is the serial of the request this status answers.
	Serial int64 `json:"serial"`
	// At is when the root job first wrote this status. A run with nothing new
	// to report leaves the file unchanged.
	At time.Time `json:"at"`
	// Problem is what this run could not do, and then why the last web server
	// change is not in place; root restored the previous state. The second
	// part stays until another change is made, and Since is when it arose: zero
	// if there is none, or if it is from before that time was kept.
	Problem string    `json:"problem,omitempty"`
	Since   time.Time `json:"since,omitzero"`
	// Zone is the container's time zone, in which the schedule is read.
	Zone string `json:"zone,omitempty"`
	// Started is when the root job last started an update run or an update
	// check, and Updated when it last started an update run.
	Started time.Time `json:"started,omitzero"`
	Updated time.Time `json:"updated,omitzero"`
	// Scheduled is the date on which the schedule last started a run, which
	// its next start depends on (Updates.Next). Due is when the random delay
	// of that run ends, for as long as it has not started (Updates.Waited).
	Scheduled string    `json:"scheduled,omitempty"`
	Due       time.Time `json:"due,omitzero"`
	// Repository is the web address of the repository the update run
	// follows, if it is on GitHub, where a release's changelog can be found.
	Repository string `json:"repository,omitempty"`
	// Web is what the root job knows of the web server beyond its version.
	Web WebState `json:"web,omitzero"`
	// ACME is the report on certificates from Let's Encrypt.
	ACME ACMEState `json:"acme,omitzero"`
	// LogDays is how many days the logs are kept.
	LogDays int `json:"log_days,omitempty"`
}

// Alert raises and clears the alerts about the web server as this report has
// it.
func (s Status) Alert(alerts *web.Alerts, now time.Time) {
	alerts.Set(web.ACMEFailed, s.ACME.Failed(now))
	alerts.Set(web.CertificateExpiring, s.Web.Expiring)
	alerts.Set(web.TLSFailed, s.Web.Verified != nil && s.Web.Verified.Problem != "")
}

// WebState is the root job's report on the web server: what the installed
// program can do, what is in force, and what a connection to it showed.
type WebState struct {
	Capabilities Capabilities `json:"capabilities,omitzero"`
	// Active holds the choices in force: the defaults if none were made, in
	// the FIPS mode the web server starts in. A change that was refused,
	// rolled back or not confirmed leaves the previous choices here, while
	// the request still holds the new ones.
	Active *Web `json:"active,omitempty"`
	// Pending is a change in force that waits for a browser's confirmation
	// until Deadline, after which the root job restores those before it.
	Pending *Pending `json:"pending,omitempty"`
	// Verified is the last connection that checked the served certificate
	// and policy.
	Verified *Verification `json:"verified,omitempty"`
	// Expiring reports a served certificate within its warning period
	// (certs.Expiring, or a fifth of a shorter lifetime).
	Expiring bool `json:"expiring,omitempty"`
}

// Pending is a change that waits for a browser's confirmation.
type Pending struct {
	Serial   int64     `json:"serial"`
	Deadline time.Time `json:"deadline"`
}

// Verification is what the root job's connections to the web server
// showed. Problem names the first check that failed; without one, every
// check passed.
type Verification struct {
	At time.Time `json:"at"`
	// Version, Group and Suite are what a client that offered the full
	// policy negotiated, and Fingerprint the SHA-256 of the leaf served.
	Version     string `json:"version,omitempty"`
	Group       string `json:"group,omitempty"`
	Suite       string `json:"suite,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	// Checks counts the TLS handshakes made and Requests the HTTP requests,
	// refusals included.
	Checks   int `json:"checks"`
	Requests int `json:"requests,omitempty"`
	// QUIC is what a connection over QUIC showed while HTTP/3 is on:
	// QUICPassed, or QUICUntested where the server has no client for one. A
	// connection that failed is the Problem.
	QUIC    string `json:"quic,omitempty"`
	Problem string `json:"problem,omitempty"`
}

// The values of Verification.QUIC.
const (
	QUICPassed   = "passed"
	QUICUntested = "untested"
)

// ReadRequest parses a request strictly: an unknown field, any data after
// the request, or a choice outside the lists is an error. Both the service
// and root use it. A request that names no delay gets the default of 30
// minutes, because zero would mean no delay at all. A request in a newer
// format, read first on its own, is not read further: ErrNewer.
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

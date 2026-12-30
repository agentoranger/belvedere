package admin

import (
	"cmp"
	"encoding/pem"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/system"
	"github.com/agentoranger/belvedere/internal/web"
)

// The pages for the web server, its certificate, the update run and the
// database file. The first three send a change request to the job that runs
// as root (the root job, internal/system) and show its response.

const certificatePath = "/admin/certificate"

// hostOf returns the host a request was sent to, without the port, and an
// IPv6 address without its brackets, as the list of hostnames holds it.
func hostOf(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		host = strings.TrimSuffix(strings.TrimPrefix(r.Host, "["), "]")
	}
	if address, err := netip.ParseAddr(host); err == nil {
		return address.Unmap().WithZone("").String()
	}
	return strings.ToLower(host)
}

// answer is the root job's response, as the pages that send it requests
// show it.
type answer struct {
	// Never marks an installation where the root job has not run yet.
	Never bool
	// Waiting marks a change the root job has not processed yet.
	Waiting bool
	// Problem is what failed, at When: the job goes on reporting a web server
	// change that failed until another one is made.
	Problem string
	When    string
	Caddy   string
	// Pending is a change in force that waits for a browser's confirmation
	// until Until.
	Pending *system.Pending
	Until   string
}

func (h *Handler) answer(r *http.Request, state system.State) answer {
	status := state.Status
	status.Alert(h.alerts, h.now())
	a := answer{Never: status.At.IsZero(), Waiting: state.Waiting(), Caddy: status.Caddy}
	if !a.Waiting {
		a.Problem = status.Problem
	}
	a.When = h.when(r, cmp.Or(status.Since, status.At))
	if p := status.Web.Pending; p != nil && !a.Waiting {
		a.Pending, a.Until = p, h.when(r, p.Deadline)
	}
	return a
}

// reload refreshes the page every two seconds while a change waits for the
// root job. The action's notice already mentioned the wait.
func (a answer) reload() int {
	if a.Waiting {
		return 2
	}
	return 0
}

// choice is one value of a fixed list. Off marks it unavailable: the web
// server refuses it, or with Open has not said yet whether it accepts it.
type choice struct {
	system.Option
	On, Off, Open bool
}

func choices(options []system.Option, on []string) []choice {
	list := make([]choice, len(options))
	for i, option := range options {
		list[i] = choice{Option: option, On: slices.Contains(on, option.Value)}
	}
	return list
}

// The Web Server page.

type webPage struct {
	Web      system.Web
	Modes    []choice
	Groups   []choice
	Suites   []choice
	Compress []choice
	// Headers and Idles are the timeout choices, and Ages those of the HSTS
	// header's maximum age. HSTS and Subdomains are the header's two ticks.
	Headers, Idles, Ages []numberChoice
	HSTS, Subdomains     bool
	// Names holds the host names, one per line; Here is this request's.
	Names string
	Here  string
	// The lists of networks, proxies and listening addresses, one entry per
	// line. Client is this request's address as the web server determined
	// it, or empty, and Local are the server's own addresses.
	AdminNetworks, KioskNetworks, Proxies, Addresses string
	Client                                           string
	Local                                            []string
	// AdminNames and KioskNames are the hostnames of each audience, one per
	// line, and the three lists of choices are the client authentication of
	// shared hostnames and of each audience's.
	AdminNames, KioskNames              string
	Clients, AdminClients, KioskClients []choice
	// Authorities are the saved client CA certificates, as the form sent
	// leaves them. Pasted is the PEM text of one that is not saved yet, and
	// New holds where that one is to be trusted.
	Authorities []authority
	Pasted      string
	New         system.Authority
	// Notes are what a preview says besides the policy.
	Notes  []string
	Answer answer
	// Caps is what the root job found the installed web server can do.
	// Unavailable is why FIPS mode cannot be required, or empty; Validated
	// names the module's CMVP certificate when it can.
	Caps        system.Capabilities
	Unavailable string
	Validated   string
	// Asked is when the web server last answered every question about what
	// it accepts, or empty.
	Asked string
	// InForce is the policy the root job reports in force, and Preview the
	// policy of the choices a Preview sent. Refuses lists what the policy in
	// force accepts and the previewed one refuses.
	InForce, Preview *system.Effective
	Refuses          []string
	// Config is the configuration the web server started with, as the root
	// job last copied it.
	Config string
	// Problem is why the choices in force no longer resolve, if they do not.
	Problem  string
	Verified *verified
	// Key describes the served certificate's key, which the TLS 1.2 suites
	// and FIPS mode depend on.
	Key string
	// Sections are the parts of the settings, of which the page shows one.
	Sections []section
}

// section is one part of the Web Server page's settings, as the button that
// selects it shows it: Now says in a line or two what is in force there.
type section struct {
	ID, Name string
	Now      []string
}

// clientMode names a choice of client authentication as the page reports it.
func clientMode(mode string) string {
	switch mode {
	case system.ClientsRequired:
		return "Required"
	case system.ClientsOptional:
		return "Optional"
	}
	return "Disabled"
}

// sections returns the parts of the Web Server page's settings with what is
// in force in each, or with nothing before the root job has reported it. A
// line is short enough for a fifth of a laptop's window, and the two
// audiences get a line each only where they differ.
func sections(e *system.Effective) []section {
	list := []section{{ID: "hosts", Name: "Hostnames"}, {ID: "clients", Name: "Client Certificates"},
		{ID: "networks", Name: "Networks"}, {ID: "http", Name: "HTTP"}, {ID: "tls", Name: "TLS"}}
	if e == nil {
		return list
	}
	each := func(staff, kiosk string) []string {
		return []string{"Administration: " + staff, "Guest kiosk: " + kiosk}
	}
	list[0].Now = []string{"Any hostname"}
	switch {
	case e.Split:
		list[0].Now[0] = counted(len(e.StaffNames)+len(e.KioskNames), "separate hostname")
	case e.Restrict:
		list[0].Now[0] = counted(len(e.Names), "hostname")
	}
	list[1].Now = []string{clientMode(e.StaffClients)}
	if e.StaffClients != e.KioskClients {
		list[1].Now = each(clientMode(e.StaffClients), clientMode(e.KioskClients))
	}
	allowed := func(networks []string) string {
		if len(networks) == 0 {
			return "All"
		}
		return "Listed"
	}
	list[2].Now = []string{allowed(e.Staff) + " networks"}
	if allowed(e.Staff) != allowed(e.Guests) {
		list[2].Now = each(allowed(e.Staff), allowed(e.Guests))
	}
	list[3].Now = []string{"Port 80: Redirect"}
	switch e.HTTP {
	case system.HTTPChallenges:
		list[3].Now[0] = "Port 80: ACME only"
	case system.HTTPOff:
		list[3].Now[0] = "Port 80: Disabled"
	}
	list[4].Now = []string{"TLS 1.3"}
	if e.TLS12 {
		list[4].Now[0] += ", TLS 1.2"
	}
	if e.FIPS {
		list[4].Now[0] += ", FIPS"
	}
	return list
}

// authority is a client CA certificate as the page shows it.
type authority struct {
	system.Authority
	certs.Info
	// Print names the certificate in the form's fields. Valid is its validity
	// period, and State says that it is outside it, or nothing.
	Print, Valid, State string
	// Remove reports that the form sent asks to remove it.
	Remove bool
}

// described returns the saved client CA certificates for the page, each with
// the trust that the choices w give it, or marked for removal where they hold
// it no longer. A certificate of w that is not saved is returned as PEM text
// for the field it was pasted into, with its trust.
func (h *Handler) described(saved []system.Authority, w system.Web) (rows []authority, pasted string, fresh system.Authority) {
	now := h.now()
	for _, kept := range saved {
		cert, err := kept.Parsed()
		if err != nil {
			continue
		}
		row := authority{Info: certs.Describe(cert, nil), Print: system.Print(kept.Certificate), Valid: h.day(cert.NotBefore) + " to " + h.day(cert.NotAfter), Remove: true}
		switch {
		case now.After(cert.NotAfter):
			row.State = "Expired. No client certificate is verified with it."
		case now.Before(cert.NotBefore):
			row.State = "Not yet valid. No client certificate is verified with it."
		}
		for _, a := range w.Authorities {
			if a.Certificate == kept.Certificate {
				row.Authority, row.Remove = a, false
			}
		}
		rows = append(rows, row)
	}
	for _, a := range w.Authorities {
		if cert, err := a.Parsed(); err == nil && !slices.ContainsFunc(saved, func(kept system.Authority) bool { return kept.Certificate == a.Certificate }) {
			pasted, fresh = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})), a
		}
	}
	return rows, pasted, fresh
}

func timeouts(list []int, on int, standard string) []numberChoice {
	out := make([]numberChoice, len(list))
	for i, n := range list {
		out[i] = numberChoice{Value: n, On: n == on, Label: standard}
		if n != 0 {
			out[i].Label = counted(n, "second")
			if n%60 == 0 {
				out[i].Label = minutesWords(n / 60)
			}
		}
	}
	return out
}

// verified is the root job's last proof of what the web server serves.
type verified struct {
	system.Verification
	When string
	// Print is the fingerprint as the TLS Certificate page writes it.
	Print string
}

// pairs writes a fingerprint's digits in pairs with colons between, the
// form a certificate's own description has.
func pairs(digits string) string {
	var b strings.Builder
	for i := 0; i < len(digits); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(digits[i:min(i+2, len(digits))])
	}
	return b.String()
}

// webData builds the page for the stored settings or the ones a form sent.
func (h *Handler) webData(r *http.Request, state system.State, w system.Web) webPage {
	reported := state.Status.Web
	caps := reported.Capabilities.Assumed()
	page := webPage{
		Web: w, Modes: choices(system.Modes, []string{w.Mode()}), Groups: choices(system.Groups, w.Groups),
		Suites: choices(system.Suites, w.Suites), Compress: choices(system.Encodings, w.Compress),
		Headers: timeouts(system.HeaderTimeouts, w.HeaderTimeout, "Caddy default (1 minute)"),
		Idles:   timeouts(system.IdleTimeouts, w.IdleTimeout, "Caddy default (5 minutes)"),
		Names:   strings.Join(w.Names, "\n"), Here: hostOf(r), Answer: h.answer(r, state),
		Caps: reported.Capabilities, Unavailable: reported.Capabilities.FIPSReady(), Validated: reported.Capabilities.Certificate(),
		HSTS: w.HSTS != system.HSTSOff, Subdomains: w.HSTSSubdomains, Config: h.system.Configuration(),
		AdminNetworks: strings.Join(w.AdminNetworks, "\n"), KioskNetworks: strings.Join(w.KioskNetworks, "\n"),
		Proxies: strings.Join(w.Proxies, "\n"), Addresses: strings.Join(w.Addresses, "\n"),
		AdminNames: strings.Join(w.AdminNames, "\n"), KioskNames: strings.Join(w.KioskNames, "\n"),
		Clients:      choices(system.ClientModes, []string{w.Clients}),
		AdminClients: choices(system.ClientModes, []string{w.AdminClients}),
		KioskClients: choices(system.ClientModes, []string{w.KioskClients}),
	}
	page.Authorities, page.Pasted, page.New = h.described(state.Request.Web.Authorities, w)
	if address, ok := client(r); ok {
		page.Client = address.String()
	}
	for _, address := range h.local() {
		page.Local = append(page.Local, address.String())
	}
	// The header of a release before it was a choice is shown as the choices
	// that amount to it.
	age := cmp.Or(w.HSTSAge, system.Defaults().Web.HSTSAge)
	if w.HSTS == "" {
		age, page.Subdomains = 63072000, true
	}
	for _, a := range system.HSTSAges {
		page.Ages = append(page.Ages, numberChoice{Value: a.Seconds, Label: a.Label, On: a.Seconds == age})
	}
	if at := reported.Capabilities.At; !at.IsZero() {
		page.Asked = h.when(r, at)
	}
	// A group or suite the web server rejects is shown, so the page says
	// what is missing, but cannot be selected; nor can one it has not
	// answered about.
	for _, list := range [][]choice{page.Groups, page.Suites} {
		for i := range list {
			list[i].Open = slices.Contains(caps.Unsure, list[i].Value)
			list[i].Off = list[i].Open || !slices.Contains(caps.Groups, list[i].Value) && !slices.Contains(caps.Suites, list[i].Value)
		}
	}
	leaf, _ := h.system.Served()
	if leaf != nil {
		page.Key = certs.Describe(leaf, nil).Key
	}
	// Until the root job reports what is in force, nothing is shown as in
	// force: an installation upgraded a minute ago may run other choices.
	if active := reported.Active; active != nil {
		if e, err := active.Resolve(reported.Capabilities, leaf); err != nil {
			page.Problem, _ = problemOf(err)
		} else {
			page.InForce = &e
		}
	}
	if v := reported.Verified; v != nil {
		page.Verified = &verified{Verification: *v, When: h.when(r, v.At), Print: pairs(v.Fingerprint)}
	}
	page.Sections = sections(page.InForce)
	return page
}

func (p webPage) reload() int { return p.Answer.reload() }

func (h *Handler) webPage(w http.ResponseWriter, r *http.Request, user store.User) {
	state := h.system.Look()
	h.render(w, r, user, h.webData(r, state, state.Request.Web))
}

// saveWeb saves the Web Server page, restores its defaults, or previews the
// resulting policy, all through the checks the root job repeats before it
// writes anything (system.Web.Resolve).
func (h *Handler) saveWeb(w http.ResponseWriter, r *http.Request, user store.User) {
	wanted := system.Web{
		TLS12: r.PostFormValue("tls") == "1.2", HTTP3: ticked(r, "http3"), Restrict: ticked(r, "restrict"),
		Groups: r.PostForm["group"], Suites: r.PostForm["suite"], Compress: r.PostForm["compress"],
		Names: names(r), PQC: r.PostFormValue("pqc"), FIPS: r.PostFormValue("fips"), HTTP: r.PostFormValue("http"),
		HeaderTimeout: timeout(r, "header_timeout"), IdleTimeout: timeout(r, "idle_timeout"),
		StrictSNI: ticked(r, "strict_sni"), HSTS: system.HSTSOff, HSTSAge: number(r, "hsts_age"), HSTSSubdomains: ticked(r, "hsts_subdomains"),
	}
	if ticked(r, "hsts") {
		wanted.HSTS = system.HSTSOn
	}
	wanted.AdminRestrict, wanted.AdminNetworks = r.PostFormValue("admin_access") == "restrict", lines(r, "admin_networks")
	wanted.KioskRestrict, wanted.KioskNetworks = r.PostFormValue("kiosk_access") == "restrict", lines(r, "kiosk_networks")
	wanted.TrustProxies, wanted.Proxies = ticked(r, "trust_proxies"), lines(r, "proxies")
	wanted.Listen, wanted.Addresses = r.PostFormValue("listen"), lines(r, "addresses")
	state := h.system.Look()
	wanted.Split, wanted.AdminNames, wanted.KioskNames = ticked(r, "split"), fields(r, "admin_names"), fields(r, "kiosk_names")
	wanted.Clients, wanted.AdminClients, wanted.KioskClients = r.PostFormValue("clients"), r.PostFormValue("admin_clients"), r.PostFormValue("kiosk_clients")
	authorities, pasted := h.clientAuthorities(r, state.Request.Web.Authorities)
	wanted.Authorities = authorities
	// A page of a release before these were choices sends none of their
	// fields: they stay as saved, and so does the trust in every authority.
	if _, sent := r.PostForm["clients"]; !sent {
		saved := state.Request.Web
		wanted.Split, wanted.AdminNames, wanted.KioskNames, wanted.Authorities = saved.Split, saved.AdminNames, saved.KioskNames, saved.Authorities
		wanted.Clients, wanted.AdminClients, wanted.KioskClients = saved.Clients, saved.AdminClients, saved.KioskClients
	}
	// Nor does it send the networks: an audience that no field names would
	// read as open to all of them.
	if _, sent := r.PostForm["admin_networks"]; !sent {
		saved := state.Request.Web
		wanted.AdminRestrict, wanted.AdminNetworks, wanted.KioskRestrict, wanted.KioskNetworks = saved.AdminRestrict, saved.AdminNetworks, saved.KioskRestrict, saved.KioskNetworks
		wanted.TrustProxies, wanted.Proxies, wanted.Listen, wanted.Addresses = saved.TrustProxies, saved.Proxies, saved.Listen, saved.Addresses
	}
	// A page of a release before the header was a choice sends no field of
	// it, and no tick would read as the header turned off: it stays as saved.
	if _, sent := r.PostForm["hsts_age"]; !sent {
		saved := state.Request.Web
		wanted.HSTS, wanted.HSTSAge, wanted.HSTSSubdomains = saved.HSTS, saved.HSTSAge, saved.HSTSSubdomains
	}
	if r.PostFormValue("defaults") != "" {
		wanted, pasted = system.Defaults().Web, nil
	}
	// What was pasted and could not be read stays in its field, unless it
	// holds a key: that one is not sent back over the network.
	submitted := func() content {
		page := h.webData(r, h.system.Look(), wanted)
		if text := r.PostFormValue("ca_new"); pasted != nil && !strings.Contains(text, "PRIVATE KEY") {
			page.Pasted = text
		}
		return page
	}
	clean, err := wanted, pasted
	if err == nil {
		clean, err = wanted.Clean()
	}
	leaf, _ := h.system.Served()
	next := system.Effective{}
	if err == nil {
		next, err = clean.Resolve(state.Status.Web.Capabilities, leaf)
	}
	if h.unsaved(w, r, user, err, submitted) {
		return
	}
	if r.PostFormValue("preview") != "" {
		page := h.webData(r, state, clean)
		page.Preview = &next
		if page.InForce != nil {
			page.Refuses = page.InForce.Lost(next)
		}
		page.Notes = append(universal(clean), moved(clean, page.InForce, next)...)
		h.reply(w, r, user, http.StatusOK, page, "Successfully generated a preview without saving the settings. The preview is at the end of this page.")
		return
	}
	if refused := h.shutOut(r, clean, next, h.webData(r, state, clean).InForce); refused != "" {
		h.reject(w, r, user, submitted(), "Failed to save the settings: "+refused)
		return
	}
	// The list is accepted only from a browser that opened this page under
	// a listed name, so that an Administrator cannot lock themselves out.
	if clean.Restrict && !slices.Contains(clean.Names, hostOf(r)) {
		h.reject(w, r, user, submitted(), "Failed to save the settings: this page was opened as "+hostOf(r)+", which is not a listed hostname. Add "+
			hostOf(r)+" to the list, or open this page under a listed hostname.")
		return
	}
	// Nor from a hostname that will serve the kiosk alone, where no staff
	// page answers.
	if clean.Split && !slices.Contains(clean.AdminNames, hostOf(r)) {
		h.reject(w, r, user, submitted(), "Failed to save the settings: this page was opened as "+hostOf(r)+", which is not an Administration hostname. Add "+
			hostOf(r)+" to the Administration hostnames, or open this page under one of them.")
		return
	}
	if problem := staffAddress(clean, h.settings.Get().Address); problem != "" {
		h.reject(w, r, user, submitted(), "Failed to save the settings: "+problem)
		return
	}
	// A browser names no server for an address, so one that opened this page
	// by address could not open it again, nor confirm the change.
	if clean.StrictSNI && system.Address(hostOf(r)) {
		h.reject(w, r, user, submitted(), "Failed to save the settings: this page was opened by the IP address "+hostOf(r)+
			", and a browser sends no TLS server name for an address. Open this page under a hostname, then save again.")
		return
	}
	if h.unsaved(w, r, user, h.system.SaveWeb(clean), submitted) {
		return
	}
	changed(r, "web server")
	said := "Successfully saved the settings. The web server restarts within one minute, or after a running update. " +
		"If it fails to start, or does not serve the settings, the previous settings are restored."
	page := h.webData(r, h.system.Look(), clean)
	// The root job lets every change wait that is made while an earlier one
	// does, and undoes them together.
	confirm := " After the restart, select Confirm on this page within " + counted(int(system.ConfirmWithin/time.Minute), "minute") + ", or the "
	if state.Status.Web.Pending != nil {
		said += "\nAn earlier change is not confirmed yet." + confirm + "settings from before both changes are restored."
	} else if page.InForce != nil && page.InForce.Narrows(next) {
		said += "\nThese settings refuse " + strings.Join(page.InForce.Lost(next), ", ") + ", which the current settings accept." +
			confirm + "previous settings are restored."
	}
	for _, note := range append(universal(clean), moved(clean, page.InForce, next)...) {
		said += "\n" + note
	}
	if leaf != nil && clean.Restrict {
		var bare []string
		for _, name := range clean.Names {
			if !certs.Covers(leaf, name) {
				bare = append(bare, name)
			}
		}
		if len(bare) > 0 {
			said += "\nThe certificate does not cover " + strings.Join(bare, ", ") + ". Browsers display a security warning for these hostnames."
		}
	}
	h.reply(w, r, user, http.StatusOK, page, said)
}

// timeout reads seconds from a form: a missing field is the default (0),
// and anything else that is not a number is -1, which no list holds.
func timeout(r *http.Request, name string) int {
	if r.PostFormValue(name) == "" {
		return 0
	}
	return number(r, name)
}

// confirmWeb records that this browser reached the web server after a
// change that waits for confirmation. The restart closed every older
// connection, so this request came over one made under the new settings.
func (h *Handler) confirmWeb(w http.ResponseWriter, r *http.Request, user store.User) {
	state := h.system.Look()
	page := func() content { return h.webData(r, h.system.Look(), state.Request.Web) }
	pending := state.Status.Web.Pending
	if pending == nil || strconv.FormatInt(pending.Serial, 10) != r.PostFormValue("serial") {
		h.reject(w, r, user, page(), "Failed to confirm the change: no change is waiting for confirmation.")
		return
	}
	// The web server answers no staff page under another hostname. Should
	// one arrive all the same, it confirms nothing about the staff pages'.
	if active := state.Status.Web.Active; active != nil && active.Split && !slices.Contains(active.AdminNames, hostOf(r)) {
		h.reject(w, r, user, page(), "Failed to confirm the change: this page was opened as "+hostOf(r)+", which is not an Administration hostname.")
		return
	}
	if h.unsaved(w, r, user, h.system.Confirm(pending.Serial), page) {
		return
	}
	changed(r, "web server confirmed")
	h.reply(w, r, user, http.StatusOK, page(), "Successfully confirmed the change. The settings remain active.")
}

// fields returns the entries of a field that lists hostnames, which a
// browser separates by lines and an Administrator sometimes by commas.
func fields(r *http.Request, field string) []string {
	return strings.FieldsFunc(r.PostFormValue(field), func(c rune) bool { return c == ',' || c == ';' || c == ' ' || c == '\n' || c == '\r' || c == '\t' })
}

// clientAuthorities returns the client CA certificates as a form of the Web Server
// page leaves them: the saved ones without those ticked for removal, each
// trusted where the form ticks its fingerprint, and behind them the one
// certificate that was pasted, trusted where the form ticks it as new. The
// error is the problem with what was pasted.
func (h *Handler) clientAuthorities(r *http.Request, saved []system.Authority) ([]system.Authority, error) {
	in := func(field, print string) bool { return slices.Contains(r.PostForm[field], print) }
	var list []system.Authority
	for _, a := range saved {
		print := system.Print(a.Certificate)
		if in("ca_remove", print) {
			continue
		}
		a.Shared, a.Admin, a.Kiosk = in("ca_shared", print), in("ca_admin", print), in("ca_kiosk", print)
		list = append(list, a)
	}
	text := r.PostFormValue("ca_new")
	if strings.TrimSpace(text) == "" {
		return list, nil
	}
	cert, err := certs.ClientAuthority([]byte(text), h.here())
	if err != nil {
		return list, err
	}
	a := system.Trust(cert)
	a.Shared, a.Admin, a.Kiosk = in("ca_shared", "new"), in("ca_admin", "new"), in("ca_kiosk", "new")
	return append(list, a), nil
}

// staffAddress returns why the public address cannot stay as it is with the
// choices, or "": the sign-in with Microsoft returns to it, which is a staff
// page, so with separate hostnames it must name one of the staff pages'.
func staffAddress(w system.Web, address *url.URL) string {
	if !w.Split || address == nil || address.Host == "" || slices.Contains(w.AdminNames, strings.ToLower(address.Hostname())) {
		return ""
	}
	return "the public address, " + address.String() + ", is not an Administration hostname, and the sign-in with Microsoft returns to it. " +
		"Add " + address.Hostname() + " to the Administration hostnames, or change the public address under Settings first."
}

// moved returns what to say of choices that move an audience to other
// hostnames or ask its clients for certificates: who must sign in or be
// enrolled again, and what a certificate does not replace.
func moved(clean system.Web, inForce *system.Effective, next system.Effective) []string {
	var notes []string
	// Without choices in force, as before the root job's first answer, the
	// hostnames count as shared.
	was := system.Effective{}
	if inForce != nil {
		was = *inForce
	}
	if was.Moves(next) {
		notes = append(notes,
			"Staff sign in again under an Administration hostname: a browser keeps a session for the hostname it signed in under.",
			"A tablet that was enrolled under another hostname than a Guest kiosk hostname must be enrolled again.",
			"The redirect URI registered with Microsoft Entra ID must be the public address under Settings, which is an Administration hostname.")
	}
	for _, site := range clean.Sites() {
		if site.Clients != "" {
			notes = append(notes, "Client certificates add to the sign-in and the enrollment of "+site.Scope()+" and replace neither. No revocation list is checked: remove a CA certificate to end its trust.")
		}
		if site.Clients == system.ClientsRequired && site.Kiosk {
			notes = append(notes, "Each tablet needs a client certificate installed before this is saved: it cannot open the kiosk without one.")
		}
	}
	return notes
}

// lines returns a field's lines: a list of networks or addresses has one
// entry in each, and whatever else a line holds is the parser's to refuse.
func lines(r *http.Request, field string) []string {
	return strings.Split(r.PostFormValue(field), "\n")
}

// client returns the address that this request counts as coming from, by
// the semantics of the limits on attempts, and whether it is one address.
func client(r *http.Request) (netip.Addr, bool) {
	address, err := netip.ParseAddr(web.ClientAddr(r))
	return address, err == nil
}

// universal returns what to say of each list that an audience is restricted
// to and that holds every address of a family: such a restriction restricts
// nothing for that family, which an Administrator sees before it applies.
func universal(w system.Web) []string {
	var notes []string
	for _, list := range []struct {
		what string
		on   bool
		list []string
	}{{"Administration", w.AdminRestrict, w.AdminNetworks}, {"Guest kiosk", w.KioskRestrict, w.KioskNetworks}} {
		if all := system.Universal(list.list); list.on && all != "" {
			family := "IPv4"
			if strings.Contains(all, ":") {
				family = "IPv6"
			}
			notes = append(notes, list.what+" networks include "+all+", which is every "+family+" address.")
		}
	}
	return notes
}

// shutOut returns why choices that are otherwise valid are not saved from
// this browser, or "": they would refuse it, or they name an address that
// the server does not have. What cannot be known before the restart, the
// confirmation decides afterwards.
func (h *Handler) shutOut(r *http.Request, clean system.Web, next system.Effective, inForce *system.Effective) string {
	// While the trusted proxies stay as they are, the address that the
	// restricted staff pages will see is the one they see now.
	if next.Staff != nil && inForce != nil && slices.Equal(inForce.Proxies, next.Proxies) {
		switch address, ok := client(r); {
		case !ok:
			return "this browser's address could not be determined, so the Administration networks were not checked against it. Try again in one minute."
		case !system.Covers(next.Staff, address):
			return "this browser's address, " + address.String() + ", is not in the Administration networks. Add it, or open this page from a listed network."
		}
	}
	if clean.Listen == system.ListenSelected {
		have := h.local()
		for _, address := range clean.Addresses {
			if !slices.ContainsFunc(have, func(a netip.Addr) bool { return a.String() == address }) {
				return address + " is not an address of this server. Its addresses are listed under Listening Addresses."
			}
		}
	}
	return ""
}

// checkWeb asks the root job to verify again what the web server serves, or
// to ask the web server's program again what it accepts. Neither changes a
// setting, so the page keeps what was typed into it.
func (h *Handler) checkWeb(w http.ResponseWriter, r *http.Request, user store.User) {
	page := func() content {
		state := h.system.Look()
		return h.webData(r, state, state.Request.Web)
	}
	ask, what, said := h.system.VerifyNow, "web server verification", "Successfully requested a verification."
	switch r.PostFormValue("do") {
	case "verify":
	case "refresh":
		ask, what, said = h.system.RefreshNow, "web server capabilities", "Successfully requested the web server's capabilities."
	default:
		h.reject(w, r, user, page(), "Failed to start the check: select Verify now or Refresh capabilities.")
		return
	}
	if h.unsaved(w, r, user, ask(), page) {
		return
	}
	changed(r, what)
	h.reply(w, r, user, http.StatusOK, page(), said+" The result appears under Verification within one minute, or after a running update.")
}

// The TLS Certificate page.

type certificatePage struct {
	// Served is nil until the root job reports the certificate.
	Served *certs.Info
	validity
	// Covered reports whether it covers Here, the host of this request.
	Covered bool
	Here    string
	// Pending is a signing request (CSR) whose certificate is not in force
	// yet.
	Pending string
	// Names and Key prefill the two forms that create a certificate.
	Names, Key   string
	Organization string
	Answer       answer
	// ACME is the Let's Encrypt card.
	ACME acmeCard
}

func (p certificatePage) reload() int { return p.Answer.reload() }

func (h *Handler) certificateData(r *http.Request) certificatePage {
	now := h.settings.Get()
	state := h.system.Look()
	page := certificatePage{Here: hostOf(r), Answer: h.answer(r, state), Organization: now.Organization}
	names := state.Request.Web.Names
	if !slices.Contains(names, page.Here) {
		names = append(slices.Clone(names), page.Here)
	}
	page.Names = strings.Join(names, "\n")
	if leaf, chain := h.system.Served(); leaf != nil {
		info := certs.Describe(leaf, chain)
		page.Served, page.validity, page.Covered = &info, h.validity(leaf), certs.Covers(leaf, page.Here)
	}
	if err := h.system.Settle(); err != nil {
		web.Note(r.Context(), slog.String("error", err.Error()))
	}
	if request, _, ok := h.system.Pending(); ok {
		page.Pending = string(request)
	}
	page.ACME = h.acmeCard(r, state, page.Served)
	return page
}

// certificateSent is the page with a rejected form that creates a certificate
// as it was sent.
func (h *Handler) certificateSent(r *http.Request) content {
	page := h.certificateData(r)
	page.Names, page.Key = r.PostFormValue("names"), r.PostFormValue("key")
	if r.PostForm.Has("organization") {
		page.Organization = r.PostFormValue("organization")
	}
	return page
}

func (h *Handler) certificatePage(w http.ResponseWriter, r *http.Request, user store.User) {
	h.render(w, r, user, h.certificateData(r))
}

// offer passes a checked certificate to the root job, with the checks'
// notes in the response. The notice names the confirmation that every
// certificate from another issuer needs, because the page cannot show it in a
// browser that does not trust the new certificate.
func (h *Handler) offer(w http.ResponseWriter, r *http.Request, user store.User, bundle *certs.Bundle, notes []string, what string) {
	if h.unsaved(w, r, user, h.system.Offer(bundle), func() content { return h.certificateData(r) }) {
		return
	}
	changed(r, "certificate "+certs.Describe(bundle.Leaf, bundle.Chain).Fingerprint)
	said := append([]string{what + " The web server restarts within one minute, or after a running update.",
		"After the restart, reopen this page. If prompted, select Confirm within " +
			counted(int(system.ConfirmWithin/time.Minute), "minute") + ", or the previous certificate is restored."}, notes...)
	h.reply(w, r, user, http.StatusOK, h.certificateData(r), strings.Join(said, "\n"))
}

// uploadCertificate accepts PEM, DER or PKCS #12. The key is included,
// except for a certificate issued for this installation's own CSR.
func (h *Handler) uploadCertificate(w http.ResponseWriter, r *http.Request, user store.User) {
	what := "Successfully imported the certificate."
	bundle, notes := h.importCertificate(w, r, user, func() content { return h.certificateData(r) }, func(files [][]byte, password string) (*certs.Bundle, []string, error) {
		bundle, notes, err := certs.Parse(files, password, certs.Server, h.here())
		if errors.Is(err, certs.ErrNoKey) {
			// A certificate without a key is the response to the pending
			// request.
			if _, key, ok := h.system.Pending(); ok {
				what = "Successfully imported the certificate and paired it with the private key of the CSR."
				return certs.Pair(files, key, h.here())
			}
		}
		return bundle, notes, err
	})
	if bundle != nil {
		h.offer(w, r, user, bundle, notes, what)
	}
}

func names(r *http.Request) []string {
	return fields(r, "names")
}

func (h *Handler) selfSign(w http.ResponseWriter, r *http.Request, user store.User) {
	bundle, err := certs.SelfSigned(names(r), r.PostFormValue("key"), h.now())
	if h.unsaved(w, r, user, err, func() content { return h.certificateSent(r) }) {
		return
	}
	h.offer(w, r, user, bundle, nil, "Successfully generated a self-signed certificate.")
}

// requestCertificate generates a CSR for a CA to sign; its private key stays
// on this server.
func (h *Handler) requestCertificate(w http.ResponseWriter, r *http.Request, user store.User) {
	key, request, err := certs.Request(names(r), formValue(r, "organization"), r.PostFormValue("key"))
	if err == nil {
		err = h.system.SetPending(key, request)
	}
	if h.unsaved(w, r, user, err, func() content { return h.certificateSent(r) }) {
		return
	}
	changed(r, "certificate request")
	h.reply(w, r, user, http.StatusOK, h.certificateData(r), "Successfully generated the CSR. Its private key remains on the server.")
}

func (h *Handler) dropRequest(w http.ResponseWriter, r *http.Request, user store.User) {
	if err := h.system.DropPending(); err != nil {
		h.fail(w, r, user, err)
		return
	}
	changed(r, "certificate request dropped")
	h.reply(w, r, user, http.StatusOK, h.certificateData(r), "Successfully discarded the CSR and its private key.")
}

// downloadRequest serves the CSR as a file, for a CA's upload form.
func (h *Handler) downloadRequest(w http.ResponseWriter, r *http.Request, user store.User) {
	request, _, ok := h.system.Pending()
	if !ok {
		h.say(w, r, user, http.StatusNotFound, "No CSR", message{Text: "No CSR is pending.", Link: certificatePath, LinkText: "Back to TLS Certificate"})
		return
	}
	attach(w, "application/pkcs10", "belvedere.csr")
	_, _ = w.Write(request)
}

// The Updates page.

type updatesPage struct {
	Version string
	Updates system.Updates
	Days    []choice
	Hours   []numberChoice
	Delays  []numberChoice
	// Next is the next scheduled run, Later the maximum random delay added
	// to it, and Zone the time zone of both.
	Next, Later, Zone string
	Started           string
	// Tag and Changelog are set when the update run follows a GitHub
	// repository.
	Tag, Changelog string
	// Notes, Ended and Failed describe the last run.
	Notes  []string
	Ended  string
	Failed bool
	// Output is the current or last run's output. Busy marks a run in
	// progress or about to start, for which the page offers no second run;
	// Starting marks one that has written no output yet.
	Output   string
	Busy     bool
	Starting bool
	// Answer is empty while Busy, when the run says more.
	Answer answer
	// Components are what runs here, to hold against Advisories, the
	// repository's SECURITY.md on GitHub, or "" if it is not there. Caddy is
	// the web server among them.
	Components []group
	Advisories string
	Caddy      system.Build
}

type numberChoice struct {
	Value int
	Label string
	On    bool
}

func minutesWords(minutes int) string {
	if minutes%60 == 0 {
		return counted(minutes/60, "hour")
	}
	return counted(minutes, "minute")
}

// hours are the labels of the schedule's 24 hours.
var hours = func() (labels [24]string) {
	for hour := range labels {
		labels[hour] = time.Date(2000, 1, 1, hour, 0, 0, 0, time.UTC).Format("3:04 PM")
	}
	return labels
}()

func (h *Handler) updatesNow(r *http.Request) updatesPage {
	state := h.system.Look()
	return h.updatesData(r, state, state.Request.Updates)
}

// updatesData builds the page. The form holds the stored schedule or the one
// that a rejected form sent; the next run is the stored one's in either case.
func (h *Handler) updatesData(r *http.Request, state system.State, updates system.Updates) updatesPage {
	status := state.Status
	// Read before what a run leaves behind: a page that shows a run as ended
	// is not polled again, so it must have all of that.
	progress := h.system.Progress(state, h.now())
	// The schedule uses the container's time zone.
	zone := zoneNamed(status.Zone, h.settings.Get().Zone())
	// Of an outcome that cannot be read, the page shows only the alert.
	outcome, _ := h.system.Outcome()
	h.alerts.Set(web.UpdateFailed, outcome.Failed)
	parts := h.installed(status.Web.Capabilities)
	page := updatesPage{
		Version: h.version, Updates: updates, Days: choices(system.Days, updates.Days), Zone: zone.String(),
		Started: h.when(r, status.Updated), Notes: outcome.Notes, Failed: outcome.Failed, Ended: h.when(r, outcome.Ended),
		Output: progress.Output, Busy: progress.Busy, Starting: progress.Starting,
		Components: h.components(r, parts, status.Web.Capabilities), Caddy: parts.Caddy,
	}
	for value, label := range hours {
		page.Hours = append(page.Hours, numberChoice{Value: value, Label: label, On: value == updates.Hour})
	}
	// A release's page on GitHub holds its section of the changelog.
	if status.Repository != "" {
		page.Advisories = status.Repository + "/blob/main/SECURITY.md"
	}
	if tag, _, _ := strings.Cut(h.version, "-"); status.Repository != "" && strings.HasPrefix(tag, "v") {
		page.Tag, page.Changelog = tag, status.Repository+"/releases/tag/"+tag
	}
	for _, minutes := range system.Delays {
		label := "None"
		if minutes > 0 {
			label = "Up to " + minutesWords(minutes)
		}
		page.Delays = append(page.Delays, numberChoice{Value: minutes, Label: label, On: minutes == updates.Delay})
	}
	stored := state.Request.Updates
	stored.Automatic = stored.Automatic && !state.Unread
	if stored.Delay > 0 {
		page.Later = minutesWords(stored.Delay)
	}
	now, started := h.now().In(zone), status.Scheduled
	if status.At.IsZero() {
		started = stored.Unstarted(now)
	}
	// A run that waits starts at the end of its random delay, which this time
	// has in it. One that could not start then is tried every minute.
	at := now.Truncate(time.Minute).Add(time.Minute)
	if status.Due.After(at) {
		at = status.Due
	}
	if stored.Waited(at, started, status.Due) {
		page.Next, page.Later = timeIn(h.viewer(r), at), ""
	} else if next, ok := stored.Next(now, started); ok {
		page.Next = timeIn(h.viewer(r), next)
	}
	if !page.Busy {
		page.Answer = h.answer(r, state)
	}
	return page
}

func (p updatesPage) reload() int {
	if p.Busy {
		return 2
	}
	return p.Answer.reload()
}

func (h *Handler) updatesPage(w http.ResponseWriter, r *http.Request, user store.User) {
	h.render(w, r, user, h.updatesNow(r))
}

func (h *Handler) saveUpdates(w http.ResponseWriter, r *http.Request, user store.User) {
	wanted := system.Updates{Automatic: ticked(r, "automatic"), Hour: number(r, "hour"), Delay: number(r, "delay"), Days: r.PostForm["day"]}
	err := h.system.SaveUpdates(wanted)
	if h.unsaved(w, r, user, err, func() content { return h.updatesData(r, h.system.Look(), wanted) }) {
		return
	}
	changed(r, "update schedule")
	said := "Successfully saved the schedule."
	if !wanted.Automatic {
		said = "Successfully disabled automatic updates. No updates are installed, including security updates, until Update now is selected."
	}
	h.reply(w, r, user, http.StatusOK, h.updatesNow(r), said)
}

// updateNow requests an update run, which the root job starts within a
// second or two. While a run or check is in progress no second one is
// requested, because it would only start after the first finished.
func (h *Handler) updateNow(w http.ResponseWriter, r *http.Request, user store.User) {
	h.startRun(w, r, user, h.system.UpdateNow, "update now", "the update")
}

func (h *Handler) checkForUpdates(w http.ResponseWriter, r *http.Request, user store.User) {
	h.startRun(w, r, user, h.system.CheckNow, "check for updates", "the update check")
}

// startRun asks the root job for a run, named in the log by what and on the
// page by its object. A run would wait for a web server change that is not
// confirmed yet, longer than the page shows it as started.
func (h *Handler) startRun(w http.ResponseWriter, r *http.Request, user store.User, ask func() error, what, object string) {
	code, said := http.StatusOK, "Successfully started "+object+". Progress is displayed on this page."
	if state := h.system.Look(); h.system.Progress(state, h.now()).Busy {
		code, said = http.StatusConflict, "Failed to start "+object+": an update or update check is already in progress."
	} else if h.answer(r, state).Pending != nil {
		code, said = http.StatusConflict, "Failed to start "+object+": a web server change is waiting for confirmation."
	} else if err := ask(); errors.Is(err, system.ErrNewer) {
		code, said = http.StatusConflict, err.Error()
	} else if err != nil {
		h.fail(w, r, user, err)
		return
	} else {
		changed(r, what)
	}
	h.respond(w, r, user, code, h.updatesNow(r), said)
}

// The Database page.

type databasePage struct {
	Facts store.Facts
	// Next is the tuning saved for the next start. Differs reports whether
	// a restart would change anything.
	Next        store.Tuning
	Differs     bool
	Caches      []int
	Checkpoints []int
	// Damage is what an integrity check found.
	Damage string
}

func (h *Handler) showDatabase(w http.ResponseWriter, r *http.Request, user store.User, code int, said string, fill func(*databasePage)) {
	facts, err := h.store.Database(r.Context())
	open, next := h.store.Tuning()
	page := databasePage{
		Facts: facts, Next: next, Differs: open != next,
		Caches: store.CacheSizes, Checkpoints: store.CheckpointSizes,
	}
	reloaded(h, w, r, user, code, page, err, said, fill)
}

func (h *Handler) databasePage(w http.ResponseWriter, r *http.Request, user store.User) {
	h.showDatabase(w, r, user, http.StatusOK, "", nil)
}

func (h *Handler) saveDatabase(w http.ResponseWriter, r *http.Request, user store.User) {
	tuning := store.Tuning{
		Synchronous: r.PostFormValue("synchronous"), CacheMB: number(r, "cache"),
		BusySeconds: number(r, "busy"), CheckpointPages: number(r, "checkpoint"),
	}
	if r.PostFormValue("defaults") != "" {
		tuning = store.DefaultTuning()
	}
	err := h.store.SaveTuning(tuning)
	if problem, refused := errors.AsType[store.Refused](err); refused {
		h.showDatabase(w, r, user, http.StatusBadRequest, string(problem), func(p *databasePage) { p.Next = tuning })
		return
	}
	if err != nil {
		h.fail(w, r, user, err)
		return
	}
	changed(r, "database tuning")
	h.showDatabase(w, r, user, http.StatusOK, "Successfully saved the settings. Changes take effect when the service restarts.", nil)
}

func (h *Handler) maintainDatabase(w http.ResponseWriter, r *http.Request, user store.User) {
	bePatient(w, r)
	action := r.PostFormValue("action")
	did, err := h.store.Maintain(r.Context(), action)
	done := func(said string) {
		web.Note(r.Context(), slog.String("database", action))
		h.showDatabase(w, r, user, http.StatusOK, said, nil)
	}
	switch {
	case errors.Is(err, store.ErrNotFound):
		h.showDatabase(w, r, user, http.StatusBadRequest, "Unknown action.", nil)
	case err != nil:
		h.fail(w, r, user, err)
	case len(did.Damage) > 0:
		// Damage is a database failure (500), as a failed backup is a
		// failure of its destination.
		found := "Integrity check failed: " + strings.Join(did.Damage, "; ") + ". Restore the most recent backup that passes verification."
		web.Note(r.Context(), slog.String("database", action), slog.String("found", found))
		h.showDatabase(w, r, user, http.StatusInternalServerError, "The integrity check failed. Details are displayed on this page.", func(p *databasePage) { p.Damage = found })
	case action == store.Check:
		done("Successfully completed the integrity check. No problems were found.")
	case action == store.Optimize:
		done("Successfully optimized the database.")
	case action == store.Checkpoint && did.HeldUp:
		// A reader kept it from finishing; nothing is wrong, and a later
		// run finishes it.
		h.showDatabase(w, r, user, http.StatusConflict, "Failed to complete the checkpoint: the write-ahead log was in use. Try again.", nil)
	case action == store.Checkpoint:
		done("Successfully completed the checkpoint.")
	case did.HeldUp:
		done("Successfully compacted the database. The write-ahead log was in use. Select Checkpoint to finish.")
	default:
		done("Successfully compacted the database from " + size(did.Before) + " to " + size(did.After) + ".")
	}
}

// restartService stops the service so that the supervisor starts it again
// with any new tuning.
func (h *Handler) restartService(w http.ResponseWriter, r *http.Request, user store.User) {
	changed(r, "restart")
	h.say(w, r, user, http.StatusAccepted, "Service Restarting", message{
		Text: "The service is restarting and is available again in a few seconds. Sessions and kiosks are not affected.",
		Link: "/admin/database", LinkText: "Back to Database",
	})
	h.restart()
}

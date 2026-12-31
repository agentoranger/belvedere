package admin

import (
	"cmp"
	"crypto/x509"
	"encoding/pem"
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
		if slices.ContainsFunc(saved, func(kept system.Authority) bool { return kept.Certificate == a.Certificate }) {
			continue
		}
		if cert, err := a.Parsed(); err == nil {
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
		Names:   strings.Join(w.Names, "\n"), Here: hostOf(r), Answer: h.answer(r, state), Config: h.system.Configuration(),
		Caps: reported.Capabilities, Unavailable: reported.Capabilities.FIPSReady(), Validated: reported.Capabilities.Certificate(),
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
	// that amount to it, and a header without a duration with the default's.
	header := w.Explicit()
	page.HSTS, page.Subdomains = header.HSTS != system.HSTSOff, header.HSTSSubdomains
	age := cmp.Or(header.HSTSAge, system.Defaults().Web.HSTSAge)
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
		page.Key = certs.KeyOf(leaf)
	}
	var err error
	if page.InForce, err = inForce(reported, leaf); err != nil {
		page.Problem, _ = problemOf(err)
	}
	if v := reported.Verified; v != nil {
		page.Verified = &verified{Verification: *v, When: h.when(r, v.At), Print: pairs(v.Fingerprint)}
	}
	return page
}

// inForce returns the policy of the choices that the root job reports in
// force, or the problem with them. Until it reports any, nothing is in force:
// an installation upgraded a minute ago may run other choices.
func inForce(reported system.WebState, leaf *x509.Certificate) (*system.Effective, error) {
	if reported.Active == nil {
		return nil, nil
	}
	e, err := reported.Active.Resolve(reported.Capabilities, leaf)
	if err != nil {
		return nil, err
	}
	return &e, nil
}

func (p webPage) reload() int { return p.Answer.reload() }

// refused lists what the policy in force accepts and next refuses, for the
// preview that shows it and the saved change that must be confirmed for it.
// While the root job reports no policy in force, nothing is known to be
// refused.
func (p webPage) refused(next system.Effective) []string {
	if p.InForce == nil {
		return nil
	}
	return p.InForce.Lost(next)
}

func (h *Handler) webPage(w http.ResponseWriter, r *http.Request, user store.User) {
	state := h.system.Look()
	h.render(w, r, user, h.webData(r, state, state.Request.Web))
}

// webChoices returns the choices that a form of the Web Server page asks
// for, and the problem with a client CA certificate that was pasted into it.
// What the page of an earlier release has no field for stays as saved, and
// Restore defaults asks for the defaults whatever else the form holds.
func (h *Handler) webChoices(r *http.Request, saved system.Web) (system.Web, error) {
	wanted := system.Web{
		TLS12: r.PostFormValue("tls") == "1.2", HTTP3: ticked(r, "http3"), Restrict: ticked(r, "restrict"),
		Groups: r.PostForm["group"], Suites: r.PostForm["suite"], Compress: r.PostForm["compress"],
		Names: fields(r, "names"), PQC: r.PostFormValue("pqc"), FIPS: r.PostFormValue("fips"), HTTP: r.PostFormValue("http"),
		HeaderTimeout: timeout(r, "header_timeout"), IdleTimeout: timeout(r, "idle_timeout"),
		StrictSNI: ticked(r, "strict_sni"), HSTS: system.HSTSOff, HSTSAge: number(r, "hsts_age"), HSTSSubdomains: ticked(r, "hsts_subdomains"),
		NoHTTP1: !ticked(r, "http1"), NoHTTP2: !ticked(r, "http2"),
	}
	if ticked(r, "hsts") {
		wanted.HSTS = system.HSTSOn
	}
	wanted.AdminRestrict, wanted.AdminNetworks = r.PostFormValue("admin_access") == "restrict", lines(r, "admin_networks")
	wanted.KioskRestrict, wanted.KioskNetworks = r.PostFormValue("kiosk_access") == "restrict", lines(r, "kiosk_networks")
	wanted.TrustProxies, wanted.Proxies = ticked(r, "trust_proxies"), lines(r, "proxies")
	wanted.Listen, wanted.Addresses = r.PostFormValue("listen"), lines(r, "addresses")
	wanted.Split, wanted.AdminNames, wanted.KioskNames = ticked(r, "split"), fields(r, "admin_names"), fields(r, "kiosk_names")
	wanted.Clients, wanted.AdminClients, wanted.KioskClients = r.PostFormValue("clients"), r.PostFormValue("admin_clients"), r.PostFormValue("kiosk_clients")
	authorities, pasted := h.clientAuthorities(r, saved.Authorities)
	wanted.Authorities = authorities
	// A page of a release before these were choices sends none of their
	// fields: they stay as saved, and so does the trust in every authority.
	if _, sent := r.PostForm["clients"]; !sent {
		wanted.Split, wanted.AdminNames, wanted.KioskNames, wanted.Authorities = saved.Split, saved.AdminNames, saved.KioskNames, saved.Authorities
		wanted.Clients, wanted.AdminClients, wanted.KioskClients = saved.Clients, saved.AdminClients, saved.KioskClients
	}
	// Nor does it send the networks: an audience that no field names would
	// read as open to all of them.
	if _, sent := r.PostForm["admin_networks"]; !sent {
		wanted.AdminRestrict, wanted.AdminNetworks, wanted.KioskRestrict, wanted.KioskNetworks = saved.AdminRestrict, saved.AdminNetworks, saved.KioskRestrict, saved.KioskNetworks
		wanted.TrustProxies, wanted.Proxies, wanted.Listen, wanted.Addresses = saved.TrustProxies, saved.Proxies, saved.Listen, saved.Addresses
	}
	// A page of a release before the header was a choice sends no field of
	// it, and no tick would read as the header turned off: it stays as saved.
	if _, sent := r.PostForm["hsts_age"]; !sent {
		wanted.HSTS, wanted.HSTSAge, wanted.HSTSSubdomains = saved.HSTS, saved.HSTSAge, saved.HSTSSubdomains
	}
	// Nor does a page of a release before HTTP/1.1 and HTTP/2 were choices
	// send a tick for either, which would read as both taken away. The page
	// that lists them says so in a field of its own.
	if _, sent := r.PostForm["versions"]; !sent {
		wanted.NoHTTP1, wanted.NoHTTP2 = saved.NoHTTP1, saved.NoHTTP2
	}
	if r.PostFormValue("defaults") != "" {
		return system.Defaults().Web, nil
	}
	return wanted, pasted
}

// saveWeb saves the Web Server page, restores its defaults, or previews the
// resulting policy, all through the checks the root job repeats before it
// writes anything (system.Web.Resolve).
func (h *Handler) saveWeb(w http.ResponseWriter, r *http.Request, user store.User) {
	state := h.system.Look()
	wanted, pasted := h.webChoices(r, state.Request.Web)
	// What was pasted and could not be read stays in its field, with the
	// trust ticked for it, unless it holds a key: that one is not sent back
	// over the network.
	submitted := func() content {
		page := h.webData(r, h.system.Look(), wanted)
		if text := r.PostFormValue("ca_new"); pasted != nil && !strings.Contains(text, "PRIVATE KEY") {
			page.Pasted, page.New = text, ticks(r, system.Authority{}, pastedPrint)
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
		page.Preview, page.Refuses, page.Notes = &next, page.refused(next), notes(clean, page.InForce, next)
		h.reply(w, r, user, http.StatusOK, page, "Successfully generated a preview without saving the settings. The preview is at the end of this page.")
		return
	}
	was, _ := inForce(state.Status.Web, leaf)
	if refused := h.shutOut(r, clean, next, was); refused != "" {
		h.reject(w, r, user, submitted(), "Failed to save the settings: "+refused)
		return
	}
	if h.unsaved(w, r, user, h.system.SaveWeb(clean), submitted) {
		return
	}
	changed(r, "web server")
	said := "Successfully saved the settings. If they changed, the web server restarts within one minute, or after a running update. " +
		"If it fails to start, or does not serve the settings, the previous settings are restored."
	page := h.webData(r, h.system.Look(), clean)
	// The root job lets every change wait that is made while an earlier one
	// does, and undoes them together.
	confirm := "After the restart, select Confirm on this page within " + counted(int(system.ConfirmWithin/time.Minute), "minute") + ", or the "
	if state.Status.Web.Pending != nil {
		said += "\nAn earlier change is not confirmed yet. " + confirm + "settings from before both changes are restored."
	} else if refused := page.refused(next); len(refused) > 0 {
		// Each has a line: what is refused holds commas of its own.
		for _, lost := range refused {
			said += "\nNo longer accepted: " + lost + "."
		}
		said += "\n" + confirm + "previous settings are restored."
	}
	for _, note := range notes(clean, page.InForce, next) {
		said += "\n" + note
	}
	if leaf != nil && clean.Restrict {
		if bare := certs.Uncovered(leaf, clean.Names); len(bare) > 0 {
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
		h.reject(w, r, user, page(), "Failed to confirm the change: this page was opened as "+hostOf(r)+", which is not an Admin hostname.")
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
	var list []system.Authority
	for _, a := range saved {
		if print := system.Print(a.Certificate); !slices.Contains(r.PostForm["ca_remove"], print) {
			list = append(list, ticks(r, a, print))
		}
	}
	text := r.PostFormValue("ca_new")
	if strings.TrimSpace(text) == "" {
		return list, nil
	}
	cert, err := certs.ClientAuthority([]byte(text), h.here())
	if err != nil {
		return list, err
	}
	return append(list, ticks(r, system.Trust(cert), pastedPrint)), nil
}

// pastedPrint is the value of the form's ticks for the certificate that is
// pasted into it, which has no fingerprint yet.
const pastedPrint = "new"

// ticks returns a with the trust that the form ticks for it under print.
func ticks(r *http.Request, a system.Authority, print string) system.Authority {
	in := func(field string) bool { return slices.Contains(r.PostForm[field], print) }
	a.Shared, a.Admin, a.Kiosk = in("ca_shared"), in("ca_admin"), in("ca_kiosk")
	return a
}

// staffAddress returns why the public address cannot stay as it is with the
// choices, or "": the sign-in with Microsoft returns to it, which is a staff
// page, so with separate hostnames it must name one of the staff pages'. The
// page that asks adds what to do, which is on the other page.
func staffAddress(w system.Web, address *url.URL) string {
	if !w.Split || address == nil || address.Host == "" || slices.Contains(w.AdminNames, strings.ToLower(address.Hostname())) {
		return ""
	}
	return "the public address, " + address.String() + ", is not an Admin hostname, and the sign-in with Microsoft returns to it."
}

// notes returns what a preview and a saved change both say of the choices
// besides the policy: of networks that restrict nothing, then of hostnames
// and client certificates.
func notes(clean system.Web, inForce *system.Effective, next system.Effective) []string {
	return append(universal(clean), moved(clean, inForce, next)...)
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
			"Staff sign in again under an Admin hostname: a browser keeps a session for the hostname it signed in under.",
			"A tablet that was enrolled under another hostname than a Kiosk hostname must be enrolled again.",
			"The redirect URI registered with Microsoft Entra ID must be the public address under Settings, which is an Admin hostname.")
	}
	// Each is said once, for every audience it holds for, and holds before
	// and after the save alike: a preview and a saved change both say it.
	sites := clean.Sites()
	if slices.ContainsFunc(sites, func(s system.Site) bool { return s.Clients != "" }) {
		notes = append(notes, "Client certificates add to sign-in and enrollment and replace neither. No revocation list is checked: remove a CA certificate to end its trust.")
	}
	if slices.ContainsFunc(sites, func(s system.Site) bool { return s.Clients == system.ClientsRequired && s.Kiosk }) {
		notes = append(notes, "A tablet without an installed client certificate cannot open the kiosk.")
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
	}{{"Admin", w.AdminRestrict, w.AdminNetworks}, {"Kiosk", w.KioskRestrict, w.KioskNetworks}} {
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
// this browser, or "": they would refuse it or the hostname it opened this
// page under, they name an address that the server does not have, or they
// leave the sign-in with Microsoft without a staff page. What cannot be known
// before the restart, the confirmation decides afterwards.
func (h *Handler) shutOut(r *http.Request, clean system.Web, next system.Effective, inForce *system.Effective) string {
	// While the trusted proxies stay as they are, the address that the
	// restricted staff pages will see is the one they see now. Without
	// choices in force, as before the root job's first answer, no proxy
	// counts as trusted, as moved counts the hostnames as shared.
	was := system.Effective{}
	if inForce != nil {
		was = *inForce
	}
	if next.Staff != nil && slices.Equal(was.Proxies, next.Proxies) {
		switch address, ok := client(r); {
		case !ok:
			return "this browser's address could not be determined, so the Admin networks were not checked against it. Try again in one minute."
		case !system.Covers(next.Staff, address):
			return "this browser's address, " + address.String() + ", is not in the Admin networks. Add it, or open this page from a listed network."
		}
	}
	if address := clean.Unassigned(h.local()); address != "" {
		return address + " is not an address of this server. Its addresses are listed under Listening Addresses."
	}
	// The list is accepted only from a browser that opened this page under
	// a listed name, so that an Administrator cannot lock themselves out.
	here := hostOf(r)
	if clean.Restrict && !slices.Contains(clean.Names, here) {
		return "this page was opened as " + here + ", which is not a listed hostname. Add " + here + " to the list, or open this page under a listed hostname."
	}
	// Nor from a hostname that will serve the kiosk alone, where no staff
	// page answers.
	if clean.Split && !slices.Contains(clean.AdminNames, here) {
		return "this page was opened as " + here + ", which is not an Admin hostname. Add " + here + " to the Admin hostnames, or open this page under one of them."
	}
	address := h.settings.Get().Address
	if problem := staffAddress(clean, address); problem != "" {
		return problem + " Add " + address.Hostname() + " to the Admin hostnames, or change the public address under Settings first."
	}
	// A browser names no server for an address, so one that opened this page
	// by address could not open it again, nor confirm the change.
	if clean.StrictSNI && system.Address(here) {
		return "this page was opened by the IP address " + here + ", and a browser sends no TLS server name for an address. Open this page under a hostname, then save again."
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
	h.reply(w, r, user, http.StatusOK, page(), said+" The result is displayed under Verification within one minute, or after a running update.")
}

package admin

import (
	"cmp"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/system"
)

// acmeCard is the Let's Encrypt card of the TLS Certificate page. The
// choices go to the root job, which checks them again and reports back;
// nothing here talks to the CA or the DNS.
type acmeCard struct {
	system.ACME
	// Form is what the form shows: the choices, or a rejected form as it was
	// sent.
	Form  system.ACME
	State system.ACMEState
	// Source reports whether the served certificate is the one last
	// installed from Let's Encrypt. Chosen reports whether the page opens on
	// this card's form: once a hostname is saved, and in an answer to the
	// form, which a browser without the script loads as a new page.
	Source, Chosen bool
	// The report's times, in the reader's time zone.
	Next, Succeeded, Installed string
	Tested, Ordered            *acmeRun
	// Testing reports whether a test that was asked for has not reported:
	// the steps of the test before it say nothing about these settings. An
	// order that runs leaves the steps of the test it follows in place.
	Testing bool
	// Accepted reports whether the accepted agreement is the one the CA
	// names now.
	Accepted bool
	// Link is set when a browser can open the agreement.
	Link string
	// Code is the DNS provider that the form shows, the chosen one or the
	// default. Providers are the choices: those that the root job listed
	// from the ACME client, after Code by itself where the client does not
	// list it, so that no other provider shows as the chosen one.
	Code      string
	Providers []system.Provider
	// Record is the DNS-PERSIST-01 record the last run asked to be
	// published, while that run's problem stands.
	Record string
	// Cataloged reports whether the root job has listed the client's
	// providers, and Listed whether Code is one of them: Credentials and
	// Optional are the fields of its variables, in the client's two groups.
	// Kept reports whether any has a saved value, and Opened whether the
	// Optional ones show.
	Cataloged, Listed, Kept, Opened bool
	Credentials, Optional           []acmeVariable
	// catalog is the root job's list and named the name in it of the
	// provider that the form shows. keeps are the names of the variables
	// that have a saved value, and of is their provider. The card never
	// holds a value.
	catalog []system.Provider
	named   string
	keeps   []string
	of      string
}

type acmeRun struct {
	system.ACMERun
	When string
}

// acmeVariable is the field of one variable of the DNS provider.
type acmeVariable struct {
	system.Variable
	// Saved marks a variable that has a value, which no page shows again.
	Saved bool
}

// variableField is the prefix of the form field of a variable. A variable's
// name holds no dot, so no other field of the form begins with it.
const variableField = "var."

func (h *Handler) acmeCard(r *http.Request, state system.State, served *certs.Info) acmeCard {
	s := state.Status.ACME
	card := acmeCard{ACME: state.Request.ACME, State: s, Succeeded: h.when(r, s.Succeeded), Installed: h.when(r, s.Installed)}
	card.Chosen = card.Name != ""
	// Nothing is ordered until a test of the choices has passed, or while
	// the root job lacks something it needs.
	if s.Ready == "" && s.Tested.Passed(card.ACME) {
		card.Next = h.when(r, s.Next)
	}
	card.Source = served != nil && s.Certificate != "" && served.Fingerprint == s.Certificate
	kept := h.system.Credentials()
	card.keeps, card.of = slices.Collect(maps.Keys(kept.Values)), kept.Provider
	card.catalog = h.system.Providers()
	if strings.HasPrefix(s.Terms, "https://") {
		card.Link = s.Terms
	}
	card.fill(card.ACME)
	shown := func(run *system.ACMERun) *acmeRun {
		if run == nil {
			return nil
		}
		return &acmeRun{ACMERun: *run, When: h.when(r, run.At)}
	}
	card.Tested, card.Ordered = shown(s.Tested), shown(s.Ordered)
	card.Testing = card.Test != 0 && (s.Tested == nil || s.Tested.Serial < card.Test)
	// The newer run decides: an order that found the test's record ends the
	// request, and an order's record is the production account's, not the
	// test's.
	var newest *system.ACMERun
	for _, run := range []*system.ACMERun{s.Tested, s.Ordered} {
		if run != nil && (newest == nil || run.At.After(newest.At)) {
			newest = run
		}
	}
	if newest != nil {
		card.Record = newest.Record
	}
	return card
}

// fill puts these choices into the form, with the fields of their DNS
// provider. The fields are there under every method, so that a change to
// DNS-01 in the browser, which saves nothing, finds them.
func (c *acmeCard) fill(form system.ACME) {
	c.Form, c.Accepted = form, form.Terms != "" && form.Terms == c.State.Terms
	c.Code, c.Providers, c.Cataloged = cmp.Or(form.Provider, system.DefaultProvider), c.catalog, len(c.catalog) > 0
	c.Listed, c.Kept, c.Opened, c.Credentials, c.Optional, c.named = false, false, false, nil, nil, c.Code
	at := slices.IndexFunc(c.catalog, func(p system.Provider) bool { return p.Code == c.Code })
	if at < 0 {
		c.Providers = append([]system.Provider{{Code: c.Code}}, c.catalog...)
		return
	}
	c.Listed, c.named = true, cmp.Or(c.catalog[at].Name, c.Code)
	for _, variable := range c.catalog[at].Variables {
		one := acmeVariable{Variable: variable, Saved: c.of == c.Code && slices.Contains(c.keeps, variable.Name)}
		c.Kept, c.Opened = c.Kept || one.Saved, c.Opened || one.Saved && variable.Optional
		if variable.Optional {
			c.Optional = append(c.Optional, one)
		} else {
			c.Credentials = append(c.Credentials, one)
		}
	}
	// What the client lists as additional is not always optional: for RFC
	// 2136 it lists only the name server as a credential, and the TSIG key's
	// name, secret and algorithm among the additional ones. A provider with
	// fewer than two credentials therefore shows them all.
	c.Opened = c.Opened || len(c.Credentials) < 2
}

// posted returns the choices with the fields of the form as they were sent.
func posted(r *http.Request, a system.ACME) system.ACME {
	a.Name, a.Contact, a.Key = formValue(r, "name"), formValue(r, "contact"), ""
	a.Method, a.Provider = r.PostFormValue("method"), r.PostFormValue("provider")
	if r.PostFormValue("key") == system.KeyRSA {
		a.Key = system.KeyRSA
	}
	return a
}

// saveCredentials stores the values sent for the DNS provider's variables,
// before the choices that use them are saved, and reports whether any were
// sent. With another method the fields are hidden, and what they hold is not
// saved.
func (h *Handler) saveCredentials(r *http.Request, a system.ACME) (bool, error) {
	code := a.DNSProvider()
	if code == "" {
		return false, nil
	}
	values := map[string]string{}
	for name, sent := range r.PostForm {
		if variable, ok := strings.CutPrefix(name, variableField); ok && sent[0] != "" {
			values[variable] = sent[0]
		}
	}
	replace := ticked(r, "replace")
	if len(values) == 0 && !replace {
		return false, nil
	}
	return true, h.system.SaveCredentials(code, values, replace)
}

// saveACME takes the card's buttons. A test orders from the CA's staging
// environment and installs nothing; the root job orders production
// certificates only once a test of the same choices passed, and asks
// whether a renewal is due at most every ten minutes. Turning on saves the
// form as a test does and asks for the test that is still missing, so that
// the order follows without another step. Turning off forgets the choices
// and leaves the certificate. Choosing another DNS provider is a preview: it
// shows that provider's fields and saves nothing.
func (h *Handler) saveACME(w http.ResponseWriter, r *http.Request, user store.User) {
	state := h.system.Look()
	a := state.Request.ACME
	// A rejected form comes back as it was sent.
	sent := func() content {
		page := h.certificateData(r)
		page.ACME.fill(a)
		page.ACME.Chosen = true
		return page
	}
	if r.PostFormValue("preview") != "" {
		// The form comes back as it was sent, the agreement's tick too. A
		// value typed into a field of the provider shown before is in no
		// answer: no page holds a value.
		a = posted(r, a)
		a.Terms = r.PostFormValue("terms")
		page := h.certificateData(r)
		page.ACME.fill(a)
		page.ACME.Chosen = true
		if !page.ACME.Listed {
			h.reject(w, r, user, page, "Provider must be one of the listed DNS providers.")
			return
		}
		h.reply(w, r, user, http.StatusOK, page, "Successfully listed the fields of "+page.ACME.named+" without saving the settings.")
		return
	}
	do, test := r.PostFormValue("do"), false
	switch do {
	case "test", "on":
		a = posted(r, a)
		// The root job compares the agreement as the page showed it with the
		// one the CA names before every order.
		if accepted := r.PostFormValue("terms"); accepted != "" {
			if accepted != state.Status.ACME.Terms {
				h.reject(w, r, user, sent(), "Failed to save the settings: the subscriber agreement changed. Read it again before accepting it.")
				return
			}
			a.Terms = accepted
		}
		a.On = a.On || do == "on"
		// The choices are checked before the credentials are stored, so
		// that a form refused for its hostname stores nothing.
		checked, err := a.Clean()
		entered := false
		if err == nil {
			entered, err = h.saveCredentials(r, checked)
		}
		if h.unsaved(w, r, user, err, sent) {
			return
		}
		// Turning on tests what no test has passed with: other choices, or
		// credentials entered with it. The root job orders once that test
		// has passed.
		test = do == "test" || entered || !state.Status.ACME.Tested.Passed(checked)
	case "renew":
		why := ""
		switch reported := state.Status.ACME; {
		case !a.On:
			why = "certificates from Let's Encrypt are not turned on."
		case !reported.Tested.Passed(a):
			why = "no test of these settings has passed. Select Save and test."
		case reported.Ready != "":
			why = "the ACME client is not ready. " + reported.Ready
		}
		if why != "" {
			h.reject(w, r, user, sent(), "Failed to renew the certificate: "+why)
			return
		}
	case "pause", "resume":
		a.Paused = do == "pause"
	case "off":
		a = system.ACME{}
	default:
		h.reject(w, r, user, sent(), "Failed to save the settings: unknown action.")
		return
	}
	err := h.system.SaveACME(a)
	switch {
	case err == nil && test:
		err = h.system.TestACME()
	case err == nil && do == "renew":
		err = h.system.RenewACME()
	}
	if h.unsaved(w, r, user, err, sent) {
		return
	}
	changed(r, "lets encrypt "+do)
	said := map[string]string{
		"test": "Successfully saved the settings. The test starts within one minute and orders a certificate from the " +
			"staging environment, which is not installed.",
		"on": "Successfully turned on certificates from Let's Encrypt. A certificate is ordered within one minute " +
			"and installed when it passes its checks.",
		"renew":  "Successfully requested a renewal. Let's Encrypt is asked within ten minutes whether the certificate is due.",
		"pause":  "Successfully paused automatic renewal. The certificate expires unless it is renewed or replaced.",
		"resume": "Successfully resumed automatic renewal.",
		"off":    "Successfully turned off certificates from Let's Encrypt. The certificate in force stays until it is replaced.",
	}[do]
	if do == "on" && test {
		said = "Successfully turned on certificates from Let's Encrypt. A test starts within one minute, " +
			"and a certificate is ordered and installed once it has passed."
	}
	h.reply(w, r, user, http.StatusOK, h.certificateData(r), said)
}

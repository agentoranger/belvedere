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
	"github.com/agentoranger/belvedere/internal/web"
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
	// installed from Let's Encrypt.
	Source bool
	// The report's times, in the reader's time zone.
	Next, Succeeded, Installed string
	Tested, Ordered            *acmeRun
	// Accepted reports whether the accepted agreement is the one the CA
	// names now.
	Accepted bool
	// Link is set when a browser can open the agreement.
	Link string
	// Code is the chosen DNS provider or the default; Providers are the
	// client's, or that one until they are known.
	Code      string
	Providers []string
	// Record is the DNS-PERSIST-01 record the last run asked to be
	// published, while that run's problem stands.
	Record string
	// Listed reports whether the root job listed the variables of the DNS
	// provider that the form shows: Credentials and Optional are their
	// fields, in the client's two groups, and Kept reports whether any has a
	// saved value, and Opened whether one of the Optional ones has. Awaited
	// reports whether that provider is the saved one, which the root job
	// lists next.
	Listed, Kept, Opened, Awaited bool
	Credentials, Optional         []acmeVariable
	// keeps are the names of the variables that have a saved value, and of
	// is their provider. The card never holds a value.
	keeps []string
	of    string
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
	// Nothing is ordered until a test of the choices has passed, or while
	// the root job lacks something it needs.
	if s.Ready == "" && s.Tested.Passed(card.ACME) {
		card.Next = h.when(r, s.Next)
	}
	card.Source = served != nil && s.Certificate != "" && served.Fingerprint == s.Certificate
	kept := h.system.Credentials()
	card.keeps, card.of = slices.Collect(maps.Keys(kept.Values)), kept.Provider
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

// fill puts these choices into the form.
func (c *acmeCard) fill(form system.ACME) {
	c.Form, c.Accepted = form, form.Terms != "" && form.Terms == c.State.Terms
	c.Code, c.Providers = cmp.Or(form.Provider, system.DefaultProvider), c.State.Providers
	if len(c.Providers) == 0 {
		c.Providers = []string{c.Code}
	}
	// The fields are those of the provider that the root job asked the
	// client about. For another one, the page would take values under names
	// that the root job then refuses.
	c.Listed, c.Kept, c.Opened, c.Credentials, c.Optional = form.Method == "" && c.State.Listed == c.Code, false, false, nil, nil
	c.Awaited = c.Name != "" && c.DNSProvider() == c.Code
	if !c.Listed {
		return
	}
	for _, variable := range c.State.Variables {
		one := acmeVariable{Variable: variable, Saved: c.of == c.Code && slices.Contains(c.keeps, variable.Name)}
		c.Kept, c.Opened = c.Kept || one.Saved, c.Opened || one.Saved && variable.Optional
		if variable.Optional {
			c.Optional = append(c.Optional, one)
		} else {
			c.Credentials = append(c.Credentials, one)
		}
	}
}

// saveCredentials stores the values sent for the DNS provider's variables,
// before the choices that use them are saved. Values for a provider whose
// variables the root job has not listed are refused: nothing says which of
// them the provider reads. With another method the fields are hidden, and
// what they hold is not saved.
func (h *Handler) saveCredentials(r *http.Request, listed system.ACMEState, a system.ACME) error {
	code := a.DNSProvider()
	if code == "" {
		return nil
	}
	values := map[string]string{}
	for name, sent := range r.PostForm {
		if variable, ok := strings.CutPrefix(name, variableField); ok && sent[0] != "" {
			values[variable] = sent[0]
		}
	}
	replace := ticked(r, "replace")
	switch {
	case len(values) == 0 && !replace:
		return nil
	case listed.Listed != code:
		return web.Problem("Save the DNS provider first, then enter its credentials.")
	}
	return h.system.SaveCredentials(code, listed.Variables, values, replace)
}

// saveACME takes the card's buttons. A test orders from the CA's staging
// environment and installs nothing; the root job orders production
// certificates only once a test of the same choices passed, and asks
// whether a renewal is due at most every ten minutes. Turning off forgets
// the choices and removes the ACME client but leaves the certificate.
func (h *Handler) saveACME(w http.ResponseWriter, r *http.Request, user store.User) {
	state := h.system.Look()
	a := state.Request.ACME
	// A rejected form comes back as it was sent.
	sent := func() content {
		page := h.certificateData(r)
		page.ACME.fill(a)
		return page
	}
	do := r.PostFormValue("do")
	switch do {
	case "test", "on":
		a.Name, a.Contact, a.Key = formValue(r, "name"), formValue(r, "contact"), ""
		a.Method, a.Provider = r.PostFormValue("method"), r.PostFormValue("provider")
		if r.PostFormValue("key") == system.KeyRSA {
			a.Key = system.KeyRSA
		}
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
		if err == nil {
			err = h.saveCredentials(r, state.Status.ACME, checked)
		}
		if h.unsaved(w, r, user, err, sent) {
			return
		}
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
	case err == nil && do == "test":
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
		"on": "Successfully turned on certificates from Let's Encrypt. A certificate is ordered within one minute of a passed test " +
			"and installed when it passes its checks.",
		"renew":  "Successfully requested a renewal. Let's Encrypt is asked within ten minutes whether the certificate is due.",
		"pause":  "Successfully paused automatic renewal. The certificate expires unless it is renewed or replaced.",
		"resume": "Successfully resumed automatic renewal.",
		"off":    "Successfully turned off certificates from Let's Encrypt. The certificate in force stays until it is replaced.",
	}[do]
	h.reply(w, r, user, http.StatusOK, h.certificateData(r), said)
}

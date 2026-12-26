package admin

import (
	"cmp"
	"net/http"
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
}

type acmeRun struct {
	system.ACMERun
	When string
}

func (h *Handler) acmeCard(r *http.Request, state system.State, served *certs.Info) acmeCard {
	s := state.Status.ACME
	card := acmeCard{ACME: state.Request.ACME, State: s, Succeeded: h.when(r, s.Succeeded), Installed: h.when(r, s.Installed)}
	// Nothing is ordered until a test of the choices has passed, or while
	// the root job lacks something it needs.
	if s.Ready == "" && s.Tested.Passed(card.ACME) {
		card.Next = h.when(r, s.Next)
	}
	card.Source = served != nil && s.Certificate != "" && served.Fingerprint == s.Certificate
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

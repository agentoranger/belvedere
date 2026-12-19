package admin

import (
	"cmp"
	"net/http"
	"strings"

	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/system"
)

// The Let's Encrypt card of the TLS Certificate page. The choices go to the
// root job, which checks them again; what it can reach and what it found
// come back in its report. Nothing here talks to the CA or the DNS.

// acmeCard is the card's content.
type acmeCard struct {
	system.ACME
	State system.ACMEState
	// Source reports whether the served certificate is the one the root job
	// last installed from Let's Encrypt.
	Source bool
	// The report's times, in the installation's time zone.
	Next, Succeeded, Failing, Installed string
	Tested, Ordered                     *acmeRun
	// Accepted reports whether the agreement accepted is the one the CA
	// names now.
	Accepted bool
	// Link is the agreement's address when a browser can open it.
	Link string
	// Code is the DNS provider chosen, or the default one, and Providers
	// those the form offers: the client's, or that one until they are known.
	Code      string
	Providers []string
	// Record is the DNS-PERSIST-01 record the last run asked to be
	// published, while that run's problem stands.
	Record string
}

// acmeRun is a run's report with its time.
type acmeRun struct {
	system.ACMERun
	When string
}

func (h *Handler) acmeCard(state system.State, served *certs.Info) acmeCard {
	s := state.Status.ACME
	card := acmeCard{ACME: state.Request.ACME, State: s, Next: h.when("", s.Next), Succeeded: h.when("", s.Succeeded),
		Failing: h.when("", s.Failing), Installed: h.when("", s.Installed)}
	card.Source = served != nil && s.Certificate != "" && served.Fingerprint == s.Certificate
	card.Accepted = card.Terms != "" && card.Terms == s.Terms
	if strings.HasPrefix(s.Terms, "https://") {
		card.Link = s.Terms
	}
	card.Code, card.Providers = cmp.Or(card.Provider, system.DefaultProvider), s.Providers
	if len(card.Providers) == 0 {
		card.Providers = []string{card.Code}
	}
	for run, into := range map[*system.ACMERun]**acmeRun{s.Tested: &card.Tested, s.Ordered: &card.Ordered} {
		if run != nil {
			*into = &acmeRun{ACMERun: *run, When: h.when("", run.At)}
		}
	}
	// The newer run decides: a record the test asked for is no longer asked
	// for once an order found it, and an order's record is the production
	// account's, which differs from the test's.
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

// saveACME takes the card's buttons. Save and Test saves the choices and
// asks for a test, which orders from the CA's staging environment and
// installs nothing. Turn on asks for production certificates, which the
// root job orders once a test of the same choices passed. Renew when due
// asks the CA whether a renewal is due, and the root job allows that once
// every ten minutes. Pause and Resume turn automatic renewal off and on.
// Turn off forgets the choices and removes the ACME client, and leaves the
// certificate in force.
func (h *Handler) saveACME(w http.ResponseWriter, r *http.Request, user store.User) {
	state := h.system.Look()
	a := state.Request.ACME
	page := func() content { return h.certificateData(r) }
	do := r.PostFormValue("do")
	switch do {
	case "test", "on":
		a.Name, a.Contact, a.Key = formValue(r, "name"), formValue(r, "contact"), ""
		a.Method, a.Provider = r.PostFormValue("method"), r.PostFormValue("provider")
		if r.PostFormValue("key") == system.KeyRSA {
			a.Key = system.KeyRSA
		}
		// The agreement is accepted as the page showed it, which the root
		// job compares with the one the CA names before every order.
		if accepted := r.PostFormValue("terms"); accepted != "" {
			if accepted != state.Status.ACME.Terms {
				h.reject(w, r, user, page(), "Failed to save the settings: the subscriber agreement changed. Read it again before accepting it.")
				return
			}
			a.Terms = accepted
		}
		a.On = a.On || do == "on"
	case "renew":
		if !a.On {
			h.reject(w, r, user, page(), "Failed to renew the certificate: certificates from Let's Encrypt are not turned on.")
			return
		}
	case "pause", "resume":
		a.Paused = do == "pause"
	case "off":
		a = system.ACME{}
	default:
		h.reject(w, r, user, page(), "Failed to save the settings: unknown action.")
		return
	}
	err := h.system.SaveACME(a)
	switch {
	case err == nil && do == "test":
		err = h.system.TestACME()
	case err == nil && do == "renew":
		err = h.system.RenewACME()
	}
	if h.unsaved(w, r, user, err, page) {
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
	h.reply(w, r, user, http.StatusOK, page(), said)
}

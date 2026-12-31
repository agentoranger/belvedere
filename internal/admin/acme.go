package admin

import (
	"cmp"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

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
	// Testing reports whether a test that was asked for has not reported:
	// the steps of the test before it say nothing about these settings. An
	// order that runs leaves the steps of the test it follows in place.
	Testing bool
	// Accepted reports whether the accepted agreement is the one the CA
	// names now, or the CA names none.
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
	// Get reports whether the form's main button asks for a certificate:
	// until certificates are turned on, and while the agreement that the CA
	// names is not the accepted one.
	Get bool
	// Lines are the progress of what was asked for last: the steps of the
	// test, then the order and the install once certificates are turned on.
	// Busy reports whether any of it is still to come by itself, so that
	// the page follows it, and Failed whether the last order failed, so
	// that the page says how to order again without the wait.
	Lines  []acmeLine
	Busy   bool
	Failed bool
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

// acmeLine is one line of the progress: what passed, what failed, what runs
// or starts by itself (wait), and what comes after it (todo).
type acmeLine struct {
	State, Text string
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
	card := acmeCard{ACME: state.Request.ACME, Succeeded: h.when(r, s.Succeeded), Installed: h.when(r, s.Installed)}
	// The last order and its schedule are those of one certificate. The root
	// job orders another hostname or key type as soon as its test has passed,
	// whatever became of the order before it: that order's failure is not
	// this certificate's, and neither is its next attempt.
	if s.Ordered != nil && !s.Ordered.SameCertificate(card.ACME) {
		s.Ordered, s.Next = nil, time.Time{}
	}
	card.State = s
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
	card.Testing = unreported(state)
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
	card.Get = !card.On || !card.Accepted
	card.progress(h.now(), !state.Waiting(), state.Status.Web.Pending != nil)
	return card
}

// unreported reports whether a test that was asked for is still to report. A
// request that came with a data directory copied from another server names a
// test that ran there: the root job takes it as handled, starts none for it
// and has started no run at all, so that test never reports, and Save and
// test must ask for one here.
func unreported(state system.State) bool {
	a, s := state.Request.ACME, state.Status.ACME
	if a.Test == 0 || s.Tested != nil && s.Tested.Serial >= a.Test {
		return false
	}
	return state.Waiting() || s.Running || s.Ready != "" || !s.Started.IsZero()
}

// progress lists what the root job did and does for the choices: the test
// that was asked for, then, once certificates are turned on, the order that
// follows a test that passed and the install that follows the order. The
// client reports a run when it ends, so a run in progress is one line with
// the time since its start. What keeps the client from running counts only
// once the root job has answered the request: before, it is the report of
// the choices before these. pending reports whether a change of the web
// server waits for a browser's confirmation.
func (c *acmeCard) progress(now time.Time, answered, pending bool) {
	s := c.State
	add := func(state, text string) { c.Lines = append(c.Lines, acmeLine{state, text}) }
	running := func(what string) {
		c.Busy = true
		if !s.Running {
			add("wait", what+": starting")
			return
		}
		since := max(now.Sub(s.Started), 0).Round(time.Second)
		add("wait", fmt.Sprintf("%s: running for %d:%02d", what, since/time.Minute, since%time.Minute/time.Second))
	}
	switch {
	case c.Testing && answered && s.Ready != "" && !s.Running:
		add("fail", "Test: "+s.Ready)
	case c.Testing:
		running("Test")
	case c.Tested != nil:
		for i, step := range c.Tested.Steps {
			switch {
			case step.Problem == "" && i == len(c.Tested.Steps)-1:
				// The last step of a test that passed is the test's own
				// line, with its time as on the order's.
				add("pass", "Test: passed, "+c.Tested.When)
			case step.Problem == "":
				add("pass", step.Name+": passed")
			case step.Problem == system.Unaccepted(s.Terms):
				// Every first test stops here, which is no failure.
				add("wait", "Subscriber agreement: accept it and select Get certificate.")
			default:
				add("fail", step.Name+": "+step.Problem)
			}
		}
	}
	if !c.On {
		return
	}
	switch tested := !c.Testing && s.Tested.Passed(c.ACME); {
	case !tested:
		add("todo", "Order: pending a passed test")
	case s.Running:
		running("Order")
	case s.Ordered != nil && s.Ordered.Problem != "":
		add("fail", "Order: "+s.Ordered.Problem)
		// The root job tries again by itself after a wait that grows with
		// every failure, and at once when it is asked to check the renewal.
		c.Failed = true
		switch {
		case c.Paused:
			add("todo", "Next attempt: none while renewal is paused")
		case c.Next != "":
			add("todo", "Next attempt: "+c.Next)
		}
	case s.Ordered != nil:
		// Another validation method or DNS provider is no other certificate:
		// the root job orders again when the one it has is due.
		add("pass", "Order: passed, "+c.Ordered.When)
	case c.Paused:
		add("todo", "Order: renewal is paused")
	case s.Ready != "":
		add("todo", "Order: pending the ACME client")
	case pending:
		// The root job starts no order until the change is confirmed or
		// undone, which can take until the change's deadline: an order shown
		// as starting would be followed all that time.
		add("todo", "Order: pending the confirmation of the web server settings")
	default:
		running("Order")
	}
	switch {
	case c.Source:
		add("pass", "Install: active since "+c.Installed)
	case s.Uninstalled != "":
		add("fail", "Install: "+s.Uninstalled)
	default:
		add("todo", "Install: pending an issued certificate")
	}
}

// fill puts these choices into the form, with the fields of their DNS
// provider. The fields are there under every method, so that a change to
// DNS-01 in the browser, which saves nothing, finds them.
func (c *acmeCard) fill(form system.ACME) {
	c.Form, c.Accepted = form, c.State.NoTerms || form.Terms != "" && form.Terms == c.State.Terms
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
	a.Name, a.Contact, a.Key = formValue(r, "name"), formValue(r, "contact"), r.PostFormValue("key")
	a.Method, a.Provider = r.PostFormValue("method"), r.PostFormValue("provider")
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
// whether a renewal is due at most every ten minutes. Get certificate turns
// certificates on: it saves the form as a test does and asks for the test
// that is still missing, so that the order follows without another step. A
// test of the same choices that has not reported is not asked for again.
// Turning off forgets the choices
// and leaves the certificate. Choosing another DNS provider is a preview: it
// shows that provider's fields and saves nothing.
func (h *Handler) saveACME(w http.ResponseWriter, r *http.Request, user store.User) {
	state := h.system.Look()
	a := state.Request.ACME
	// A rejected form comes back as it was sent.
	sent := func() content {
		page := h.certificateData(r)
		page.ACME.fill(a)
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
		if !page.ACME.Listed {
			h.reject(w, r, user, page, "Provider must be one of the listed DNS providers.")
			return
		}
		h.reply(w, r, user, http.StatusOK, page, "Successfully listed the fields of "+page.ACME.named+" without saving the settings.")
		return
	}
	do, test, unnamed, repeated := r.PostFormValue("do"), false, false, false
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
		// Until the CA has named its agreement there is none to accept, so
		// the button asks for a test, which stops at the agreement and shows
		// it. A CA that names none has none to accept, and one that names one
		// has it accepted before anything is ordered.
		named := state.Status.ACME
		if unnamed = do == "on" && a.Terms == "" && named.Terms == "" && !named.NoTerms; unnamed {
			do = "test"
		}
		a.On = a.On || do == "on"
		if a.On && a.Terms == "" && named.Terms != "" {
			h.reject(w, r, user, sent(), "The subscriber agreement must be accepted.")
			return
		}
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
		// A button pressed again changes nothing while the test of exactly
		// these choices has not reported: each press would otherwise add a
		// run of a minute or more ahead of the order.
		asked := state.Request.ACME
		asked.On = checked.On
		reported := state.Status.ACME.Tested
		repeated = !entered && asked == checked && unreported(state)
		// Turning on tests what no test has passed with: other choices, or
		// credentials entered with it. The root job orders once that test
		// has passed.
		test = !repeated && (do == "test" || entered || !reported.Passed(checked))
	case "renew":
		why := ""
		switch reported := state.Status.ACME; {
		case !a.On:
			why = "Let's Encrypt is disabled."
		case !reported.Tested.Passed(a):
			why = "no test of these settings has passed. Select Save and test."
		case reported.Ready != "":
			why = "the ACME client is not ready. " + reported.Ready
		}
		if why != "" {
			h.reject(w, r, user, sent(), "Failed to check the renewal: "+why)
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
		"test": "Successfully saved the settings. A test order is placed with the staging environment. " +
			"The test certificate is not installed.",
		"on":     "Successfully enabled Let's Encrypt. A certificate is ordered, and installed after it passes its checks.",
		"renew":  "Successfully requested a renewal check. It runs within ten minutes and renews the certificate if it is due.",
		"pause":  "Successfully paused automatic renewal. The certificate expires unless it is renewed or replaced.",
		"resume": "Successfully resumed automatic renewal.",
		"off":    "Successfully disabled Let's Encrypt. The active certificate remains until it expires or is replaced.",
	}[do]
	switch {
	case repeated && do == "on":
		said = "Successfully enabled Let's Encrypt. A test of these settings is in progress. " +
			"A certificate is ordered and installed after the test passes."
	case repeated:
		said = "Successfully saved the settings. A test of these settings is in progress. Its progress is displayed below."
	case unnamed:
		said = "Successfully saved the settings. The subscriber agreement is requested from the certificate authority " +
			"and displayed within seconds. Accept it, then select Get certificate."
	case do == "on" && test:
		said = "Successfully enabled Let's Encrypt. A test starts now. " +
			"A certificate is ordered and installed after the test passes."
	case do == "on" && state.Request.ACME.On:
		// Certificates were enabled already, so the order keeps its schedule.
		said = "Successfully saved the settings. A certificate is ordered at the next attempt, displayed under Renewal. " +
			"To order now, select Check renewal."
	case do == "off" && !state.Request.ACME.On:
		said = "Successfully deleted the Let's Encrypt settings and the saved DNS provider credentials."
	}
	h.reply(w, r, user, http.StatusOK, h.certificateData(r), said)
}

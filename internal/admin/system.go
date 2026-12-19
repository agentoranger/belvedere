package admin

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/system"
	"github.com/agentoranger/belvedere/internal/web"
)

// The pages for the service's environment: the web server, its
// certificate, the update run and the database file. The first three send
// a change request to the job that runs as root (the root job) and show
// its response (internal/system). Nothing here changes the container
// itself.

// certificatePath is the route to which a certificate is uploaded.
// maxCertificate is its body limit: a few files of a few kilobytes each.
const (
	certificatePath = "/admin/certificate"
	maxCertificate  = 1 << 20
)

// hostOf returns the host name or address a request was sent to, without
// the port.
func hostOf(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.Host); err == nil {
		return strings.ToLower(host)
	}
	return strings.ToLower(r.Host)
}

// answer is the root job's response, as shown on the three pages that send
// it requests.
type answer struct {
	// Never marks an installation where the root job has not run yet.
	Never bool
	// Waiting marks a change the root job has not processed yet.
	Waiting bool
	Problem string
	When    string
	Caddy   string
	// Pending is a change in force that waits for this browser's
	// confirmation until Until.
	Pending *system.Pending
	Until   string
}

func (h *Handler) answer(state system.State) answer {
	status := state.Status
	a := answer{Never: status.At.IsZero(), Waiting: state.Waiting(), Caddy: status.Caddy}
	if !a.Waiting {
		a.Problem = status.Problem
	}
	a.When = h.when("", status.At)
	if p := status.Web.Pending; p != nil && !a.Waiting {
		a.Pending, a.Until = p, h.when("", p.Deadline)
	}
	return a
}

// reload has the page reload every two seconds while a change waits for
// the root job. The page does not mention the wait, because the notice of
// the action that requested the change already did.
func (a answer) reload() int {
	if a.Waiting {
		return 2
	}
	return 0
}

// choice is one value of a fixed list, whether it is selected, and whether
// it is unavailable.
type choice struct {
	system.Option
	On, Off bool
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
	// Headers and Idles are the timeout choices.
	Headers, Idles []seconds
	// Names holds the host names, one per line.
	Names string
	// Here is the host name this request was sent to.
	Here   string
	Answer answer
	// Caps is what the root job found the installed web server can do.
	// Unavailable is why FIPS mode cannot be required, or empty; Validated
	// names the module's CMVP certificate when it can.
	Caps        system.Capabilities
	Unavailable string
	Validated   string
	// InForce is the policy the root job reports in force, and Preview the
	// policy of the choices a Preview sent.
	InForce, Preview *system.Effective
	// Problem is why the choices in force no longer resolve, if they do not.
	Problem  string
	Verified *verified
	// Key describes the served certificate's key, which the TLS 1.2 suites
	// and FIPS mode depend on.
	Key string
}

// seconds is one choice of a timeout.
type seconds struct {
	Value int
	Label string
	On    bool
}

func timeouts(list []int, on int, standard string) []seconds {
	out := make([]seconds, len(list))
	for i, n := range list {
		out[i] = seconds{Value: n, On: n == on, Label: standard}
		if n != 0 {
			out[i].Label = (time.Duration(n) * time.Second).String()
		}
	}
	return out
}

// verified is the root job's last proof of what the web server serves.
type verified struct {
	system.Verification
	When string
}

// webData builds the page for the settings w, which are the stored ones or
// the ones a form sent.
func (h *Handler) webData(r *http.Request, state system.State, w system.Web) webPage {
	reported := state.Status.Web
	caps := reported.Capabilities.Assumed()
	page := webPage{
		Web: w, Modes: choices(system.Modes, []string{w.Mode()}), Groups: choices(system.Groups, w.Groups),
		Suites: choices(system.Suites, w.Suites), Compress: choices(system.Encodings, w.Compress),
		Headers: timeouts(system.HeaderTimeouts, w.HeaderTimeout, "Caddy default (1 minute)"),
		Idles:   timeouts(system.IdleTimeouts, w.IdleTimeout, "Caddy default (5 minutes)"),
		Names:   strings.Join(w.Names, "\n"), Here: hostOf(r), Answer: h.answer(state),
		Caps: reported.Capabilities, Unavailable: reported.Capabilities.FIPSReady(), Validated: reported.Capabilities.Certificate(),
	}
	// A group or suite the installed web server rejects is shown, so the
	// page says what is missing, and cannot be selected.
	for i := range page.Groups {
		page.Groups[i].Off = !slices.Contains(caps.Groups, page.Groups[i].Value)
	}
	for i := range page.Suites {
		page.Suites[i].Off = !slices.Contains(caps.Suites, page.Suites[i].Value)
	}
	leaf, _ := h.system.Served()
	if leaf != nil {
		page.Key = certs.Describe(leaf, nil).Key
	}
	// Until the root job reports what is in force, nothing is shown as in
	// force: an installation upgraded a minute ago may run other choices.
	if reported.Active != nil || reported.Capabilities.Known() {
		active := system.Defaults().Web
		if reported.Active != nil {
			active = *reported.Active
		}
		if e, err := active.Resolve(reported.Capabilities, leaf); err != nil {
			page.Problem, _ = problemOf(err)
		} else {
			page.InForce = &e
		}
	}
	if v := reported.Verified; v != nil {
		page.Verified = &verified{Verification: *v, When: h.when("", v.At)}
	}
	return page
}

func (p webPage) reload() int { return p.Answer.reload() }

func (h *Handler) webPage(w http.ResponseWriter, r *http.Request, user store.User) {
	state := h.system.Look()
	h.render(w, r, user, h.webData(r, state, state.Request.Web))
}

// saveWeb saves the Web Server page, restores its defaults, or previews the
// policy its choices put in force. All three go through the checks the root
// job makes again before it writes anything (system.Web.Resolve).
func (h *Handler) saveWeb(w http.ResponseWriter, r *http.Request, user store.User) {
	wanted := system.Web{
		TLS12: r.PostFormValue("tls") == "1.2", HTTP3: ticked(r, "http3"), Restrict: ticked(r, "restrict"),
		Groups: r.PostForm["group"], Suites: r.PostForm["suite"], Compress: r.PostForm["compress"],
		Names: names(r), PQC: r.PostFormValue("pqc"), FIPS: r.PostFormValue("fips"), HTTP: r.PostFormValue("http"),
		HeaderTimeout: timeout(r, "header_timeout"), IdleTimeout: timeout(r, "idle_timeout"),
	}
	if r.PostFormValue("defaults") != "" {
		wanted = system.Defaults().Web
	}
	state := h.system.Look()
	submitted := func() content { return h.webData(r, h.system.Look(), wanted) }
	clean, err := wanted.Clean()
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
		h.render(w, r, user, page)
		return
	}
	// The list is accepted only from a browser that opened this page under
	// one of its names, so that an Administrator cannot lock themselves
	// out.
	if clean.Restrict && !slices.Contains(clean.Names, hostOf(r)) {
		h.reject(w, r, user, submitted(), "Failed to save the settings: this page was opened as "+hostOf(r)+", which is not a listed hostname. Add "+
			hostOf(r)+" to the list, or open this page under a listed hostname.")
		return
	}
	if h.unsaved(w, r, user, h.system.SaveWeb(clean), submitted) {
		return
	}
	changed(r, "web server")
	said := "Successfully saved the settings. The web server restarts within one minute. " +
		"If it fails to start, or does not serve the settings, the previous settings are restored."
	if page := h.webData(r, state, clean); page.InForce != nil && page.InForce.Narrows(next) {
		said += "\nThese settings refuse connections that the current settings accept. After the restart, select Confirm on this page within " +
			counted(int(system.ConfirmWithin/time.Minute), "minute") + ", or the previous settings are restored."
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
	h.reply(w, r, user, http.StatusOK, h.webData(r, h.system.Look(), clean), said)
}

// timeout reads a timeout's seconds from a form: a missing field is the
// default, and anything else that is not a number is -1, which no list holds.
func timeout(r *http.Request, name string) int {
	if r.PostFormValue(name) == "" {
		return 0
	}
	return number(r, name)
}

// confirmWeb records that this browser reached the web server after a
// change that waits for confirmation. The root job restarted the web server
// for the change, which closed every connection made before it, so this
// request arrived over a connection made under the new settings.
func (h *Handler) confirmWeb(w http.ResponseWriter, r *http.Request, user store.User) {
	state := h.system.Look()
	page := func() content { return h.webData(r, h.system.Look(), state.Request.Web) }
	pending := state.Status.Web.Pending
	if pending == nil || strconv.FormatInt(pending.Serial, 10) != r.PostFormValue("serial") {
		h.reject(w, r, user, page(), "Failed to confirm the change: no change is waiting for confirmation.")
		return
	}
	if h.unsaved(w, r, user, h.system.Confirm(pending.Serial), page) {
		return
	}
	changed(r, "web server confirmed")
	h.reply(w, r, user, http.StatusOK, page(), "Successfully confirmed the change. It stays in force.")
}

// The TLS Certificate page.

type certificatePage struct {
	// Served is the web server's certificate, once the root job has
	// reported it.
	Served *certs.Info
	// Until is its expiry date and Days the number of days left. From is
	// its start date, for a certificate that is not yet valid.
	From, Until string
	Days        int
	// Covered reports whether it covers the host name this request was
	// sent to.
	Covered bool
	Here    string
	// Pending is a signing request (CSR) that waits for the CA's response.
	Pending string
	// Names is the initial value of the two forms that create a
	// certificate.
	Names        string
	Organization string
	Answer       answer
	// ACME is the Let's Encrypt card.
	ACME acmeCard
}

func (p certificatePage) reload() int { return p.Answer.reload() }

func (h *Handler) certificateData(r *http.Request) certificatePage {
	now := h.settings.Get()
	state := h.system.Look()
	page := certificatePage{Here: hostOf(r), Answer: h.answer(state), Organization: now.Organization}
	names := state.Request.Web.Names
	if !slices.Contains(names, page.Here) {
		names = append(slices.Clone(names), page.Here)
	}
	page.Names = strings.Join(names, "\n")
	if leaf, chain := h.system.Served(); leaf != nil {
		info := certs.Describe(leaf, chain)
		page.Served, page.Covered = &info, certs.Covers(leaf, page.Here)
		page.Until, page.Days = h.validity(info.Until)
		if info.From.After(h.now()) {
			page.From = h.day(info.From)
		}
	}
	if request, _, ok := h.system.Pending(); ok {
		page.Pending = string(request)
	}
	page.ACME = h.acmeCard(state, page.Served)
	return page
}

func (h *Handler) certificatePage(w http.ResponseWriter, r *http.Request, user store.User) {
	h.render(w, r, user, h.certificateData(r))
}

// maxCertificateFiles is the maximum number of files in one upload: a
// certificate, its key, and a chain in a few pieces.
const maxCertificateFiles = 8

// offer passes a certificate that passed its checks to the root job, and
// reports whether it succeeded. The checks' notes are included in the
// response.
func (h *Handler) offer(w http.ResponseWriter, r *http.Request, user store.User, bundle *certs.Bundle, notes []string, what string) bool {
	if h.unsaved(w, r, user, h.system.Offer(bundle), func() content { return h.certificateData(r) }) {
		return false
	}
	changed(r, "certificate "+certs.Describe(bundle.Leaf, bundle.Chain).Fingerprint)
	said := append([]string{what + " The web server restarts within one minute."}, notes...)
	h.reply(w, r, user, http.StatusOK, h.certificateData(r), strings.Join(said, "\n"))
	return true
}

// uploadCertificate accepts a certificate in any of the supported file
// formats: PEM, DER or PKCS #12. The key is included, except for a
// certificate issued for a signing request that this installation made.
func (h *Handler) uploadCertificate(w http.ResponseWriter, r *http.Request, user store.User) {
	refuse := func(code int, problem string) {
		h.respond(w, r, user, code, h.certificateData(r), problem)
	}
	form, err := newUpload(r)
	if err != nil {
		refuse(http.StatusBadRequest, "Failed to read the upload. Try again.")
		return
	}
	var files [][]byte
	for {
		file, err := form.file()
		if errors.Is(err, io.EOF) {
			break
		}
		var body []byte
		if err == nil {
			body, err = io.ReadAll(io.LimitReader(file, certs.MaxFile+1))
		}
		if err != nil {
			refuse(uploadProblem(err))
			return
		}
		if len(body) == 0 {
			continue
		}
		if len(files) == maxCertificateFiles {
			refuse(http.StatusRequestEntityTooLarge, fmt.Sprintf("A maximum of %d files can be imported at a time.", maxCertificateFiles))
			return
		}
		files = append(files, body)
	}
	if len(files) == 0 {
		refuse(http.StatusBadRequest, "Select the certificate files to import.")
		return
	}
	// The password is used exactly as typed, including spaces.
	bundle, notes, err := certs.Parse(files, form.fields["password"], h.here())
	what := "Successfully imported the certificate."
	// A certificate without a key is the response to the pending request.
	paired := false
	if errors.Is(err, certs.ErrNoKey) {
		if _, key, ok := h.system.Pending(); ok {
			bundle, notes, err = certs.Pair(files, key, h.here())
			what, paired = "Successfully imported the certificate and paired it with the private key of the CSR.", true
		}
	}
	if problem, ok := problemOf(err); ok {
		refuse(http.StatusUnprocessableEntity, problem)
		return
	}
	if err != nil {
		h.fail(w, r, user, err)
		return
	}
	if !h.offer(w, r, user, bundle, notes, what) || !paired {
		return
	}
	// The request's key is deleted only now that the root job has a copy.
	if err := h.system.DropPending(); err != nil {
		web.Note(r.Context(), slog.String("error", err.Error()))
	}
}

// names returns the host names in a form's textarea.
func names(r *http.Request) []string {
	return strings.FieldsFunc(r.PostFormValue("names"), func(c rune) bool { return c == ',' || c == ';' || c == ' ' || c == '\n' || c == '\r' || c == '\t' })
}

func (h *Handler) selfSign(w http.ResponseWriter, r *http.Request, user store.User) {
	bundle, err := certs.SelfSigned(names(r), h.now())
	if h.unsaved(w, r, user, err, func() content { return h.certificateData(r) }) {
		return
	}
	h.offer(w, r, user, bundle, nil, "Successfully generated a self-signed certificate.")
}

// requestCertificate generates a private key, which stays on this server,
// and a signing request (CSR) for a CA to sign.
func (h *Handler) requestCertificate(w http.ResponseWriter, r *http.Request, user store.User) {
	kind := certs.KeyECDSA
	if r.PostFormValue("key") == certs.KeyRSA {
		kind = certs.KeyRSA
	}
	key, request, err := certs.Request(names(r), formValue(r, "organization"), kind)
	if err == nil {
		err = h.system.SetPending(key, request)
	}
	if h.unsaved(w, r, user, err, func() content { return h.certificateData(r) }) {
		return
	}
	changed(r, "certificate request")
	h.reply(w, r, user, http.StatusOK, h.certificateData(r), "Successfully generated the CSR. Its private key is stored locally.")
}

func (h *Handler) dropRequest(w http.ResponseWriter, r *http.Request, user store.User) {
	if err := h.system.DropPending(); err != nil {
		h.fail(w, r, user, err)
		return
	}
	changed(r, "certificate request dropped")
	h.reply(w, r, user, http.StatusOK, h.certificateData(r), "Successfully discarded the CSR and its private key.")
}

// downloadRequest serves the signing request as a file, for a CA's form
// that accepts a file.
func (h *Handler) downloadRequest(w http.ResponseWriter, r *http.Request, user store.User) {
	request, _, ok := h.system.Pending()
	if !ok {
		h.say(w, r, user, http.StatusNotFound, "No CSR", message{Text: "No CSR is pending.", Link: certificatePath, LinkText: "Back to TLS Certificate"})
		return
	}
	w.Header().Set("Content-Type", "application/pkcs10")
	w.Header().Set("Content-Disposition", `attachment; filename="belvedere.csr"`)
	_, _ = w.Write(request)
}

// The Updates page.

type updatesPage struct {
	Version string
	Updates system.Updates
	Days    []choice
	Hours   []numberChoice
	Delays  []numberChoice
	// Next is the time the schedule next starts a run, Later the maximum
	// random delay added to it, and Zone the time zone of both.
	Next, Later, Zone string
	// Started is the time a run was last started, by the schedule or from
	// this page.
	Started string
	// Tag is the running release, and Changelog the URL of its changes,
	// when the update run follows a repository on GitHub.
	Tag, Changelog string
	// Notes are the notes the last run left, Ended is the time it ended,
	// and Failed reports whether it failed.
	Notes  []string
	Ended  string
	Failed bool
	// Output is the output of the current run, or of the last one. Busy
	// marks a run that is in progress or about to start: the page then
	// shows its progress and offers no second run. Starting marks a run
	// that has not written any output yet.
	Output   string
	Busy     bool
	Starting bool
	Answer   answer
}

// numberChoice is one number in a list, with its label, and whether it is
// selected.
type numberChoice struct {
	Value int
	Label string
	On    bool
}

func minutesWords(minutes int) string {
	switch {
	case minutes == 60:
		return "1 hour"
	case minutes%60 == 0:
		return fmt.Sprintf("%d hours", minutes/60)
	}
	return fmt.Sprintf("%d minutes", minutes)
}

// hours are the labels of the schedule's 24 hours.
var hours = func() (labels [24]string) {
	for hour := range labels {
		labels[hour] = time.Date(2000, 1, 1, hour, 0, 0, 0, time.UTC).Format("3:04 PM")
	}
	return labels
}()

// namedZone is a loaded time zone and the name it was loaded by.
type namedZone struct {
	name string
	zone *time.Location
}

// containerZone returns the container's time zone, which the root job
// reports by name, and false while it reports none that can be loaded.
// Loading a zone reads and parses its file, and the Updates page asks every
// second while a run is in progress, so the loaded zone is kept until the
// root job reports another name.
func (h *Handler) containerZone(name string) (*time.Location, bool) {
	if name == "" || name == "Local" {
		return nil, false
	}
	if kept := h.container.Load(); kept != nil && kept.name == name {
		return kept.zone, true
	}
	zone, err := time.LoadLocation(name)
	if err != nil {
		return nil, false
	}
	h.container.Store(&namedZone{name: name, zone: zone})
	return zone, true
}

// updatesNow builds the Updates page for the stored schedule.
func (h *Handler) updatesNow() updatesPage {
	state := h.system.Look()
	return h.updatesData(state, state.Request.Updates)
}

// updatesData builds the page for the schedule updates, which is the
// stored one or the one a form sent.
func (h *Handler) updatesData(state system.State, updates system.Updates) updatesPage {
	status := state.Status
	// The schedule uses the container's time zone.
	zone := h.settings.Get().Zone()
	if named, ok := h.containerZone(status.Zone); ok {
		zone = named
	}
	// An outcome that cannot be read raises the update alert, and the page
	// shows none.
	outcome, _ := h.system.Outcome()
	page := updatesPage{
		Version: h.version, Updates: updates, Days: choices(system.Days, updates.Days), Zone: zone.String(),
		Notes: outcome.Notes, Failed: outcome.Failed, Answer: h.answer(state),
	}
	if !outcome.Ended.IsZero() {
		page.Ended = outcome.Ended.In(zone).Format(timeLayout)
	}
	for value, label := range hours {
		page.Hours = append(page.Hours, numberChoice{Value: value, Label: label, On: value == updates.Hour})
	}
	// A release's page on GitHub holds its section of the changelog.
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
	if updates.Delay > 0 {
		page.Later = minutesWords(updates.Delay)
	}
	if next, ok := updates.Next(h.now().In(zone)); ok {
		page.Next = next.Format("Mon, Jan 2, 3:04 PM MST")
	}
	if !status.Started.IsZero() {
		page.Started = status.Started.In(zone).Format(timeLayout)
	}
	progress := h.system.Progress(state, h.now())
	page.Output, page.Busy, page.Starting = progress.Output, progress.Busy, progress.Starting
	return page
}

// reload has the page reload every two seconds while a run is in progress.
func (p updatesPage) reload() int {
	if p.Busy {
		return 2
	}
	return p.Answer.reload()
}

func (h *Handler) updatesPage(w http.ResponseWriter, r *http.Request, user store.User) {
	h.render(w, r, user, h.updatesNow())
}

func (h *Handler) saveUpdates(w http.ResponseWriter, r *http.Request, user store.User) {
	wanted := system.Updates{Automatic: ticked(r, "automatic"), Hour: number(r, "hour"), Delay: number(r, "delay"), Days: r.PostForm["day"]}
	err := h.system.SaveUpdates(wanted)
	if h.unsaved(w, r, user, err, func() content { return h.updatesData(h.system.Look(), wanted) }) {
		return
	}
	changed(r, "update schedule")
	said := "Successfully saved the schedule."
	if !wanted.Automatic {
		said = "Successfully disabled automatic updates. No updates are installed, including security updates, until Update now is selected."
	}
	h.reply(w, r, user, http.StatusOK, h.updatesNow(), said)
}

// updateNow requests an update run, and checkForUpdates requests a check
// for available updates. The root job starts either one within a second or
// two, and the Updates page then shows its progress. While one is in
// progress, a second is not requested, because it would only start after
// the first one finished.
func (h *Handler) updateNow(w http.ResponseWriter, r *http.Request, user store.User) {
	h.startRun(w, r, user, h.system.UpdateNow, "update now", "Successfully started the update. Progress is displayed on this page.")
}

func (h *Handler) checkForUpdates(w http.ResponseWriter, r *http.Request, user store.User) {
	h.startRun(w, r, user, h.system.CheckNow, "check for updates", "Successfully started the update check. Progress is displayed on this page.")
}

func (h *Handler) startRun(w http.ResponseWriter, r *http.Request, user store.User, ask func() error, what, said string) {
	code := http.StatusOK
	if h.system.Progress(h.system.Look(), h.now()).Busy {
		code, said = http.StatusConflict, "An update or update check is already in progress."
	} else if err := ask(); errors.Is(err, system.ErrNewer) {
		code, said = http.StatusConflict, err.Error()
	} else if err != nil {
		h.fail(w, r, user, err)
		return
	} else {
		changed(r, what)
	}
	h.respond(w, r, user, code, h.updatesNow(), said)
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

// showDatabase responds with the current page and, after an action, the
// action's result.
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
		// Damage found by a check is a database failure (status 500), in
		// the same way that a failed backup is a failure of its
		// destination.
		found := "Integrity check failed: " + strings.Join(did.Damage, "; ") + ". Restore the most recent backup that passes verification."
		web.Note(r.Context(), slog.String("database", action), slog.String("found", found))
		h.showDatabase(w, r, user, http.StatusInternalServerError, "The integrity check failed. Details are displayed on this page.", func(p *databasePage) { p.Damage = found })
	case action == store.Check:
		done("Successfully completed the integrity check. No problems were found.")
	case action == store.Optimize:
		done("Successfully optimized the database.")
	case action == store.Checkpoint && did.HeldUp:
		// The task ran and a reader kept it from finishing. Nothing is
		// wrong with the database, and the same task finishes it later.
		h.showDatabase(w, r, user, http.StatusConflict, "Failed to complete the checkpoint: the write-ahead log was in use. Try again.", nil)
	case action == store.Checkpoint:
		done("Successfully completed the checkpoint.")
	case did.HeldUp:
		done("Successfully compacted the database. The write-ahead log was in use. Run Checkpoint to finish.")
	default:
		done(fmt.Sprintf("Successfully compacted the database from %d KB to %d KB.", did.Before/1024, did.After/1024))
	}
}

// restartService stops the service so that the supervisor starts it
// again. A new tuning takes effect at that restart.
func (h *Handler) restartService(w http.ResponseWriter, r *http.Request, user store.User) {
	changed(r, "restart")
	h.say(w, r, user, http.StatusAccepted, "Service Restarting", message{
		Text: "The service is restarting and will be available in a few seconds. Sessions and kiosks are not affected.",
		Link: "/admin/database", LinkText: "Back to Database",
	})
	h.restart()
}

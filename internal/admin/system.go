package admin

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/agentoranger/visitor-kiosk/internal/certs"
	"github.com/agentoranger/visitor-kiosk/internal/store"
	"github.com/agentoranger/visitor-kiosk/internal/system"
	"github.com/agentoranger/visitor-kiosk/internal/web"
)

// The pages for what is around the service: the web server, its
// certificate, the update run and the database file. The first three ask
// root's own run for a change and show what it answered (internal/system);
// nothing here changes the container itself.

// CertificatePath is where a certificate is uploaded, and MaxCertificate the
// most such an upload holds: a few files of a few kilobytes each.
const (
	CertificatePath = "/admin/certificate"
	MaxCertificate  = 1 << 20
)

// hostOf is the name or address a request was sent to, without its port.
func hostOf(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.Host); err == nil {
		return strings.ToLower(host)
	}
	return strings.ToLower(r.Host)
}

// answer is what root's run said, as every one of these pages shows it.
type answer struct {
	// Never is an installation whose root has not run yet.
	Never bool
	// Waiting is a change root has yet to look at.
	Waiting bool
	Problem string
	When    string
	Caddy   string
}

func (h *Handler) answer() answer {
	status := h.system.Status()
	a := answer{Never: status.At.IsZero(), Waiting: h.system.Waiting(), Caddy: status.Caddy}
	if !a.Waiting {
		a.Problem = status.Problem
	}
	a.When = h.when("", status.At)
	return a
}

// choice is one value of a fixed list, and whether it is on.
type choice struct {
	system.Option
	On bool
}

func choices(options []system.Option, on []string) []choice {
	list := make([]choice, len(options))
	for i, option := range options {
		list[i] = choice{Option: option, On: slices.Contains(on, option.Value)}
	}
	return list
}

// The Web server page.

type webPage struct {
	Web      system.Web
	Groups   []choice
	Suites   []choice
	Compress []choice
	// Names is the names, one to a line.
	Names string
	// Here is the name this request came under.
	Here   string
	Answer answer
}

func (h *Handler) webData(r *http.Request, w system.Web) webPage {
	return webPage{
		Web: w, Groups: choices(system.Groups, w.Groups), Suites: choices(system.Suites, w.Suites),
		Compress: choices(system.Encodings, w.Compress), Names: strings.Join(w.Names, "\n"),
		Here: hostOf(r), Answer: h.answer(),
	}
}

func (h *Handler) webPage(w http.ResponseWriter, r *http.Request, user store.User) {
	h.render(w, r, http.StatusOK, "web", user, h.webData(r, h.system.Request().Web))
}

func (h *Handler) saveWeb(w http.ResponseWriter, r *http.Request, user store.User) {
	wanted := system.Web{
		TLS12: r.PostForm.Get("tls") == "1.2", HTTP3: r.PostForm.Get("http3") == "on", Restrict: r.PostForm.Get("restrict") == "on",
		Groups: r.PostForm["group"], Suites: r.PostForm["suite"], Compress: r.PostForm["compress"],
		Names: names(r),
	}
	if r.PostForm.Get("defaults") != "" {
		wanted = system.Defaults().Web
	}
	refuse := func(problem string) {
		h.reply(w, r, http.StatusBadRequest, "web", user, h.webData(r, wanted), problem)
	}
	clean, err := wanted.Clean()
	if problem, ok := wordsOf[certs.Problem](err); ok {
		refuse(problem)
		return
	}
	// Nobody locks themselves out: the names are taken only from a browser
	// that reached this page under one of them.
	if clean.Restrict && !slices.Contains(clean.Names, hostOf(r)) {
		refuse("You reached this page as " + hostOf(r) + ", which is not one of the names. Saving that would shut this browser out. Add " +
			hostOf(r) + " to the names, or open this page under one of them and save there.")
		return
	}
	err = h.system.SaveWeb(clean)
	if problem, ok := wordsOf[certs.Problem](err); ok {
		refuse(problem)
		return
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	changed(r, "web server")
	said := "Saved. The web server takes the change within a minute and starts again, which drops this page's connection for a second or two. " +
		"If it does not come up with the change, what there was before is put back, and this page says why."
	if leaf, _ := h.system.Served(); leaf != nil && clean.Restrict {
		var bare []string
		for _, name := range clean.Names {
			if !certs.Covers(leaf, name) {
				bare = append(bare, name)
			}
		}
		if len(bare) > 0 {
			said += " The certificate does not cover " + strings.Join(bare, ", ") + ": a browser warns there until it does."
		}
	}
	h.reply(w, r, http.StatusOK, "web", user, h.webData(r, clean), said)
}

// The Certificate page.

type certificatePage struct {
	// Served is the certificate the web server has, once root's run has
	// shown it.
	Served *certs.Info
	// From, Until and Days are its dates, and how many days are left.
	From, Until string
	Days        int
	// Covered is whether it holds the name this request came under.
	Covered bool
	Here    string
	// Pending is a signing request that waits for its authority's answer.
	Pending string
	// Names is what the two forms that make a certificate start with.
	Names        string
	Organization string
	Answer       answer
	Notes        []string
}

func (h *Handler) certificateData(r *http.Request) certificatePage {
	now := h.settings.Get()
	page := certificatePage{Here: hostOf(r), Answer: h.answer(), Organization: now.Organization}
	names := h.system.Request().Web.Names
	if !slices.Contains(names, page.Here) {
		names = append(slices.Clone(names), page.Here)
	}
	page.Names = strings.Join(names, "\n")
	if leaf, chain := h.system.Served(); leaf != nil {
		info := certs.Describe(leaf, chain)
		page.Served, page.Covered = &info, certs.Covers(leaf, page.Here)
		page.From, page.Until = info.From.In(now.Zone()).Format("January 2, 2006"), info.Until.In(now.Zone()).Format("January 2, 2006")
		page.Days = int(info.Until.Sub(h.now()).Hours() / 24)
	}
	if request, _, ok := h.system.Pending(); ok {
		page.Pending = string(request)
	}
	return page
}

func (h *Handler) certificatePage(w http.ResponseWriter, r *http.Request, user store.User) {
	h.render(w, r, http.StatusOK, "certificate", user, h.certificateData(r))
}

// The most files one upload holds: a certificate, its key, and a chain in a
// few pieces.
const maxCertificateFiles = 8

// offer hands a certificate that passed its checks to root's run, and
// reports whether it did.
func (h *Handler) offer(w http.ResponseWriter, r *http.Request, user store.User, bundle *certs.Bundle, notes []string, what string) bool {
	if err := h.system.Offer(bundle); err != nil {
		h.fail(w, r, err)
		return false
	}
	changed(r, "certificate "+certs.Describe(bundle.Leaf, bundle.Chain).Fingerprint)
	page := h.certificateData(r)
	page.Notes = notes
	h.reply(w, r, http.StatusOK, "certificate", user, page, what+" The web server takes it within a minute and starts again, which drops this page's connection for a second or two. "+
		"This page then shows the certificate that is served, and says so if this one was not taken.")
	return true
}

// uploadCertificate takes a certificate in whatever files it comes: PEM,
// DER or PKCS #12, with the key or, for the answer to a signing request this
// installation made, without.
func (h *Handler) uploadCertificate(w http.ResponseWriter, r *http.Request, user store.User) {
	refuse := func(code int, problem string) {
		h.reply(w, r, code, "certificate", user, h.certificateData(r), problem)
	}
	form, err := newUpload(r)
	if err != nil {
		refuse(http.StatusBadRequest, "The form did not arrive as a file upload.")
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
			refuse(http.StatusRequestEntityTooLarge, fmt.Sprintf("Nothing was taken: one upload holds %d files at most.", maxCertificateFiles))
			return
		}
		files = append(files, body)
	}
	if len(files) == 0 {
		refuse(http.StatusBadRequest, "Choose the certificate's file or files first.")
		return
	}
	// A password is taken as it was typed, spaces and all.
	bundle, notes, err := certs.Parse(files, form.fields["password"], h.now())
	what := "The certificate was checked and handed to the web server."
	// A certificate without a key is the answer to the request that waits.
	paired := false
	if errors.Is(err, certs.ErrNoKey) {
		if _, key, ok := h.system.Pending(); ok {
			bundle, notes, err = certs.Pair(files, key, h.now())
			what, paired = "The certificate was joined to the key of the signing request and handed to the web server.", true
		}
	}
	if problem, ok := wordsOf[certs.Problem](err); ok {
		web.Note(r.Context(), slog.String("refused", problem))
		refuse(http.StatusUnprocessableEntity, problem)
		return
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if !h.offer(w, r, user, bundle, notes, what) || !paired {
		return
	}
	// The request's key is dropped only now that root's run has its copy.
	if err := h.system.DropPending(); err != nil {
		web.Note(r.Context(), slog.String("error", err.Error()))
	}
}

// names reads the names a form's textarea holds.
func names(r *http.Request) []string {
	return strings.FieldsFunc(r.PostFormValue("names"), func(c rune) bool { return c == ',' || c == ';' || c == ' ' || c == '\n' || c == '\r' || c == '\t' })
}

// selfSign makes a certificate that vouches for itself, for the names given.
func (h *Handler) selfSign(w http.ResponseWriter, r *http.Request, user store.User) {
	bundle, err := certs.SelfSigned(names(r), h.now())
	if problem, ok := wordsOf[certs.Problem](err); ok {
		h.reply(w, r, http.StatusBadRequest, "certificate", user, h.certificateData(r), problem)
		return
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.offer(w, r, user, bundle, nil, "A certificate was made for those names and handed to the web server.")
}

// requestCertificate makes a key that stays here and a request for an
// authority to sign.
func (h *Handler) requestCertificate(w http.ResponseWriter, r *http.Request, user store.User) {
	kind := certs.KeyECDSA
	if r.PostFormValue("key") == certs.KeyRSA {
		kind = certs.KeyRSA
	}
	key, request, err := certs.Request(names(r), strings.TrimSpace(r.PostFormValue("organization")), kind)
	if problem, ok := wordsOf[certs.Problem](err); ok {
		h.reply(w, r, http.StatusBadRequest, "certificate", user, h.certificateData(r), problem)
		return
	}
	if err == nil {
		err = h.system.SetPending(key, request)
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	changed(r, "certificate request")
	h.reply(w, r, http.StatusOK, "certificate", user, h.certificateData(r), "The request is below. Its key stays on this installation and is shown nowhere.")
}

func (h *Handler) dropRequest(w http.ResponseWriter, r *http.Request, user store.User) {
	if err := h.system.DropPending(); err != nil {
		h.fail(w, r, err)
		return
	}
	changed(r, "certificate request dropped")
	h.reply(w, r, http.StatusOK, "certificate", user, h.certificateData(r), "The request and its key were removed.")
}

// downloadRequest sends the signing request as a file, for an authority's
// form that takes one.
func (h *Handler) downloadRequest(w http.ResponseWriter, r *http.Request, user store.User) {
	request, _, ok := h.system.Pending()
	if !ok {
		h.say(w, r, http.StatusNotFound, user, "No request", message{Text: "No signing request is waiting.", Link: CertificatePath, LinkText: "Back to the certificate"})
		return
	}
	w.Header().Set("Content-Type", "application/pkcs10")
	w.Header().Set("Content-Disposition", `attachment; filename="visitor-kiosk.csr"`)
	_, _ = w.Write(request)
}

// The Updates page.

type updatesPage struct {
	Version string
	Updates system.Updates
	Days    []choice
	Hours   []hour
	// Next is when the schedule next starts a run, and Zone the clock that
	// is read on.
	Next, Zone string
	// Started is when a run was last started from the schedule or this page.
	Started string
	// Notes is what the last run left, and Failed whether it failed.
	Notes  []string
	Failed bool
	// Output is what the run under way, or the last one, wrote as it went.
	// Busy is a run that is under way or about to start: the page then
	// follows it, and offers no second run. Starting is one that has yet to
	// write a line.
	Output   string
	Busy     bool
	Starting bool
	Answer   answer
}

type hour struct {
	Value int
	Label string
	On    bool
}

func (h *Handler) updatesData(updates system.Updates) updatesPage {
	status := h.system.Status()
	// The schedule is read on the container's clock, which root's run names.
	zone := h.settings.Get().Zone()
	if named, err := time.LoadLocation(status.Zone); err == nil && status.Zone != "" && status.Zone != "Local" {
		zone = named
	}
	// Notes that cannot be read raise the update's alert, and the page shows none.
	notes, _ := h.system.UpdateNotes()
	page := updatesPage{
		Version: h.version, Updates: updates, Days: choices(system.Days, updates.Days), Zone: zone.String(),
		Notes: notes, Answer: h.answer(),
	}
	for value := range 24 {
		page.Hours = append(page.Hours, hour{Value: value, Label: time.Date(2000, 1, 1, value, 0, 0, 0, time.UTC).Format("3:04 PM"), On: value == updates.Hour})
	}
	if next, ok := updates.Next(h.now().In(zone)); ok {
		page.Next = next.Format("Monday, January 2 at 3:04 PM MST")
	}
	if !status.Started.IsZero() {
		page.Started = status.Started.In(zone).Format(timeLayout)
	}
	progress := h.system.Progress(h.now())
	page.Output, page.Busy, page.Starting = progress.Output, progress.Busy, progress.Starting
	page.Failed = slices.Contains(page.Notes, web.UpdateFailed)
	// The alert codes are the service's to read, not a person's.
	page.Notes = slices.DeleteFunc(page.Notes, func(line string) bool { return line == web.UpdateFailed || line == web.CertificateExpiring })
	return page
}

// reload has a browser without script load the page again every other
// second while a run is under way. With script the page renews itself, and
// keeps the reader's place in the output.
func (p updatesPage) reload() int {
	if p.Busy {
		return 2
	}
	return 0
}

func (h *Handler) updatesPage(w http.ResponseWriter, r *http.Request, user store.User) {
	h.render(w, r, http.StatusOK, "updates", user, h.updatesData(h.system.Request().Updates))
}

func (h *Handler) saveUpdates(w http.ResponseWriter, r *http.Request, user store.User) {
	wanted := system.Updates{Automatic: r.PostForm.Get("automatic") == "on", Hour: number(r, "hour"), Days: r.PostForm["day"]}
	err := h.system.SaveUpdates(wanted)
	if problem, ok := wordsOf[certs.Problem](err); ok {
		h.reply(w, r, http.StatusBadRequest, "updates", user, h.updatesData(wanted), problem)
		return
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	changed(r, "update schedule")
	said := "The schedule was saved."
	if !wanted.Automatic {
		said = "Automatic updates are off. Nothing is updated, the system's packages included, until someone presses Update now."
	}
	h.reply(w, r, http.StatusOK, "updates", user, h.updatesData(h.system.Request().Updates), said)
}

// updateNow asks for an update run, and checkForUpdates for a look at what
// one would bring. Root's run starts either within a second or two, and the
// Updates page then follows it. While one is under way a second is not asked
// for: it would only start when the first is done.
func (h *Handler) updateNow(w http.ResponseWriter, r *http.Request, user store.User) {
	h.startRun(w, r, user, h.system.UpdateNow, "update now", "An update run was asked for. It starts within seconds, and this page follows it.")
}

func (h *Handler) checkForUpdates(w http.ResponseWriter, r *http.Request, user store.User) {
	h.startRun(w, r, user, h.system.CheckNow, "check for updates", "A look for updates was asked for. It starts within seconds, and this page follows it.")
}

func (h *Handler) startRun(w http.ResponseWriter, r *http.Request, user store.User, ask func() error, what, said string) {
	code := http.StatusOK
	if h.system.Progress(h.now()).Busy {
		code, said = http.StatusConflict, "A run is under way already. This page follows it."
	} else if err := ask(); err != nil {
		h.fail(w, r, err)
		return
	} else {
		changed(r, what)
	}
	h.reply(w, r, code, "updates", user, h.updatesData(h.system.Request().Updates), said)
}

// The Database page.

type databasePage struct {
	Facts store.Facts
	// Next is the tuning stored for the next start, and Differs whether a
	// restart would change anything.
	Next        store.Tuning
	Differs     bool
	Caches      []int
	Checkpoints []int
	// SizeKB, LogKB and FreeKB are the file's sizes in whole kilobytes.
	SizeKB, LogKB, FreeKB int64
}

// showDatabase answers with the page as it is now and, after an action,
// what the action came to.
func (h *Handler) showDatabase(w http.ResponseWriter, r *http.Request, user store.User, code int, said string, fill func(*databasePage)) {
	facts, err := h.store.Database(r.Context())
	if err != nil {
		h.fail(w, r, err)
		return
	}
	open, next := h.store.Tuning()
	page := databasePage{
		Facts: facts, Next: next, Differs: open != next,
		Caches: store.CacheSizes, Checkpoints: store.CheckpointSizes,
		SizeKB: facts.Size / 1024, LogKB: facts.Log / 1024, FreeKB: facts.Free() / 1024,
	}
	if fill != nil {
		fill(&page)
	}
	h.reply(w, r, code, "database", user, page, said)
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
	if refused, ok := wordsOf[store.Refused](err); ok {
		h.showDatabase(w, r, user, http.StatusBadRequest, refused, func(p *databasePage) { p.Next = tuning })
		return
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	changed(r, "database tuning")
	h.showDatabase(w, r, user, http.StatusOK, "Saved. The database is opened with it at the service's next start.", nil)
}

func (h *Handler) maintainDatabase(w http.ResponseWriter, r *http.Request, user store.User) {
	bePatient(w)
	action := r.PostFormValue("action")
	said, err := h.store.Maintain(r.Context(), action)
	var refused store.Refused
	switch {
	case errors.As(err, &refused):
		// Damage that a check found is a failure of the database, as a backup
		// that failed is one of its destination.
		web.Note(r.Context(), slog.String("database", action), slog.String("found", string(refused)))
		h.showDatabase(w, r, user, http.StatusInternalServerError, string(refused), nil)
	case errors.Is(err, store.ErrNotFound):
		h.showDatabase(w, r, user, http.StatusBadRequest, "That is not one of the page's buttons.", nil)
	case err != nil:
		h.fail(w, r, err)
	default:
		web.Note(r.Context(), slog.String("database", action))
		h.showDatabase(w, r, user, http.StatusOK, said, nil)
	}
}

// restartService ends this run for the supervisor to start the service
// again, which is when a new tuning takes effect.
func (h *Handler) restartService(w http.ResponseWriter, r *http.Request, user store.User) {
	changed(r, "restart")
	h.say(w, r, http.StatusAccepted, user, "The service is restarting", message{
		Text: "It is back within a few seconds. Sessions stay, and so does every tablet's page.",
		Link: "/admin/database", LinkText: "Back to the database",
	})
	h.restart()
}

package admin

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/agentoranger/visitor-kiosk/internal/backup"
	"github.com/agentoranger/visitor-kiosk/internal/store"
	"github.com/agentoranger/visitor-kiosk/internal/web"
)

// RestorePath is where a snapshot is uploaded for a restore, and MaxUpload
// the most it holds: a whole database file. main gives the route this body
// limit, and the route gives itself the time to read it.
const (
	RestorePath = "/admin/backup/restore"
	MaxUpload   = 64 << 20
)

// patient is how long a route that moves a database file may take, where
// every other one is held to the server's own short deadlines.
const patient = 5 * time.Minute

// bePatient moves the deadlines of this one request. They are the
// connection's, so they are counted on the real clock. A writer that has no
// deadlines to move is a test's recorder.
func bePatient(w http.ResponseWriter) {
	c := http.NewResponseController(w)
	until := time.Now().Add(patient)
	_ = c.SetReadDeadline(until)
	_ = c.SetWriteDeadline(until)
}

// lastBackup is how the last backup went, in the page's words.
type lastBackup struct {
	When        string
	OK          bool
	Error       string
	File        string
	Destination string
}

type backupPage struct {
	Settings backup.Settings
	// Zone is the time zone the schedule's time of day is read in.
	Zone        string
	HasPassword bool
	// PublicKey is the service's own SSH key, to install on the target.
	PublicKey string
	HostKeys  []string
	Last      *lastBackup
	// Host is what a restore and a reset ask the admin to type, and
	// HostPattern is the same as a pattern the browser holds the field to.
	Host        string
	HostPattern string
	// Problem is why the settings were not stored, and Refused why Back up
	// now did not work or nothing was restored or reset.
	Problem string
	Refused string
}

var destinationWords = map[string]string{
	backup.Local: "This container only",
	backup.SSH:   "SSH",
	backup.SMB:   "SMB",
}

func (h *Handler) backupData(r *http.Request) backupPage {
	page := backupPage{
		Settings:    h.backup.Settings(),
		Zone:        h.settings.Get().Zone().String(),
		HasPassword: h.backup.HasPassword(),
		PublicKey:   h.backup.PublicKey(),
		HostKeys:    h.backup.HostKeys(),
		Host:        h.hostName(r),
		HostPattern: regexp.QuoteMeta(h.hostName(r)),
	}
	if last := h.backup.Last(); !last.At.IsZero() {
		page.Last = &lastBackup{
			When: h.when("", last.At), OK: last.OK, Error: last.Error,
			File: last.File, Destination: destinationWords[last.Destination],
		}
	}
	return page
}

func (h *Handler) backupPage(w http.ResponseWriter, r *http.Request, user store.User) {
	h.render(w, r, http.StatusOK, "backup", user, h.backupData(r))
}

// saveBackup stores the schedule and the destination. Every field is held
// to the backup package's allow-list before anything is written.
func (h *Handler) saveBackup(w http.ResponseWriter, r *http.Request, user store.User) {
	value := func(name string) string { return strings.TrimSpace(r.PostFormValue(name)) }
	settings := backup.Settings{
		Schedule: value("schedule"), Time: value("time"), Destination: value("destination"),
		SSHHost: value("ssh_host"), SSHPort: 22, SSHUser: value("ssh_user"), SSHFolder: value("ssh_folder"),
		SMBServer: value("smb_server"), SMBShare: value("smb_share"), SMBFolder: value("smb_folder"),
		SMBUser: value("smb_user"), SMBDomain: value("smb_domain"),
	}
	if port := value("ssh_port"); port != "" {
		// A port that is no number is zero, which the check refuses.
		settings.SSHPort, _ = strconv.Atoi(port)
	}
	web.Note(r.Context(), slog.String("schedule", settings.Schedule), slog.String("destination", settings.Destination))

	err := h.backup.Save(r.Context(), settings, r.PostFormValue("smb_password"), r.PostFormValue("forget") != "")
	var problem backup.Problem
	switch {
	case errors.As(err, &problem):
		page := h.backupData(r)
		page.Settings, page.Problem = settings, string(problem)
		h.render(w, r, http.StatusBadRequest, "backup", user, page)
	case err != nil:
		h.fail(w, r, err)
	default:
		http.Redirect(w, r, "/admin/backup", http.StatusSeeOther)
	}
}

// runBackup is Back up now: the same job the schedule runs, which is also
// how a new destination is tested.
func (h *Handler) runBackup(w http.ResponseWriter, r *http.Request, user store.User) {
	bePatient(w)
	err := h.backup.Run(r.Context(), h.now())
	h.alerts.Set(web.BackupFailed, h.backup.Failed())
	switch {
	case errors.Is(err, backup.ErrRunning):
		h.unchanged(w, r, http.StatusConflict, user, "A backup is running already. Its result will be here when it ends.")
	case err != nil:
		web.Note(r.Context(), slog.String("error", err.Error()))
		h.unchanged(w, r, http.StatusInternalServerError, user, "The backup failed. The reason is below.")
	default:
		http.Redirect(w, r, "/admin/backup", http.StatusSeeOther)
	}
}

// downloadBackup sends a fresh snapshot of the database as one file.
func (h *Handler) downloadBackup(w http.ResponseWriter, r *http.Request, _ store.User) {
	bePatient(w)
	file, err := h.backup.Download(r.Context())
	if err != nil {
		h.fail(w, r, err)
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		h.fail(w, r, err)
		return
	}
	web.Note(r.Context(), slog.Int64("bytes", info.Size()))
	name := "visitor-" + h.now().In(h.settings.Get().Zone()).Format("2006-01-02-1504") + ".db"
	w.Header().Set("Content-Type", "application/vnd.sqlite3")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	// The writer's own error is the client's connection, which is gone.
	_, _ = io.Copy(w, file)
}

// confirmed reports whether the admin typed the service's host name, which
// is how a restore and a reset ask twice.
func (h *Handler) confirmed(r *http.Request, typed string) bool {
	return strings.EqualFold(strings.TrimSpace(typed), h.hostName(r))
}

// unchanged shows the backup page again with the reason nothing was done.
func (h *Handler) unchanged(w http.ResponseWriter, r *http.Request, code int, user store.User, why string) {
	page := h.backupData(r)
	page.Refused = why
	h.render(w, r, code, "backup", user, page)
}

// restore takes an uploaded snapshot. The store checks it and stages it;
// the swap itself happens at the restart this asks for.
func (h *Handler) restore(w http.ResponseWriter, r *http.Request, user store.User) {
	bePatient(w)
	form, err := newUpload(r)
	if err != nil {
		h.unchanged(w, r, http.StatusBadRequest, user, "The form did not arrive as a file upload.")
		return
	}
	// The form sends the confirmation before the file, so that a file is
	// only read once the admin has asked twice.
	file, err := form.file()
	switch {
	case errors.Is(err, io.EOF):
		h.unchanged(w, r, http.StatusBadRequest, user, "Choose the snapshot file to restore.")
	case err != nil:
		code, problem := uploadProblem(err)
		h.unchanged(w, r, code, user, problem)
	case !h.confirmed(r, form.fields["confirm"]):
		h.unchanged(w, r, http.StatusBadRequest, user, "Nothing was restored: type "+h.hostName(r)+" to confirm.")
	default:
		h.replaced(w, r, user, "restore", h.store.StageRestore(r.Context(), file, user.Name, h.now()))
	}
}

// reset stages an empty database: no visits, no NDA text, no enrolled
// kiosks. It exists to clear test data before going live.
func (h *Handler) reset(w http.ResponseWriter, r *http.Request, user store.User) {
	if !h.confirmed(r, r.PostFormValue("confirm")) {
		h.unchanged(w, r, http.StatusBadRequest, user, "Nothing was reset: type "+h.hostName(r)+" to confirm.")
		return
	}
	h.replaced(w, r, user, "reset", h.store.StageReset(r.Context(), user.Name, h.now()))
}

// replaced answers a restore or a reset. Once one is staged, the service
// restarts to put the new database in place; startup logs the admin and both
// chain heads, and writes the event that names the old one.
func (h *Handler) replaced(w http.ResponseWriter, r *http.Request, user store.User, kind string, err error) {
	var refused store.Refused
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &refused):
		web.Note(r.Context(), slog.String("refused", string(refused)))
		h.unchanged(w, r, http.StatusUnprocessableEntity, user, "Nothing was restored. "+string(refused))
	case errors.As(err, &tooLarge):
		h.unchanged(w, r, http.StatusRequestEntityTooLarge, user, "Nothing was restored: the file is larger than 64 MB.")
	case errors.Is(err, store.ErrPending):
		h.unchanged(w, r, http.StatusConflict, user, "A restore or a reset is already waiting for the service to restart.")
	case err != nil:
		h.fail(w, r, err)
	default:
		web.Note(r.Context(), slog.String("staged", kind))
		again := "Every admin signs in again."
		if kind == "reset" {
			again = "Every account is gone with it: sign in as admin with the password password, and choose a new one."
		}
		h.say(w, r, http.StatusAccepted, store.User{}, "The database is being replaced", message{
			Text: "The service restarts now to put the new database in place, and the one it replaces is kept beside it for seven days. " + again,
			Link: "/admin/login", LinkText: "Sign in",
		})
		h.restart()
	}
}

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

	"github.com/agentoranger/belvedere/internal/backup"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/web"
)

// RestorePath is the route to which a snapshot is uploaded for a restore.
// MaxUpload is the maximum upload size: a whole database file. main sets
// this body limit on the route, and the route extends its own deadlines to
// read the upload.
const (
	RestorePath = "/admin/backup/restore"
	MaxUpload   = 64 << 20
)

// patient is the time allowed to a route that transfers a database file.
// Every other route is subject to the server's short default deadlines.
const patient = 5 * time.Minute

// bePatient extends the deadlines of the current request. They are
// connection deadlines, so they use the real clock. A connection whose
// deadlines cannot be set keeps the server's short ones, which cut a long
// transfer off, so the request's log line then says why.
func bePatient(w http.ResponseWriter, r *http.Request) {
	c := http.NewResponseController(w)
	until := time.Now().Add(patient)
	if err := errors.Join(c.SetReadDeadline(until), c.SetWriteDeadline(until)); err != nil {
		web.Note(r.Context(), slog.String("deadline_error", err.Error()))
	}
}

// lastBackup is the result of the last backup, formatted for the page.
type lastBackup struct {
	When        string
	OK          bool
	Error       string
	File        string
	Destination string
}

type backupPage struct {
	Settings backup.Settings
	// Zone is the time zone of the schedule's time of day.
	Zone        string
	HasPassword bool
	// PublicKey is the service's own SSH key, to install on the target.
	PublicKey string
	HostKeys  []string
	Last      *lastBackup
	// Host is the text that a restore or a reset asks the admin to type.
	// HostPattern is the same text as a pattern that the browser validates
	// the field against.
	Host        string
	HostPattern string
}

var destinationWords = map[string]string{
	backup.Local: "Local only",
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
	h.render(w, r, "backup", user, h.backupData(r))
}

// saveBackup saves the schedule and the destination. Every field is
// checked against the backup package's allow-list before anything is
// written.
func (h *Handler) saveBackup(w http.ResponseWriter, r *http.Request, user store.User) {
	settings := backup.Settings{
		Schedule: formValue(r, "schedule"), Time: formValue(r, "time"), Destination: formValue(r, "destination"),
		SSHHost: formValue(r, "ssh_host"), SSHPort: 22, SSHUser: formValue(r, "ssh_user"), SSHFolder: formValue(r, "ssh_folder"),
		SMBServer: formValue(r, "smb_server"), SMBShare: formValue(r, "smb_share"), SMBFolder: formValue(r, "smb_folder"),
		SMBUser: formValue(r, "smb_user"), SMBDomain: formValue(r, "smb_domain"),
	}
	// An empty field means the usual port.
	if typed := port(r, "ssh_port"); typed != 0 {
		settings.SSHPort = typed
	}
	web.Note(r.Context(), slog.String("schedule", settings.Schedule), slog.String("destination", settings.Destination))

	err := h.backup.Save(r.Context(), settings, r.PostFormValue("smb_password"), r.PostFormValue("forget") != "")
	switch problem, refused := wordsOf[backup.Problem](err); {
	case refused:
		page := h.backupData(r)
		page.Settings = settings
		h.reject(w, r, "backup", user, page, problem)
	case err != nil:
		h.fail(w, r, err)
	default:
		changed(r, "backup settings")
		h.reply(w, r, http.StatusOK, "backup", user, h.backupData(r), "Successfully saved the backup settings.")
	}
}

// runBackup handles Back up now. It runs the same job as the schedule,
// and is also how a new destination is tested.
func (h *Handler) runBackup(w http.ResponseWriter, r *http.Request, user store.User) {
	bePatient(w, r)
	err := h.backup.Run(r.Context(), h.now())
	h.alerts.Set(web.BackupFailed, h.backup.Failed())
	switch {
	case errors.Is(err, backup.ErrRunning):
		h.respond(w, r, http.StatusConflict, "backup", user, h.backupData(r), "A backup is already in progress.")
	case err != nil:
		web.Note(r.Context(), slog.String("error", err.Error()))
		h.reply(w, r, http.StatusInternalServerError, "backup", user, h.backupData(r), "Failed to complete the backup. Details are displayed under Last Backup.")
	default:
		h.reply(w, r, http.StatusOK, "backup", user, h.backupData(r), "Successfully completed the backup.")
	}
}

// downloadBackup sends a fresh snapshot of the database as one file.
func (h *Handler) downloadBackup(w http.ResponseWriter, r *http.Request, user store.User) {
	if h.elsewhere(w, r, user) {
		return
	}
	bePatient(w, r)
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
	// A write error means the client's connection is closed.
	_, _ = io.Copy(w, file)
}

// confirmed reports whether the admin typed the service's host name. A
// restore and a reset use it as a second confirmation.
func (h *Handler) confirmed(r *http.Request, typed string) bool {
	return strings.EqualFold(strings.TrimSpace(typed), h.hostName(r))
}

// restore accepts an uploaded snapshot. The store checks and stages it;
// the database is replaced at the restart that restore triggers.
func (h *Handler) restore(w http.ResponseWriter, r *http.Request, user store.User) {
	bePatient(w, r)
	form, err := newUpload(r)
	if err != nil {
		h.reject(w, r, "backup", user, h.backupData(r), "Failed to read the upload. Try again.")
		return
	}
	// The form sends the confirmation before the file, so the file is read
	// only after the admin has confirmed.
	file, err := form.file()
	switch {
	case errors.Is(err, io.EOF):
		h.reject(w, r, "backup", user, h.backupData(r), "Select a snapshot file to restore.")
	case err != nil:
		code, problem := uploadProblem(err)
		h.respond(w, r, code, "backup", user, h.backupData(r), problem)
	case !h.confirmed(r, form.fields["confirm"]):
		h.reject(w, r, "backup", user, h.backupData(r), "Failed to restore the database: the confirmation does not match. Type "+h.hostName(r)+" to confirm.")
	default:
		h.replaced(w, r, user, "restore", h.store.StageRestore(r.Context(), file, user.Name, h.now()))
	}
}

// reset stages an empty database: no visits, no NDA text, no enrolled
// kiosks. It exists to clear test data before going live.
func (h *Handler) reset(w http.ResponseWriter, r *http.Request, user store.User) {
	if !h.confirmed(r, r.PostFormValue("confirm")) {
		h.reject(w, r, "backup", user, h.backupData(r), "Failed to reset the database: the confirmation does not match. Type "+h.hostName(r)+" to confirm.")
		return
	}
	h.replaced(w, r, user, "reset", h.store.StageReset(r.Context(), user.Name, h.now()))
}

// replaced writes the response to a restore or a reset. Once one is
// staged, the service restarts to put the new database in place. Startup
// logs the admin and both chain heads, and writes the event that records
// the old chain head.
func (h *Handler) replaced(w http.ResponseWriter, r *http.Request, user store.User, kind string, err error) {
	var refused store.Refused
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &refused):
		h.respond(w, r, http.StatusUnprocessableEntity, "backup", user, h.backupData(r), "Failed to "+kind+" the database: "+string(refused))
	case errors.As(err, &tooLarge):
		h.respond(w, r, http.StatusRequestEntityTooLarge, "backup", user, h.backupData(r), "Failed to "+kind+" the database: the file exceeds the maximum size of "+megabytes(MaxUpload)+".")
	case errors.Is(err, store.ErrPending):
		h.respond(w, r, http.StatusConflict, "backup", user, h.backupData(r), "A restore or reset is already pending.")
	case err != nil:
		h.fail(w, r, err)
	default:
		web.Note(r.Context(), slog.String("staged", kind))
		again := "All users must sign in again."
		if kind == "reset" {
			again = "All accounts were removed. Sign in as admin with the password \"password\", then set a new password."
		}
		h.say(w, r, http.StatusAccepted, store.User{}, "Replacing Database", message{
			Text: "The service is restarting with the new database. The previous database is retained for seven days. " + again,
			Link: "/admin/login", LinkText: "Sign in",
		})
		h.restart()
	}
}

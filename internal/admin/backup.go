package admin

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/agentoranger/belvedere/internal/auth"
	"github.com/agentoranger/belvedere/internal/backup"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/web"
)

// maxUpload is the restore route's body limit: a whole database file.
const (
	restorePath = "/admin/backup/restore"
	maxUpload   = 64 << 20
)

// patient is the time allowed to a route that transfers a database file;
// every other route has the server's short default deadlines.
const patient = 5 * time.Minute

// bePatient extends the request's connection deadlines, which use the real
// clock. Where they cannot be set, the short ones cut a long transfer off,
// so the log line says why.
func bePatient(w http.ResponseWriter, r *http.Request) {
	c := http.NewResponseController(w)
	until := time.Now().Add(patient)
	if err := errors.Join(c.SetReadDeadline(until), c.SetWriteDeadline(until)); err != nil {
		web.Note(r.Context(), slog.String("deadline_error", err.Error()))
	}
}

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
	// Host is what a restore or reset asks the admin to type; HostPattern is
	// it as a pattern the browser validates the field against.
	Host        string
	HostPattern string
	// Limit is the largest snapshot a restore takes, MinPass the shortest
	// password a reset takes for the first account.
	Limit   string
	MinPass int
}

var destinationWords = map[string]string{
	backup.Local: "Local only",
	backup.SSH:   "SSH",
	backup.SMB:   "SMB",
}

func (h *Handler) backupData(r *http.Request) backupPage {
	page := backupPage{
		Limit:       megabytes(maxUpload),
		MinPass:     auth.MinPassword,
		Settings:    h.backup.Settings(),
		Zone:        h.settings.Get().Zone().String(),
		HasPassword: h.backup.HasPassword(),
		PublicKey:   h.backup.PublicKey(),
		HostKeys:    h.backup.HostKeys(),
		Host:        h.hostName(r),
		HostPattern: regexp.QuoteMeta(h.hostName(r)),
	}
	h.alerts.Set(web.BackupFailed, h.backup.Failed())
	if last := h.backup.Last(); !last.At.IsZero() {
		page.Last = &lastBackup{
			When: h.when(r, last.At), OK: last.OK, Error: last.Error,
			File: last.File, Destination: destinationWords[last.Destination],
		}
	}
	return page
}

func (h *Handler) backupPage(w http.ResponseWriter, r *http.Request, user store.User) {
	h.render(w, r, user, h.backupData(r))
}

// saveBackup saves the schedule and the destination; the backup package
// checks every field against its allow-list before writing.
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

	err := h.backup.Save(r.Context(), settings, r.PostFormValue("smb_password"), ticked(r, "forget"))
	if h.unsaved(w, r, user, err, func() content {
		page := h.backupData(r)
		page.Settings = settings
		return page
	}) {
		return
	}
	changed(r, "backup settings")
	h.reply(w, r, user, http.StatusOK, h.backupData(r), "Successfully saved the settings.")
}

// runBackup handles Back up now, the scheduled job, which also tests a new
// destination. A browser that disconnects does not stop it: a copy that is cut
// off leaves a broken file at the destination.
func (h *Handler) runBackup(w http.ResponseWriter, r *http.Request, user store.User) {
	bePatient(w, r)
	err := h.backup.Run(context.WithoutCancel(r.Context()), h.now())
	switch {
	case errors.Is(err, backup.ErrRunning):
		h.respond(w, r, user, http.StatusConflict, h.backupData(r), "Failed to start the backup: a backup is already in progress.")
	case err != nil:
		web.Note(r.Context(), slog.String("error", err.Error()))
		h.reply(w, r, user, http.StatusInternalServerError, h.backupData(r), "Failed to complete the backup. Details are displayed under Last Backup.")
	default:
		h.reply(w, r, user, http.StatusOK, h.backupData(r), "Successfully completed the backup.")
	}
}

// downloadBackup sends a fresh snapshot of the database.
func (h *Handler) downloadBackup(w http.ResponseWriter, r *http.Request, user store.User) {
	if h.elsewhere(w, r, user) {
		return
	}
	bePatient(w, r)
	file, err := h.backup.Download(r.Context())
	if err != nil {
		h.fail(w, r, user, err)
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		h.fail(w, r, user, err)
		return
	}
	web.Note(r.Context(), slog.Int64("bytes", info.Size()))
	name := "visitor-" + h.now().In(h.settings.Get().Zone()).Format("2006-01-02-1504") + ".db"
	attach(w, "application/vnd.sqlite3", name)
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	// A write error means the client's connection is closed.
	_, _ = io.Copy(w, file)
}

// confirmed reports whether the admin typed the service's host name, the
// second confirmation of a restore or reset.
func (h *Handler) confirmed(r *http.Request, typed string) bool {
	return strings.EqualFold(strings.TrimSpace(typed), h.hostName(r))
}

// restore stages an uploaded snapshot, which the store checks; the restart
// that follows replaces the database.
func (h *Handler) restore(w http.ResponseWriter, r *http.Request, user store.User) {
	bePatient(w, r)
	form, err := newUpload(r)
	if err != nil {
		h.reject(w, r, user, h.backupData(r), noForm)
		return
	}
	// The form sends the confirmation first, so the file is read only once
	// it is known.
	file, err := form.file()
	switch {
	case errors.Is(err, io.EOF):
		h.reject(w, r, user, h.backupData(r), "Select a snapshot file to restore.")
	case err != nil:
		code, problem := uploadProblem(err)
		h.respond(w, r, user, code, h.backupData(r), problem)
	case !h.confirmed(r, form.fields["confirm"]):
		h.reject(w, r, user, h.backupData(r), "Failed to restore the database: the confirmation does not match. Type "+h.hostName(r)+" to confirm.")
	default:
		h.replaced(w, r, user, "restore", h.store.StageRestore(r.Context(), file, user.Name, web.Cookie(r, sessionCookie)))
	}
}

// reset stages an empty database, to clear test data before going live. It
// takes the password of the one account that the new database has.
func (h *Handler) reset(w http.ResponseWriter, r *http.Request, user store.User) {
	if !h.confirmed(r, r.PostFormValue("confirm")) {
		h.reject(w, r, user, h.backupData(r), "Failed to reset the database: the confirmation does not match. Type "+h.hostName(r)+" to confirm.")
		return
	}
	password, problem := newPassword(r)
	if problem != "" {
		h.reject(w, r, user, h.backupData(r), problem)
		return
	}
	stored, err := h.passwords.Hash(password)
	if err == nil {
		err = h.store.StageReset(r.Context(), auth.DefaultUser, stored, user.Name, web.Cookie(r, sessionCookie), h.now())
	}
	h.replaced(w, r, user, "reset", err)
}

// replaced answers a restore or reset and, once it is staged, restarts the
// service to put the new database in place. Startup logs the admin and both
// chain heads, and records the old chain head in an event.
func (h *Handler) replaced(w http.ResponseWriter, r *http.Request, user store.User, kind string, err error) {
	switch problem, refused := errors.AsType[store.Refused](err); {
	case refused:
		h.respond(w, r, user, http.StatusUnprocessableEntity, h.backupData(r), "Failed to "+kind+" the database: "+string(problem))
	case tooLarge(err):
		h.respond(w, r, user, http.StatusRequestEntityTooLarge, h.backupData(r), "Failed to "+kind+" the database: the file exceeds the maximum size of "+megabytes(maxUpload)+".")
	case errors.Is(err, store.ErrPending):
		h.respond(w, r, user, http.StatusConflict, h.backupData(r), "Failed to "+kind+" the database: a restore or reset is already pending.")
	case errors.Is(err, io.ErrUnexpectedEOF):
		// The file ended before the form did, which is a browser error.
		h.respond(w, r, user, http.StatusBadRequest, h.backupData(r), incomplete)
	case err != nil:
		h.fail(w, r, user, err)
	default:
		web.Note(r.Context(), slog.String("staged", kind))
		text := "The service is restarting with the new database. The previous database is retained for seven days, or until the next " + kind + ". "
		accounts := "Users and passwords are those of the snapshot. Sign in again."
		if kind == "reset" {
			accounts = "All accounts were removed. Sign in as admin with the new password."
		}
		h.say(w, r, store.User{}, http.StatusAccepted, "Replacing Database", message{Text: text + accounts, Link: "/admin/login", LinkText: "Sign in"})
		h.restart()
	}
}

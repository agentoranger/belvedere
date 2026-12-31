package admin

import (
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/web"
)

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
		// Damage is a database failure (500), as a failed backup is a
		// failure of its destination.
		found := "Integrity check failed: " + strings.Join(did.Damage, "; ") + ". Restore the most recent backup that passes verification."
		web.Note(r.Context(), slog.String("database", action), slog.String("found", found))
		h.showDatabase(w, r, user, http.StatusInternalServerError, "The integrity check failed. Details are displayed on this page.", func(p *databasePage) { p.Damage = found })
	case action == store.Check:
		done("Successfully completed the integrity check. No problems were found.")
	case action == store.Optimize:
		done("Successfully optimized the database.")
	case action == store.Checkpoint && did.HeldUp:
		// A reader kept it from finishing; nothing is wrong, and a later
		// run finishes it.
		h.showDatabase(w, r, user, http.StatusConflict, "Failed to complete the checkpoint: the write-ahead log was in use. Try again.", nil)
	case action == store.Checkpoint:
		done("Successfully completed the checkpoint.")
	case did.HeldUp:
		done("Successfully compacted the database. The write-ahead log was in use. Select Checkpoint to finish.")
	default:
		done("Successfully compacted the database from " + size(did.Before) + " to " + size(did.After) + ".")
	}
}

// restartService stops the service so that the supervisor starts it again
// with any new tuning.
func (h *Handler) restartService(w http.ResponseWriter, r *http.Request, user store.User) {
	changed(r, "restart")
	h.say(w, r, user, http.StatusAccepted, "Service Restarting", message{
		Text: "The service is restarting and is available again in a few seconds. Sessions and kiosks are not affected.",
		Link: "/admin/database", LinkText: "Back to Database",
	})
	h.restart()
}

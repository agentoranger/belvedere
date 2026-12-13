package admin

import (
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/agentoranger/visitor-kiosk/internal/store"
	"github.com/agentoranger/visitor-kiosk/internal/web"
)

type verifyPage struct {
	Head store.Head
	// Ran is true on the answer to a Verify: Report then holds what it found.
	Ran    bool
	Report store.Report
	// Recorded is the head the admin entered to compare with, if any.
	Recorded *store.Head
	Seq      string
	Hash     string
}

func (h *Handler) verifyPage(w http.ResponseWriter, r *http.Request, user store.User) {
	head, err := h.store.Head(r.Context())
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.render(w, r, http.StatusOK, "verify", user, verifyPage{Head: head})
}

// verify checks the whole record, and against a head recorded earlier when
// the admin enters one: a chain that was rewritten or cut short after that
// head was recorded no longer contains it. What it finds raises or clears
// the alert.
func (h *Handler) verify(w http.ResponseWriter, r *http.Request, user store.User) {
	page := verifyPage{
		Seq:  strings.TrimSpace(r.PostFormValue("seq")),
		Hash: strings.ToLower(strings.TrimSpace(r.PostFormValue("hash"))),
	}
	if page.Seq != "" || page.Hash != "" {
		seq, err := strconv.ParseInt(page.Seq, 10, 64)
		if err != nil || seq < 1 || len(page.Hash) != 64 || strings.Trim(page.Hash, "0123456789abcdef") != "" {
			head, err := h.store.Head(r.Context())
			if err != nil {
				h.fail(w, r, err)
				return
			}
			page.Head = head
			h.reply(w, r, http.StatusBadRequest, "verify", user, page, "A recorded head is an event number and the 64 characters of its hash.")
			return
		}
		page.Recorded = &store.Head{Seq: seq, Hash: page.Hash}
	}
	report, err := h.store.Verify(r.Context(), page.Recorded)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.alerts.Set(web.ChainBroken, !report.OK())
	web.Note(r.Context(), slog.Int64("events", report.Events), slog.Int("problems", report.Total))
	page.Ran, page.Report, page.Head = true, report, report.Head
	h.render(w, r, http.StatusOK, "verify", user, page)
}

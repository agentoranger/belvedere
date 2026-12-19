package admin

import (
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/web"
)

type verifyPage struct {
	Head store.Head
	// Ran marks the response to a Verify, whose results are in Report.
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
		h.fail(w, r, user, err)
		return
	}
	h.render(w, r, user, verifyPage{Head: head})
}

// verify checks the whole record and raises or clears the alert. Given a
// chain head recorded earlier, it also checks that the chain still holds
// it, which a rewritten or truncated chain does not.
func (h *Handler) verify(w http.ResponseWriter, r *http.Request, user store.User) {
	page := verifyPage{
		Seq:  formValue(r, "seq"),
		Hash: strings.ToLower(formValue(r, "hash")),
	}
	if page.Seq != "" || page.Hash != "" {
		seq, err := strconv.ParseInt(page.Seq, 10, 64)
		if err != nil || seq < 1 || len(page.Hash) != 64 || strings.Trim(page.Hash, "0123456789abcdef") != "" {
			head, err := h.store.Head(r.Context())
			if err != nil {
				h.fail(w, r, user, err)
				return
			}
			page.Head = head
			h.reject(w, r, user, page, "Enter both a sequence number and its 64-character hash.")
			return
		}
		page.Recorded = &store.Head{Seq: seq, Hash: page.Hash}
	}
	report, err := h.store.Verify(r.Context(), page.Recorded)
	if err != nil {
		h.fail(w, r, user, err)
		return
	}
	h.alerts.Set(web.ChainBroken, !report.OK())
	web.Note(r.Context(), slog.Int64("events", report.Events), slog.Int("problems", report.Total))
	page.Ran, page.Report, page.Head = true, report, report.Head
	h.render(w, r, user, page)
}

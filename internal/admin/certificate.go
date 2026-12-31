package admin

import (
	"cmp"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/system"
	"github.com/agentoranger/belvedere/internal/web"
)

// The TLS Certificate page.

const certificatePath = "/admin/certificate"

type certificatePage struct {
	// Served is nil until the root job reports the certificate.
	Served *certs.Info
	validity
	// Covered reports whether it covers Here, the host of this request.
	Covered bool
	Here    string
	// Pending is a signing request (CSR) whose certificate is not in force
	// yet.
	Pending string
	// Names and Key prefill the two forms that create a certificate.
	Names, Key   string
	Organization string
	Answer       answer
	// ACME is the Let's Encrypt card.
	ACME acmeCard
	// Tab is the value of the form that the page opens on, of the four that
	// replace the certificate.
	Tab string
}

func (p certificatePage) reload() int { return p.Answer.reload() }

func (h *Handler) certificateData(r *http.Request) certificatePage {
	now := h.settings.Get()
	state := h.system.Look()
	page := certificatePage{Here: hostOf(r), Answer: h.answer(r, state), Organization: now.Organization}
	names := state.Request.Web.Names
	if !slices.Contains(names, page.Here) {
		names = append(slices.Clone(names), page.Here)
	}
	page.Names = strings.Join(names, "\n")
	if leaf, chain := h.system.Served(); leaf != nil {
		info := certs.Describe(leaf, chain)
		page.Served, page.validity, page.Covered = &info, h.validity(leaf), certs.Covers(leaf, page.Here)
	}
	if err := h.system.Settle(); err != nil {
		web.Note(r.Context(), slog.String("error", err.Error()))
	}
	if request, _, ok := h.system.Pending(); ok {
		page.Pending = string(request)
	}
	page.ACME = h.acmeCard(r, state, page.Served)
	// The page opens on the form that it answers, which a browser without the
	// script loads as a new page with the notice above the form. Otherwise it
	// opens on Let's Encrypt once a hostname is saved for it, else on Import.
	page.Tab = "import"
	if page.ACME.Name != "" {
		page.Tab = "acme"
	}
	if r.Method == http.MethodPost {
		forms := map[string]string{"/acme": "acme", "/request": "request", "/request/remove": "request", "/self": "self"}
		page.Tab = cmp.Or(forms[strings.TrimPrefix(r.URL.Path, certificatePath)], "import")
	}
	return page
}

// certificateSent is the page with a rejected form that creates a certificate
// as it was sent.
func (h *Handler) certificateSent(r *http.Request) content {
	page := h.certificateData(r)
	page.Names, page.Key = r.PostFormValue("names"), r.PostFormValue("key")
	if r.PostForm.Has("organization") {
		page.Organization = r.PostFormValue("organization")
	}
	return page
}

func (h *Handler) certificatePage(w http.ResponseWriter, r *http.Request, user store.User) {
	h.render(w, r, user, h.certificateData(r))
}

// offer passes a checked certificate to the root job, with the checks'
// notes in the response. The notice names the confirmation that every
// certificate from another issuer needs, because the page cannot show it in a
// browser that does not trust the new certificate.
func (h *Handler) offer(w http.ResponseWriter, r *http.Request, user store.User, bundle *certs.Bundle, notes []string, what string) {
	if h.unsaved(w, r, user, h.system.Offer(bundle), func() content { return h.certificateData(r) }) {
		return
	}
	changed(r, "certificate "+certs.Describe(bundle.Leaf, bundle.Chain).Fingerprint)
	said := append([]string{what + " The web server restarts within one minute, or after a running update.",
		"After the restart, reopen this page. If prompted, select Confirm within " +
			counted(int(system.ConfirmWithin/time.Minute), "minute") + ", or the previous certificate is restored."}, notes...)
	h.reply(w, r, user, http.StatusOK, h.certificateData(r), strings.Join(said, "\n"))
}

// uploadCertificate accepts PEM, DER or PKCS #12. The key is included,
// except for a certificate issued for this installation's own CSR.
func (h *Handler) uploadCertificate(w http.ResponseWriter, r *http.Request, user store.User) {
	what := "Successfully imported the certificate."
	bundle, notes := h.importCertificate(w, r, user, func() content { return h.certificateData(r) }, func(files [][]byte, password string) (*certs.Bundle, []string, error) {
		bundle, notes, err := certs.Parse(files, password, certs.Server, h.here())
		if errors.Is(err, certs.ErrNoKey) {
			// A certificate without a key is the response to the pending
			// request.
			if _, key, ok := h.system.Pending(); ok {
				what = "Successfully imported the certificate and paired it with the private key of the CSR."
				return certs.Pair(files, key, h.here())
			}
		}
		return bundle, notes, err
	})
	if bundle != nil {
		h.offer(w, r, user, bundle, notes, what)
	}
}

func (h *Handler) selfSign(w http.ResponseWriter, r *http.Request, user store.User) {
	bundle, err := certs.SelfSigned(fields(r, "names"), r.PostFormValue("key"), h.now())
	if h.unsaved(w, r, user, err, func() content { return h.certificateSent(r) }) {
		return
	}
	h.offer(w, r, user, bundle, nil, "Successfully generated a self-signed certificate.")
}

// requestCertificate generates a CSR for a CA to sign; its private key stays
// on this server.
func (h *Handler) requestCertificate(w http.ResponseWriter, r *http.Request, user store.User) {
	key, request, err := certs.Request(fields(r, "names"), formValue(r, "organization"), r.PostFormValue("key"))
	if err == nil {
		err = h.system.SetPending(key, request)
	}
	if h.unsaved(w, r, user, err, func() content { return h.certificateSent(r) }) {
		return
	}
	changed(r, "certificate request")
	h.reply(w, r, user, http.StatusOK, h.certificateData(r), "Successfully generated the CSR.")
}

func (h *Handler) dropRequest(w http.ResponseWriter, r *http.Request, user store.User) {
	if err := h.system.DropPending(); err != nil {
		h.fail(w, r, user, err)
		return
	}
	changed(r, "certificate request dropped")
	h.reply(w, r, user, http.StatusOK, h.certificateData(r), "Successfully discarded the CSR and its private key.")
}

// downloadRequest serves the CSR as a file, for a CA's upload form.
func (h *Handler) downloadRequest(w http.ResponseWriter, r *http.Request, user store.User) {
	request, _, ok := h.system.Pending()
	if !ok {
		h.say(w, r, user, http.StatusNotFound, "No CSR", message{Text: "No CSR is pending.", Link: certificatePath, LinkText: "Back to TLS Certificate"})
		return
	}
	attach(w, "application/pkcs10", "belvedere.csr")
	_, _ = w.Write(request)
}

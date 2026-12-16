package admin

import (
	"crypto/x509"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/web"
)

// registrationPage is the page of the one registration with Microsoft 365.
// It never holds a key: a certificate is public, and that is all of the
// credential a page shows.
type registrationPage struct {
	m365.Settings
	// Redirect is the address to register for the sign-in, and empty while
	// the installation has no public address.
	Redirect string
	// Active is the certificate the registration proves itself with, and
	// Next the one that waits to take its place.
	Active, Next *proof
	// Checked is when Microsoft last gave the registration a token, and
	// empty while it has not since the service started. Unnamed is a token
	// that did not say what the registration was granted.
	Checked string
	Unnamed bool
	// Permissions are the application permissions this installation uses,
	// and after them the ones the registration holds beyond those.
	Permissions []permission
	// HasTeams is false for a cloud whose Teams address is not entered.
	HasTeams bool
}

// proof is a certificate of the registration in the page's words.
type proof struct {
	Until       string
	Days        int
	Fingerprint string
}

// permission is one application permission of Microsoft Graph: what it is
// for here, and how the registration stands with it. Wrong marks the two
// states an Administrator acts on.
type permission struct {
	Name, For, State string
	Wrong            bool
}

// graphUses is every application permission of Microsoft Graph that a
// feature of this installation asks for: the least each needs. What a
// registration holds beyond these, the page calls too much.
var graphUses = []struct {
	name, what, feature string
	on                  func(*Handler) bool
}{
	{"GroupMember.Read.All", "Who is in a group. No group's content.", "Entra ID", (*Handler).entraOn},
	{"User.ReadBasic.All", "The name, the sign-in name and the address of a person. Nothing else of them.", "Entra ID", (*Handler).entraOn},
	{m365.SitesSelected, "By itself nothing. With a grant to write on one SharePoint site: that site's lists.", "the SharePoint visitor log", (*Handler).listOn},
}

// tooMuch is what the page says of a permission that nothing here uses and
// that a registration is likely to have been given for something this
// installation does another way.
var tooMuch = map[string]string{
	"Mail.Send":             "Sending as every mailbox of the tenant. Email here takes Exchange Online's role for one mailbox instead.",
	m365.TeamsActivitySend:  "Notifying everyone in the tenant's Teams. Teams here takes the right of the app below, for the people it is installed for.",
	"Sites.Read.All":        everySite,
	"Sites.ReadWrite.All":   everySite,
	"Sites.Manage.All":      everySite,
	"Sites.FullControl.All": everySite,
}

const everySite = "Every SharePoint site of the tenant. The visitor log takes " + m365.SitesSelected + " and a grant on one site instead."

func (h *Handler) entraOn() bool {
	return h.sources.Settings().OIDC.On
}

func (h *Handler) listOn() bool {
	return h.audit.Settings().SharePoint.On
}

func (h *Handler) describe(cert *x509.Certificate) *proof {
	if cert == nil {
		return nil
	}
	info := certs.Describe(cert, nil)
	return &proof{
		Until: info.Until.In(h.settings.Get().Zone()).Format(dateLayout), Days: int(info.Until.Sub(h.now()) / (24 * time.Hour)),
		Fingerprint: info.Fingerprint,
	}
}

func (h *Handler) registrationData(settings m365.Settings) registrationPage {
	page := registrationPage{Settings: settings, Redirect: h.sources.RedirectURL(), HasTeams: settings.Cloud != m365.Other || settings.Teams != ""}
	active, next := h.m365.Certificates()
	page.Active, page.Next = h.describe(active), h.describe(next)
	grant := h.m365.Grant()
	checked := !grant.At.IsZero()
	if checked {
		page.Checked, page.Unnamed = grant.At.In(h.settings.Get().Zone()).Format(timeLayout), !grant.Named
	}
	known := checked && grant.Named
	for _, use := range graphUses {
		p := permission{Name: use.name, For: use.what}
		on, held := use.on(h), slices.Contains(grant.Permissions, use.name)
		switch {
		case !known && on:
			p.State = "Needed for " + use.feature
		case !known:
			p.State = "Needed once " + use.feature + " is on"
		case on && held:
			p.State = "Granted"
		case on:
			p.State, p.Wrong = "Missing. Grant it with admin consent.", true
		case held:
			p.State = "Granted, and not needed while " + use.feature + " is off"
		default:
			p.State = "Needed once " + use.feature + " is on"
		}
		page.Permissions = append(page.Permissions, p)
	}
	for _, name := range grant.Permissions {
		if !slices.ContainsFunc(graphUses, func(use struct {
			name, what, feature string
			on                  func(*Handler) bool
		}) bool {
			return use.name == name
		}) {
			what := "Nothing here uses it."
			if words, known := tooMuch[name]; known {
				what = words
			}
			page.Permissions = append(page.Permissions, permission{
				Name: name, For: what, State: "More than " + application() + " uses. Remove it from the registration.", Wrong: true,
			})
		}
	}
	return page
}

func (h *Handler) registrationPage(w http.ResponseWriter, r *http.Request, user store.User) {
	h.render(w, r, "m365", user, h.registrationData(h.m365.Settings()))
}

// registrationSaid asks Microsoft for a token now and says what came of
// it, in words for the page. Its second answer is whether Microsoft took
// the registration.
func (h *Handler) registrationSaid(r *http.Request) (string, bool) {
	err := h.m365.Check(r.Context())
	if err != nil {
		web.Note(r.Context(), slog.String("m365_error", err.Error()))
	}
	refused, isRefused := errors.AsType[*m365.Refused](err)
	switch {
	case err == nil:
		return "Microsoft accepted the certificate.", true
	case errors.Is(err, m365.ErrNotSetUp):
		return "The registration needs its tenant ID, its application (client) ID and a certificate before Microsoft can be asked.", false
	case isRefused && refused.Code == "invalid_client":
		return "Microsoft does not know this certificate for the registration. Upload it under Certificates & secrets, and check that the application (client) ID is the registration's.", false
	case isRefused:
		return "Microsoft refused the registration (" + refused.Code + "). Check the cloud, the tenant ID and the application (client) ID.", false
	}
	return "Microsoft did not answer. What is stored here stays, and is tried again when it is used.", false
}

// answerRegistration answers an action of the page with the page, and with
// what Microsoft says of the registration as it is now, where it can be
// asked.
func (h *Handler) answerRegistration(w http.ResponseWriter, r *http.Request, user store.User, done string) {
	code, said := http.StatusOK, []string{done}
	if _, _, ready := h.m365.Registration(); ready {
		words, taken := h.registrationSaid(r)
		if said = append(said, words); !taken {
			code = http.StatusBadGateway
		}
	}
	h.reply(w, r, code, "m365", user, h.registrationData(h.m365.Settings()), strings.TrimSpace(strings.Join(said, " ")))
}

// saveRegistration stores the cloud, the tenant and the application, and
// then asks Microsoft for a token, so that the Administrator learns now
// whether they lead anywhere. A registration Microsoft does not take is
// stored all the same: it may be the certificate that is not uploaded yet.
func (h *Handler) saveRegistration(w http.ResponseWriter, r *http.Request, user store.User) {
	field := func(name string) string { return strings.TrimSpace(r.PostFormValue(name)) }
	settings := m365.Settings{Cloud: field("cloud"), Tenant: field("tenant"), ClientID: field("client"), Login: field("login"), Graph: field("graph"), Teams: field("teams")}
	web.Note(r.Context(), slog.String("m365", "save"), slog.String("cloud", settings.Cloud))
	err := h.m365.Save(settings)
	if problem, ok := wordsOf[m365.Problem](err); ok {
		web.Note(r.Context(), slog.String("refused", problem))
		h.reply(w, r, http.StatusBadRequest, "m365", user, h.registrationData(settings), problem)
		return
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.answerRegistration(w, r, user, "Settings saved.")
}

// checkRegistration is the page's Check button.
func (h *Handler) checkRegistration(w http.ResponseWriter, r *http.Request, user store.User) {
	web.Note(r.Context(), slog.String("m365", "check"))
	words, taken := h.registrationSaid(r)
	code := http.StatusOK
	if !taken {
		code = http.StatusBadGateway
	}
	h.reply(w, r, code, "m365", user, h.registrationData(h.m365.Settings()), words)
}

// makeProof makes the registration's certificate, or the one that takes
// over from it. The key takes a moment.
func (h *Handler) makeProof(w http.ResponseWriter, r *http.Request, user store.User) {
	bePatient(w)
	web.Note(r.Context(), slog.String("m365", "certificate"))
	if err := h.m365.MakeCertificate(); err != nil {
		h.fail(w, r, err)
		return
	}
	h.reply(w, r, http.StatusOK, "m365", user, h.registrationData(h.m365.Settings()),
		"The certificate was made. Download it, upload it to the registration, and check the registration.")
}

// dropProof discards the certificate that waits to take over.
func (h *Handler) dropProof(w http.ResponseWriter, r *http.Request, user store.User) {
	web.Note(r.Context(), slog.String("m365", "discard the next certificate"))
	if err := h.m365.DropNext(); err != nil {
		h.fail(w, r, err)
		return
	}
	h.reply(w, r, http.StatusOK, "m365", user, h.registrationData(h.m365.Settings()), "The certificate that waited was discarded.")
}

// downloadProof hands out the certificate to upload to the registration:
// the one that waits, else the one in use.
func (h *Handler) downloadProof(w http.ResponseWriter, r *http.Request, user store.User) {
	file := h.m365.Upload()
	if file == nil {
		h.say(w, r, http.StatusNotFound, user, "No Certificate", message{Text: "No certificate has been made.", Link: "/admin/m365", LinkText: "Back to Microsoft 365"})
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="belvedere-microsoft365.cer"`)
	_, _ = w.Write(file)
}

// downloadTeamsApp hands out the package to upload to the tenant's Teams.
// The three links its manifest has to carry lead to this installation's
// public address, and to the project's page while there is none.
func (h *Handler) downloadTeamsApp(w http.ResponseWriter, r *http.Request, user store.User) {
	now := h.settings.Get()
	site := "https://github.com/agentoranger/belvedere"
	if now.Address != nil {
		site = now.Address.String()
	}
	file, err := h.m365.TeamsApp(application(), now.Organization, site)
	if errors.Is(err, m365.ErrNotSetUp) {
		h.say(w, r, http.StatusNotFound, user, "No Teams App", message{Text: "The Teams app names the registration, and its application (client) ID is not entered.", Link: "/admin/m365", LinkText: "Back to Microsoft 365"})
		return
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	web.Note(r.Context(), slog.String("m365", "teams app"))
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="belvedere-teams.zip"`)
	_, _ = w.Write(file)
}

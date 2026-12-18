package admin

import (
	"crypto/x509"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/web"
)

// registrationPage is the page for the single Microsoft 365 app
// registration. It never contains a private key: a certificate is public,
// and it is the only part of the credential that a page shows.
type registrationPage struct {
	m365.Settings
	// Redirect is the redirect URL to register for sign-in, or empty while
	// the installation has no public address.
	Redirect string
	// Active is the certificate the registration authenticates with. Next
	// is the pending certificate that will replace it.
	Active, Next *proof
	// Checked is the time Microsoft last issued the registration a token,
	// or empty if it has not done so since the service started. Unnamed
	// marks a token that did not list the registration's granted
	// permissions.
	Checked string
	Unnamed bool
	// Permissions are the application permissions this installation uses,
	// followed by any additional ones the registration has.
	Permissions []permission
	// HasTeams is false for a cloud whose Teams URL is not entered.
	HasTeams bool
	// Portal and TeamsAdmin are the URLs of Microsoft's two admin centers
	// in the registration's cloud, or empty for a cloud for which this
	// service does not know them.
	Portal, TeamsAdmin string
	// Unread is why the stored registration did not load at startup, until
	// this page is saved. There is no registration meanwhile.
	Unread string
}

// portals are the Microsoft Entra admin center and the Teams admin center
// of each Microsoft cloud. The service never calls them: the page's
// instructions link an Administrator to them.
var portals = map[string][2]string{
	m365.Commercial: {"https://entra.microsoft.com", "https://admin.teams.microsoft.com"},
	m365.GCCHigh:    {"https://entra.microsoft.us", "https://admin.teams.microsoft.us"},
}

// proof is a certificate of the registration, formatted for the page.
type proof struct {
	Until       string
	Days        int
	Fingerprint string
}

// permission is one Microsoft Graph application permission: the feature
// that uses it, what it grants access to, and its state on the
// registration. Wrong marks the two states that need an Administrator's
// action, Missing and Remove.
type permission struct {
	Name, By, For, State string
	Wrong                bool
}

// graphUse is one permission and the feature that requests it while on
// reports that the feature is in use.
type graphUse struct {
	name, what, feature string
	on                  func(*Handler) bool
}

// graphUses lists every Microsoft Graph application permission that a
// feature of this installation requests: the minimum each feature needs.
// The page flags any other permission the registration has as excessive.
var graphUses = []graphUse{
	{"GroupMember.Read.All", "Group memberships", "Entra ID", (*Handler).entraOn},
	{"User.ReadBasic.All", "Name, UPN, and email address of users", "Entra ID", (*Handler).entraOn},
	{m365.SitesSelected, "The one SharePoint site it is granted", "SharePoint visitor log", (*Handler).listOn},
}

// tooMuch describes what each unused permission grants access to. These
// are permissions a registration is likely to have been given for
// something this installation does another way.
var tooMuch = map[string]string{
	"Mail.Send":             "Every mailbox in the tenant",
	m365.TeamsActivitySend:  "The Teams activity feed of every user",
	"Sites.Read.All":        everySite,
	"Sites.ReadWrite.All":   everySite,
	"Sites.Manage.All":      everySite,
	"Sites.FullControl.All": everySite,
}

const everySite = "Every SharePoint site in the tenant"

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
	until, days := h.validity(info.Until)
	return &proof{Until: until, Days: days, Fingerprint: info.Fingerprint}
}

func (h *Handler) registrationData(settings m365.Settings) registrationPage {
	page := registrationPage{Settings: settings, Redirect: h.sources.RedirectURL(), HasTeams: settings.Cloud != m365.Other || settings.Teams != "", Unread: unloaded(h.m365.Fault())}
	page.Portal, page.TeamsAdmin = portals[settings.Cloud][0], portals[settings.Cloud][1]
	active, next := h.m365.Certificates()
	page.Active, page.Next = h.describe(active), h.describe(next)
	grant := h.m365.Grant()
	checked := !grant.At.IsZero()
	if checked {
		page.Checked, page.Unnamed = h.when("", grant.At), !grant.Named
	}
	known := checked && grant.Named
	for _, use := range graphUses {
		p := permission{Name: use.name, By: use.feature, For: use.what}
		on, held := use.on(h), known && slices.Contains(grant.Permissions, use.name)
		switch {
		case on && held:
			p.State = "Granted"
		case on && known:
			p.State, p.Wrong = "Missing", true
		case on:
			p.State = "Required"
		case held:
			p.State = "Granted, not in use"
		default:
			p.State = "Not in use"
		}
		page.Permissions = append(page.Permissions, p)
	}
	for _, name := range grant.Permissions {
		if !slices.ContainsFunc(graphUses, func(use graphUse) bool { return use.name == name }) {
			page.Permissions = append(page.Permissions, permission{Name: name, By: "Not used", For: tooMuch[name], State: "Remove", Wrong: true})
		}
	}
	return page
}

func (h *Handler) registrationPage(w http.ResponseWriter, r *http.Request, user store.User) {
	h.render(w, r, user, h.registrationData(h.m365.Settings()))
}

// registrationSaid requests a token from Microsoft now and returns the
// result as text for the page. The second result reports whether Microsoft
// accepted the registration.
func (h *Handler) registrationSaid(r *http.Request) (string, bool) {
	err := h.m365.Check(r.Context())
	refused, isRefused := errors.AsType[*m365.Refused](err)
	switch {
	case isRefused:
		// The detail of a rejected token request identifies only the
		// registration, not any person.
		web.Note(r.Context(), slog.String("m365_error", err.Error()), slog.String("m365_detail", refused.Detail))
	case err != nil:
		web.Note(r.Context(), slog.String("m365_error", err.Error()))
	}
	switch {
	case err == nil:
		return "Successfully connected to Microsoft 365. The certificate was accepted.", true
	case errors.Is(err, m365.ErrNotSetUp):
		return "Failed to connect to Microsoft 365: the app registration is incomplete. A directory (tenant) ID, an application (client) ID, and a certificate are required.", false
	case isRefused && refused.Code == "invalid_client":
		return "Failed to connect to Microsoft 365: the certificate is not registered for this application. Upload it under Certificates & secrets, and verify the application (client) ID.", false
	case isRefused:
		return "Failed to connect to Microsoft 365: Microsoft returned " + refused.Code + ". Verify the cloud, the directory (tenant) ID, and the application (client) ID.", false
	}
	return "Failed to connect to Microsoft 365: Microsoft did not respond. The settings are saved, and the connection is retried at the next use.", false
}

// answerRegistration responds to an action on the page with the page and,
// when the registration is complete enough to test, Microsoft's current
// response to it.
func (h *Handler) answerRegistration(w http.ResponseWriter, r *http.Request, user store.User, done string) {
	code, said := http.StatusOK, []string{done}
	if _, _, ready := h.m365.Registration(); ready {
		words, taken := h.registrationSaid(r)
		if said = append(said, words); !taken {
			code = http.StatusBadGateway
		}
	}
	h.reply(w, r, user, code, h.registrationData(h.m365.Settings()), strings.TrimSpace(strings.Join(said, "\n")))
}

// saveRegistration saves the cloud, the tenant and the application, then
// requests a token from Microsoft so that the Administrator learns at once
// whether they work. A registration that Microsoft rejects is saved
// anyway: the cause may be a certificate that is not uploaded yet.
func (h *Handler) saveRegistration(w http.ResponseWriter, r *http.Request, user store.User) {
	settings := m365.Settings{Cloud: formValue(r, "cloud"), Tenant: formValue(r, "tenant"), ClientID: formValue(r, "client"), Login: formValue(r, "login"), Graph: formValue(r, "graph"), Teams: formValue(r, "teams")}
	web.Note(r.Context(), slog.String("m365", "save"), slog.String("cloud", settings.Cloud))
	err := h.m365.Save(settings)
	if h.unsaved(w, r, user, err, func() content { return h.registrationData(settings) }) {
		return
	}
	changed(r, "microsoft 365")
	h.answerRegistration(w, r, user, "Successfully saved the settings.")
}

// checkRegistration handles the page's Check button.
func (h *Handler) checkRegistration(w http.ResponseWriter, r *http.Request, user store.User) {
	web.Note(r.Context(), slog.String("m365", "check"))
	words, taken := h.registrationSaid(r)
	code := http.StatusOK
	if !taken {
		code = http.StatusBadGateway
	}
	h.reply(w, r, user, code, h.registrationData(h.m365.Settings()), words)
}

// makeProof generates the registration's certificate, or its replacement.
// Generating the key takes a moment.
func (h *Handler) makeProof(w http.ResponseWriter, r *http.Request, user store.User) {
	bePatient(w, r)
	web.Note(r.Context(), slog.String("m365", "certificate"))
	if err := h.m365.MakeCertificate(); err != nil {
		h.fail(w, r, user, err)
		return
	}
	changed(r, "microsoft 365 certificate")
	h.reply(w, r, user, http.StatusOK, h.registrationData(h.m365.Settings()),
		"Successfully generated the certificate. Download it, upload it to the app registration, then test the connection.")
}

// dropProof discards the pending replacement certificate.
func (h *Handler) dropProof(w http.ResponseWriter, r *http.Request, user store.User) {
	web.Note(r.Context(), slog.String("m365", "discard the next certificate"))
	if err := h.m365.DropNext(); err != nil {
		h.fail(w, r, user, err)
		return
	}
	changed(r, "microsoft 365 certificate discarded")
	h.reply(w, r, user, http.StatusOK, h.registrationData(h.m365.Settings()), "Successfully discarded the pending certificate.")
}

// downloadProof serves the certificate to upload to the registration: the
// pending one if there is one, otherwise the one in use.
func (h *Handler) downloadProof(w http.ResponseWriter, r *http.Request, user store.User) {
	file := h.m365.Upload()
	if file == nil {
		h.say(w, r, user, http.StatusNotFound, "No Certificate", message{Text: "No certificate has been generated.", Link: "/admin/m365", LinkText: "Back to Microsoft 365"})
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="belvedere-microsoft365.cer"`)
	_, _ = w.Write(file)
}

// downloadTeamsApp serves the app package to upload to the tenant's Teams.
// The three links that its manifest requires point to this installation's
// public address, or to the project's page while there is none.
func (h *Handler) downloadTeamsApp(w http.ResponseWriter, r *http.Request, user store.User) {
	now := h.settings.Get()
	site := "https://github.com/agentoranger/belvedere"
	if now.Address != nil {
		site = now.Address.String()
	}
	file, err := h.m365.TeamsApp(application(), now.Organization, site)
	if errors.Is(err, m365.ErrNotSetUp) {
		h.say(w, r, user, http.StatusNotFound, "No Teams App", message{Text: "The application (client) ID is not configured. It is required to generate the Teams app.", Link: "/admin/m365", LinkText: "Back to Microsoft 365"})
		return
	}
	if err != nil {
		h.fail(w, r, user, err)
		return
	}
	web.Note(r.Context(), slog.String("m365", "teams app"))
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="belvedere-teams.zip"`)
	_, _ = w.Write(file)
}

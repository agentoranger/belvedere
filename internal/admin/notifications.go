package admin

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"

	"github.com/agentoranger/belvedere/internal/email"
	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/web"
)

// notificationsPage is the Notifications page, which configures how this
// installation sends messages. It never contains the SMTP account's
// password.
type notificationsPage struct {
	email.Settings
	// Port is the port as entered, or empty when it is the default port
	// for the connection security.
	Port        string
	HasPassword bool
	// Registered is true while a Microsoft 365 registration exists that
	// messages can be sent through.
	Registered bool
	// Authorities are the stored CA certificates against which the SMTP
	// server's certificate is checked.
	Authorities []trusted
	// Untrusted is the reason why the CA certificates cannot be used, as
	// when one has expired, and empty otherwise.
	Untrusted string
	// To is the address the test email was last sent to. Ready reports
	// whether one can be sent, that is, whether email is enabled in the
	// saved settings.
	To    string
	Ready bool
	// HasTeams is true while the registration and its cloud's Teams are
	// available for notifications, and InTeams while notifications are
	// sent in Teams. Missed is the number of people for whom Teams
	// rejected a notification in the last week.
	HasTeams, InTeams bool
	Missed            int
	// Unread is why the stored settings did not load at startup, while
	// that stands. Email is then off, and its alert is raised for nothing
	// else, until this page is saved.
	Unread string
}

func (h *Handler) notificationsData(ctx context.Context, settings email.Settings) notificationsPage {
	_, _, registered := h.m365.Registration()
	page := notificationsPage{Settings: settings, HasPassword: h.mail.HasPassword(), Registered: registered, Ready: h.mail.On(),
		HasTeams: h.m365.HasTeams(), InTeams: h.teams()}
	if page.InTeams {
		page.Missed = h.missed(ctx)
	}
	if fault := h.mail.Fault(); fault != nil && !page.Ready && h.alerts.Raised(web.MailFailed) {
		page.Unread = strings.TrimSuffix(fault.Error(), ".")
	}
	page.Authorities, page.Untrusted = h.authorities(settings.CA)
	page.Port = shownPort(settings.Port, email.Usual(settings.Security))
	return page
}

func (h *Handler) notificationsPage(w http.ResponseWriter, r *http.Request, user store.User) {
	h.render(w, r, "notifications", user, h.notificationsData(r.Context(), h.mail.Settings()))
}

// saveNotifications saves the delivery settings. It sends nothing: the
// test email is how to verify that the settings work.
func (h *Handler) saveNotifications(w http.ResponseWriter, r *http.Request, user store.User) {
	settings := email.Settings{
		Way: formValue(r, "way"), From: formValue(r, "from"), Host: formValue(r, "smtp_host"), Security: formValue(r, "smtp_security"),
		CA: formValue(r, "smtp_ca"), User: formValue(r, "smtp_user"), Alerts: formValue(r, "alerts"), Teams: formValue(r, "teams") != "",
	}
	settings.Port = port(r, "smtp_port")
	web.Note(r.Context(), slog.String("notifications", "save"), slog.String("email", settings.Way), slog.Bool("teams", settings.Teams),
		slog.Bool("plain_smtp", settings.Way == email.SMTP && settings.Security == email.Plain))
	err := h.mail.Save(settings, r.PostFormValue("smtp_password"))
	if problem, ok := wordsOf[email.Problem](err); ok {
		h.reject(w, r, "notifications", user, h.notificationsData(r.Context(), settings), problem)
		return
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	changed(r, "notifications")
	// Wake the notifier, which starts from the record's current position.
	h.told()
	done := "Successfully saved the settings."
	if h.mail.On() {
		done += " Send a test email to verify delivery."
	}
	h.reply(w, r, http.StatusOK, "notifications", user, h.notificationsData(r.Context(), h.mail.Settings()), done)
}

// testNotifications sends the test email to the entered address, using
// the saved delivery method, and reports the result. The log records the
// result and never the address.
func (h *Handler) testNotifications(w http.ResponseWriter, r *http.Request, user store.User) {
	bePatient(w)
	page := h.notificationsData(r.Context(), h.mail.Settings())
	page.To = strings.TrimSpace(r.PostFormValue("to"))
	web.Note(r.Context(), slog.String("notifications", "test message"))
	err := h.mail.Send(r.Context(), page.To, email.Test())
	if err != nil {
		web.Note(r.Context(), slog.String("mail_error", err.Error()))
	}
	failed, isFailure := errors.AsType[*email.Failure](err)
	switch {
	case err == nil:
		// Delivery has just worked, so the alert is cleared for at least
		// the next minute.
		h.alerts.Set(web.MailFailed, false)
		h.reply(w, r, http.StatusOK, "notifications", user, page, "Successfully sent a test email to "+page.To+". If it does not arrive, check the junk email folder.")
	case errors.Is(err, email.ErrOff):
		h.reject(w, r, "notifications", user, page, "Email is disabled. Select a delivery method and save.")
	case isFailure && failed.Recipient:
		h.reply(w, r, http.StatusBadRequest, "notifications", user, page, "Failed to send the test email: "+failed.Words)
	case isFailure:
		h.reply(w, r, http.StatusBadGateway, "notifications", user, page, "Failed to send the test email: "+failed.Words)
	default:
		h.fail(w, r, err)
	}
}

// inTeams returns the identifier by which Teams knows a signed-in user:
// their object ID in Entra ID, else the user principal name a directory
// returned for them, else a sign-in name that has the form of a user
// principal name. A local account has none.
func inTeams(user store.User) string {
	for _, id := range user.Identities {
		if id.Source == store.SourceOIDC {
			return id.Subject
		}
	}
	for _, id := range user.Identities {
		if id.UPN != "" {
			return id.UPN
		}
	}
	for _, id := range user.Identities {
		if strings.Contains(id.SignIn, "@") {
			return id.SignIn
		}
	}
	return ""
}

// testTeams sends a test notification to the requesting user in Teams and
// reports the result. It tests the registration's Teams app: whether it is
// uploaded, installed for this user, and allowed.
func (h *Handler) testTeams(w http.ResponseWriter, r *http.Request, user store.User) {
	bePatient(w)
	page := h.notificationsData(r.Context(), h.mail.Settings())
	web.Note(r.Context(), slog.String("notifications", "test notification"))
	person := inTeams(user)
	switch {
	case !h.teams():
		h.reject(w, r, "notifications", user, page, "Teams notifications are disabled or not configured. Enable them and save.")
		return
	case person == "":
		h.reject(w, r, "notifications", user, page,
			"This account has no Entra ID or Active Directory identity and cannot receive Teams notifications. Sign in with a directory account to send a test notification.")
		return
	}
	organization := h.settings.Get().Headline()
	err := h.m365.Notify(r.Context(), person, m365.Activity{
		Kind: m365.TeamsTest, Values: map[string]string{"organization": organization}, Topic: organization,
		Preview: "This is a test notification from " + application() + ". Guest notifications appear here.",
	})
	if err != nil {
		web.Note(r.Context(), slog.String("teams_error", err.Error()))
	}
	refused, isRefused := errors.AsType[*m365.Refused](err)
	switch {
	case err == nil:
		h.alerts.Set(web.TeamsFailed, false)
		h.reply(w, r, http.StatusOK, "notifications", user, page, "Successfully sent a test notification. Check Activity in Teams.")
	case isRefused && refused.Status == http.StatusForbidden:
		h.reply(w, r, http.StatusBadRequest, "notifications", user, page,
			"Failed to send the test notification: the Teams app is not installed for this account. An app setup policy can take several hours to apply.")
	case isRefused && refused.Status == http.StatusNotFound:
		h.reply(w, r, http.StatusBadRequest, "notifications", user, page, "Failed to send the test notification: this account was not found in Teams.")
	case isRefused:
		h.reply(w, r, http.StatusBadGateway, "notifications", user, page, "Failed to send the test notification: Microsoft Graph returned "+refused.Code+".")
	case errors.Is(err, m365.ErrUnavailable):
		h.reply(w, r, http.StatusBadGateway, "notifications", user, page, "Failed to send the test notification: Microsoft did not respond.")
	default:
		h.fail(w, r, err)
	}
}

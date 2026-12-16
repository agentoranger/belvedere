package admin

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/agentoranger/belvedere/internal/email"
	"github.com/agentoranger/belvedere/internal/m365"
	"github.com/agentoranger/belvedere/internal/store"
	"github.com/agentoranger/belvedere/internal/web"
)

// notificationsPage is the page of how this installation's messages leave.
// It never holds the SMTP account's password.
type notificationsPage struct {
	email.Settings
	// Port is the port as it was typed, and empty where it is the usual one
	// of the connection.
	Port        string
	HasPassword bool
	// Registered is true while there is a registration with Microsoft 365
	// for a message to go through.
	Registered bool
	// Authorities are the certificates the SMTP server's own is checked
	// against, as they are stored.
	Authorities []trusted
	// To is the address the test message was last sent to, and Ready whether
	// one can be sent: email is on, as stored.
	To    string
	Ready bool
	// HasTeams is true while the registration and its cloud's Teams are
	// there to tell people through, and InTeams while people are told there.
	// Missed is for how many people Teams refused a notification within the
	// last week.
	HasTeams, InTeams bool
	Missed            int
}

func (h *Handler) notificationsData(ctx context.Context, settings email.Settings) notificationsPage {
	_, _, registered := h.m365.Registration()
	page := notificationsPage{Settings: settings, HasPassword: h.mail.HasPassword(), Registered: registered, Ready: h.mail.On(),
		HasTeams: h.m365.HasTeams(), InTeams: h.teams()}
	if page.InTeams {
		page.Missed = h.missed(ctx)
	}
	page.Authorities = h.authorities(settings.CA)
	if settings.Port != 0 && settings.Port != email.Usual(settings.Security) {
		page.Port = strconv.Itoa(settings.Port)
	}
	return page
}

func (h *Handler) notificationsPage(w http.ResponseWriter, r *http.Request, user store.User) {
	h.render(w, r, "notifications", user, h.notificationsData(r.Context(), h.mail.Settings()))
}

// saveNotifications stores how messages leave. Nothing is sent: whether the
// settings lead anywhere is what the test message is for.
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
		web.Note(r.Context(), slog.String("refused", problem))
		h.reply(w, r, http.StatusBadRequest, "notifications", user, h.notificationsData(r.Context(), settings), problem)
		return
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	changed(r, "notifications")
	// Whoever tells people starts where the record is now.
	h.told()
	done := "Settings saved."
	if h.mail.On() {
		done += " Send a test email to verify delivery."
	}
	h.reply(w, r, http.StatusOK, "notifications", user, h.notificationsData(r.Context(), h.mail.Settings()), done)
}

// testNotifications sends the test message to the address typed, the way
// that is stored, and says what came of it. The log gets the outcome and
// never the address.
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
		// What was just seen to work is not called failing for another minute.
		h.alerts.Set(web.MailFailed, false)
		h.reply(w, r, http.StatusOK, "notifications", user, page, "Test email sent to "+page.To+". If it does not arrive, check the junk email folder.")
	case errors.Is(err, email.ErrOff):
		h.reply(w, r, http.StatusBadRequest, "notifications", user, page, "Email is disabled. Select a delivery method and save.")
	case isFailure && failed.Recipient:
		h.reply(w, r, http.StatusBadRequest, "notifications", user, page, failed.Words)
	case isFailure:
		h.reply(w, r, http.StatusBadGateway, "notifications", user, page, failed.Words)
	default:
		h.fail(w, r, err)
	}
}

// inTeams returns the name Teams knows a signed-in person by: their object
// ID in Entra ID, else the user principal name a directory said of them,
// else a name they sign in with that is one. A local account has none.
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

// testTeams sends a test notification to the Teams of whoever asks, and
// says what came of it. It is the trial of the registration's app: whether
// it is uploaded, installed for this person, and let through.
func (h *Handler) testTeams(w http.ResponseWriter, r *http.Request, user store.User) {
	bePatient(w)
	page := h.notificationsData(r.Context(), h.mail.Settings())
	web.Note(r.Context(), slog.String("notifications", "test notification"))
	person := inTeams(user)
	switch {
	case !h.teams():
		h.reply(w, r, http.StatusBadRequest, "notifications", user, page, "Teams notifications are disabled or not configured. Enable them and save.")
		return
	case person == "":
		h.reply(w, r, http.StatusBadRequest, "notifications", user, page,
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
		h.reply(w, r, http.StatusOK, "notifications", user, page, "Test notification sent. Check Activity in Teams.")
	case isRefused && refused.Status == http.StatusForbidden:
		h.reply(w, r, http.StatusBadRequest, "notifications", user, page,
			"Teams rejected the notification. The Teams app is not installed for this account. An app setup policy can take several hours to apply.")
	case isRefused && refused.Status == http.StatusNotFound:
		h.reply(w, r, http.StatusBadRequest, "notifications", user, page, "Teams rejected the notification. This account was not found in Teams.")
	case isRefused:
		h.reply(w, r, http.StatusBadGateway, "notifications", user, page, "Microsoft Graph rejected the notification ("+refused.Code+").")
	case errors.Is(err, m365.ErrUnavailable):
		h.reply(w, r, http.StatusBadGateway, "notifications", user, page, "Microsoft did not respond. The test notification was not sent.")
	default:
		h.fail(w, r, err)
	}
}

package admin

import (
	"cmp"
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

// notificationsPage is the Notifications page. It never holds the SMTP
// account's password.
type notificationsPage struct {
	email.Settings
	// Port is empty when it is the default for the connection security.
	Port        string
	HasPassword bool
	Registered  bool
	// trust is for the SMTP server's certificate.
	trust
	// To is where the test email was last sent. Ready means email is
	// enabled in the saved settings. Refused lists the addresses to which the
	// mail server refused emails in the last week, separated by commas.
	To      string
	Ready   bool
	Refused string
	// HasTeams means the registration's cloud offers Teams; InTeams means
	// notifications are sent there. Missed counts the people for whom
	// Teams rejected a notification in the last week.
	HasTeams, InTeams bool
	Missed            int
	// Unread is why the stored settings did not load at startup, until
	// this page is saved. Email is off meanwhile, which explains its alert.
	Unread string
}

func (h *Handler) notificationsData(ctx context.Context, settings email.Settings) notificationsPage {
	_, _, registered := h.m365.Registration()
	page := notificationsPage{Settings: settings, HasPassword: h.mail.HasPassword(), Registered: registered, Ready: h.mail.On(),
		HasTeams: h.m365.HasTeams(), InTeams: h.teams(), trust: h.authorities(settings.CA), Refused: h.refusedMail(ctx)}
	if page.InTeams {
		page.Missed = len(h.missed(ctx, store.ByTeams))
	}
	page.Unread = unloaded(h.mail.Fault())
	page.Port = shownPort(settings.Port, email.Usual(settings.Security))
	return page
}

func (h *Handler) refusedMail(ctx context.Context) string {
	return strings.Join(h.missed(ctx, store.ByMail), ", ")
}

func (h *Handler) notificationsPage(w http.ResponseWriter, r *http.Request, user store.User) {
	h.render(w, r, user, h.notificationsData(r.Context(), h.mail.Settings()))
}

// saveNotifications saves the delivery settings and sends nothing; the test
// email verifies them.
func (h *Handler) saveNotifications(w http.ResponseWriter, r *http.Request, user store.User) {
	settings := email.Settings{
		Way: formValue(r, "way"), From: formValue(r, "from"), Host: formValue(r, "smtp_host"), Security: formValue(r, "smtp_security"),
		CA: formValue(r, "smtp_ca"), User: formValue(r, "smtp_user"), Alerts: formValue(r, "alerts"), Teams: ticked(r, "teams"),
	}
	settings.Port = port(r, "smtp_port")
	web.Note(r.Context(), slog.String("notifications", "save"), slog.String("email", settings.Way), slog.Bool("teams", settings.Teams),
		slog.Bool("plain_smtp", settings.Way == email.SMTP && settings.Security == email.Plain))
	err := h.mail.Save(settings, r.PostFormValue("smtp_password"))
	if h.unsaved(w, r, user, err, func() content { return h.notificationsData(r.Context(), settings) }) {
		return
	}
	changed(r, "notifications")
	// Wake the notifier, which starts from the record's current position.
	h.told(context.WithoutCancel(r.Context()))
	done := "Successfully saved the settings."
	if h.mail.On() {
		done += " Send a test email to verify delivery."
	}
	h.reply(w, r, user, http.StatusOK, h.notificationsData(r.Context(), h.mail.Settings()), done)
}

// testNotifications sends the test email by the saved method. The log
// records the result, never the address.
func (h *Handler) testNotifications(w http.ResponseWriter, r *http.Request, user store.User) {
	bePatient(w, r)
	page := h.notificationsData(r.Context(), h.mail.Settings())
	page.To = formValue(r, "to")
	web.Note(r.Context(), slog.String("notifications", "test message"))
	err := h.mail.Send(r.Context(), page.To, email.Test())
	if err != nil {
		web.Note(r.Context(), slog.String("mail_error", err.Error()))
	}
	failed, isFailure := errors.AsType[*email.Failure](err)
	switch {
	case err == nil:
		// Delivery just worked, so clear the alert until the next check.
		h.alerts.Set(web.MailFailed, false)
		h.reached(context.WithoutCancel(r.Context()), store.ByMail, page.To)
		page.Refused = h.refusedMail(r.Context())
		h.reply(w, r, user, http.StatusOK, page, "Successfully sent a test email to "+page.To+". If it does not arrive, check the junk email folder.")
	case errors.Is(err, email.ErrOff):
		h.reject(w, r, user, page, "Failed to send the test email: email is disabled. Select a delivery method and save.")
	case isFailure && failed.Unconfirmed:
		// Not a failure: the server may have delivered it.
		h.reply(w, r, user, http.StatusGatewayTimeout, page,
			"The test email was sent to "+page.To+", but the mail server did not confirm it. Check whether it arrives.")
	case isFailure && failed.Recipient:
		h.reply(w, r, user, http.StatusBadRequest, page, "Failed to send the test email: "+failed.Words)
	case isFailure:
		h.reply(w, r, user, http.StatusBadGateway, page, "Failed to send the test email: "+failed.Words)
	default:
		h.fail(w, r, user, err)
	}
}

// inTeams returns the identifier by which Teams knows a user, as the notifier
// chooses it for one of a site's people: the Entra ID object ID, else the UPN
// from Active Directory. A local account has none.
func inTeams(user store.User) string {
	upn := ""
	for _, id := range user.Identities {
		if id.Source == store.SourceOIDC {
			return id.Subject
		}
		upn = cmp.Or(upn, id.UPN)
	}
	return upn
}

// testTeams sends the requesting user a test notification, which tests
// that the Teams app is uploaded, installed for this user, and allowed.
func (h *Handler) testTeams(w http.ResponseWriter, r *http.Request, user store.User) {
	bePatient(w, r)
	page := h.notificationsData(r.Context(), h.mail.Settings())
	web.Note(r.Context(), slog.String("notifications", "test notification"))
	person := inTeams(user)
	switch {
	case !h.teams():
		h.reject(w, r, user, page, "Failed to send the test notification: Teams notifications are disabled or not configured. Enable them and save.")
		return
	case person == "":
		h.reject(w, r, user, page,
			"Failed to send the test notification: this account has no Entra ID identity or user principal name. Sign in with an account that has one.")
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
	_, unconfirmed := errors.AsType[*m365.Unconfirmed](err)
	switch {
	case unconfirmed:
		h.reply(w, r, user, http.StatusGatewayTimeout, page, "The test notification was sent, but Microsoft did not confirm it. Check Activity in Teams.")
	case err == nil:
		h.alerts.Set(web.TeamsFailed, false)
		h.reached(context.WithoutCancel(r.Context()), store.ByTeams, person)
		// Read again, for the number of people Teams rejects.
		h.reply(w, r, user, http.StatusOK, h.notificationsData(r.Context(), h.mail.Settings()), "Successfully sent a test notification. Check Activity in Teams.")
	case isRefused && refused.Registration:
		// Before the statuses: these refusals are not about the account.
		h.reply(w, r, user, http.StatusBadGateway, page, "Failed to send the test notification: Microsoft rejected the app registration. See the Microsoft 365 page.")
	case isRefused && refused.Status == http.StatusForbidden:
		h.reply(w, r, user, http.StatusBadRequest, page,
			"Failed to send the test notification: the Teams app is not installed for this account. An app setup policy can take several hours to apply.")
	case isRefused && refused.Status == http.StatusNotFound:
		h.reply(w, r, user, http.StatusBadRequest, page, "Failed to send the test notification: this account was not found in Teams.")
	case isRefused:
		h.reply(w, r, user, http.StatusBadGateway, page, "Failed to send the test notification: Microsoft Graph returned "+refused.Code+".")
	case errors.Is(err, m365.ErrUnavailable):
		h.reply(w, r, user, http.StatusBadGateway, page, "Failed to send the test notification: "+m365.Unanswered(err))
	default:
		h.fail(w, r, user, err)
	}
}

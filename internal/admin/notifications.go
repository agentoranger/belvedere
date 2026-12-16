package admin

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/agentoranger/belvedere/internal/certs"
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

func (h *Handler) notificationsData(settings email.Settings) notificationsPage {
	_, _, registered := h.m365.Registration()
	page := notificationsPage{Settings: settings, HasPassword: h.mail.HasPassword(), Registered: registered, Ready: h.mail.On(),
		HasTeams: h.m365.HasTeams(), InTeams: h.teams()}
	if page.InTeams {
		page.Missed = h.missed(context.Background())
	}
	if _, list, err := certs.Authorities([]byte(settings.CA), h.now()); err == nil {
		for _, authority := range list {
			info := certs.Describe(authority, nil)
			page.Authorities = append(page.Authorities, trusted{Subject: info.Subject, Until: info.Until.In(h.settings.Get().Zone()).Format(dateLayout)})
		}
	}
	if settings.Port != 0 && settings.Port != email.Usual(settings.Security) {
		page.Port = strconv.Itoa(settings.Port)
	}
	return page
}

func (h *Handler) notificationsPage(w http.ResponseWriter, r *http.Request, user store.User) {
	h.render(w, r, "notifications", user, h.notificationsData(h.mail.Settings()))
}

// saveNotifications stores how messages leave. Nothing is sent: whether the
// settings lead anywhere is what the test message is for.
func (h *Handler) saveNotifications(w http.ResponseWriter, r *http.Request, user store.User) {
	field := func(name string) string { return strings.TrimSpace(r.PostFormValue(name)) }
	settings := email.Settings{
		Way: field("way"), From: field("from"), Host: field("smtp_host"), Security: field("smtp_security"),
		CA: field("smtp_ca"), User: field("smtp_user"), Alerts: field("alerts"), Teams: field("teams") != "",
	}
	// No port is the usual one of the connection; one that is no number is
	// refused as out of range.
	if port := field("smtp_port"); port != "" {
		if settings.Port, _ = strconv.Atoi(port); settings.Port == 0 {
			settings.Port = -1
		}
	}
	web.Note(r.Context(), slog.String("notifications", "save"), slog.String("email", settings.Way), slog.Bool("teams", settings.Teams),
		slog.Bool("plain_smtp", settings.Way == email.SMTP && settings.Security == email.Plain))
	err := h.mail.Save(settings, r.PostFormValue("smtp_password"))
	if problem, ok := wordsOf[email.Problem](err); ok {
		web.Note(r.Context(), slog.String("refused", problem))
		h.reply(w, r, http.StatusBadRequest, "notifications", user, h.notificationsData(settings), problem)
		return
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	// Whoever tells people starts where the record is now.
	h.told()
	done := "Settings saved."
	if h.mail.On() {
		done += " Send a test message to see that email leaves."
	}
	h.reply(w, r, http.StatusOK, "notifications", user, h.notificationsData(h.mail.Settings()), done)
}

// testNotifications sends the test message to the address typed, the way
// that is stored, and says what came of it. The log gets the outcome and
// never the address.
func (h *Handler) testNotifications(w http.ResponseWriter, r *http.Request, user store.User) {
	bePatient(w)
	page := h.notificationsData(h.mail.Settings())
	page.To = strings.TrimSpace(r.PostFormValue("to"))
	web.Note(r.Context(), slog.String("notifications", "test message"))
	err := h.mail.Send(r.Context(), page.To, email.Test())
	if err != nil {
		web.Note(r.Context(), slog.String("mail_error", err.Error()))
	}
	failed, isFailure := errors.AsType[*email.Failure](err)
	switch {
	case err == nil:
		h.reply(w, r, http.StatusOK, "notifications", user, page, "The test message was sent to "+page.To+". If it does not arrive, look among the junk mail.")
	case errors.Is(err, email.ErrOff):
		h.reply(w, r, http.StatusBadRequest, "notifications", user, page, "Email is off. Choose how it is sent, and save.")
	case isFailure && failed.Recipient:
		h.reply(w, r, http.StatusBadRequest, "notifications", user, page, failed.Words)
	case isFailure:
		h.reply(w, r, http.StatusBadGateway, "notifications", user, page, failed.Words)
	default:
		h.fail(w, r, err)
	}
}

// inTeams returns the name Teams knows a signed-in person by: their object
// ID in Entra ID, else a name they sign in with that is a user principal
// name. A local account has neither.
func inTeams(user store.User) string {
	for _, id := range user.Identities {
		if id.Source == store.SourceOIDC {
			return id.Subject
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
	page := h.notificationsData(h.mail.Settings())
	web.Note(r.Context(), slog.String("notifications", "test notification"))
	person := inTeams(user)
	switch {
	case !h.teams():
		h.reply(w, r, http.StatusBadRequest, "notifications", user, page, "Nobody is told in Teams. Turn it on, and save.")
		return
	case person == "":
		h.reply(w, r, http.StatusBadRequest, "notifications", user, page,
			"This account is not one Teams knows: it has no name in Entra ID or Active Directory. Sign in with an account of a directory to send yourself a test notification.")
		return
	}
	organization := h.settings.Get().Headline()
	err := h.m365.Notify(r.Context(), person, m365.Activity{
		Kind: m365.TeamsTest, Values: map[string]string{"organization": organization}, Topic: organization,
		Preview: "If you can read this, " + application() + " can tell you of your guests here.",
	})
	// Of a refusal the log gets Microsoft's number and word, and never what
	// it wrote beside them, which may name the person.
	refused, isRefused := errors.AsType[*m365.Refused](err)
	switch {
	case isRefused:
		web.Note(r.Context(), slog.String("teams_error", strconv.Itoa(refused.Status)+" "+refused.Code))
	case err != nil:
		web.Note(r.Context(), slog.String("teams_error", err.Error()))
	}
	switch {
	case err == nil:
		h.reply(w, r, http.StatusOK, "notifications", user, page, "The test notification was sent to your Teams. Look under Activity.")
	case isRefused && refused.Status == http.StatusForbidden:
		h.reply(w, r, http.StatusBadRequest, "notifications", user, page,
			"Teams refused the notification for you. The app of the Microsoft 365 page is not installed for you, or not yet: a setup policy can take some hours to reach a person.")
	case isRefused && refused.Status == http.StatusNotFound:
		h.reply(w, r, http.StatusBadRequest, "notifications", user, page, "Teams does not know your account.")
	case isRefused:
		h.reply(w, r, http.StatusBadGateway, "notifications", user, page, "Microsoft refused the notification ("+refused.Code+").")
	case errors.Is(err, m365.ErrUnavailable):
		h.reply(w, r, http.StatusBadGateway, "notifications", user, page, "Microsoft did not answer. Nothing was sent.")
	default:
		h.fail(w, r, err)
	}
}

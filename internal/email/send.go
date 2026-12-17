package email

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/smtp"
	"net/textproto"
	"strconv"
	"strings"
	"time"

	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/m365"
)

// patience is the timeout for sending one message by SMTP, from opening
// the connection to the server's final reply.
const patience = 30 * time.Second

// viaGraph submits a message to Exchange Online, to be sent as the mailbox
// in the From address.
func (s *Service) viaGraph(ctx context.Context, settings Settings, message []byte) error {
	err := s.m365.SendMail(ctx, settings.From, message)
	if err == nil {
		return nil
	}
	refused, isRefused := errors.AsType[*m365.Refused](err)
	switch {
	case errors.Is(err, m365.ErrNotSetUp):
		return &Failure{Words: "The Microsoft 365 app registration is not configured.", cause: err}
	case isRefused && refused.Status == http.StatusForbidden:
		return &Failure{cause: err, Words: "Microsoft Graph denied sending as " + settings.From + ". The app registration requires the Exchange Online application role Application Mail.Send for this mailbox. A new role assignment can take up to two hours to apply."}
	case isRefused && refused.Status == http.StatusNotFound:
		return &Failure{cause: err, Words: "Mailbox " + settings.From + " was not found in the tenant."}
	case isRefused && (refused.Status == http.StatusBadRequest || refused.Status == http.StatusRequestEntityTooLarge || refused.Status == http.StatusUnprocessableEntity):
		// The message or its recipient was rejected: the next message may
		// be accepted.
		return &Failure{Recipient: true, code: refused.Status, cause: err, Words: "Microsoft Graph rejected the message (" + refused.Code + ")."}
	case isRefused:
		return &Failure{cause: err, Words: "Microsoft Graph failed to send the message (" + refused.Code + ")."}
	}
	return &Failure{Words: "Microsoft did not respond.", cause: err}
}

// answered builds the Failure for a failed step of the SMTP session. If
// the server sent a reply line, the page text ends with that line, and the
// log gets only the reply code.
func answered(words string, err error) *Failure {
	failure := &Failure{cause: err, Words: words}
	if line, ok := errors.AsType[*textproto.Error](err); ok {
		failure.code, failure.plain = line.Code, words
		failure.Words += " Server response: " + strconv.Itoa(line.Code) + " " + strings.TrimSpace(line.Msg)
	}
	return failure
}

// refusal classifies a server's rejection of a recipient or a message. A
// permanent (5xx) rejection applies to this message only, and the next one
// is tried, unless the enhanced status code is 5.7.x (a sender or policy
// problem): a relay that does not relay for this installation accepts no
// message at all.
func refusal(words, otherwise string, err error) *Failure {
	line, ok := errors.AsType[*textproto.Error](err)
	if ok && line.Code >= 500 && !strings.HasPrefix(strings.TrimSpace(line.Msg), "5.7.") {
		failure := answered(words, err)
		failure.Recipient = true
		return failure
	}
	return answered(otherwise, err)
}

// viaSMTP submits a message to the SMTP server.
func (s *Service) viaSMTP(ctx context.Context, settings Settings, to string, message []byte) error {
	var secure *tls.Config
	if settings.Security != Plain {
		var err error
		if secure, err = certs.ClientTLS(settings.Host, settings.CA, s.now()); err != nil {
			// A saved CA certificate was valid when it was saved. The
			// usual fault is that it has expired since, and the reason
			// says so in words for a page.
			if problem, ok := errors.AsType[certs.Problem](err); ok {
				return &Failure{Words: "The saved CA certificate is invalid. " + string(problem)}
			}
			return &Failure{Words: "The saved CA certificate is invalid. Save the Notifications page again.", cause: err}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, patience)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(settings.Host, strconv.Itoa(settings.Port)))
	if err != nil {
		return &Failure{Words: "The SMTP server did not respond.", cause: err}
	}
	defer conn.Close()
	// A service shutdown ends the session immediately by closing the dialed
	// connection, whatever TLS layer is later added over it.
	dialed := conn
	defer context.AfterFunc(ctx, func() { dialed.Close() })()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	// untrusted builds the Failure for a failed TLS handshake.
	untrusted := func(err error) *Failure {
		if _, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
			return &Failure{cause: err, Words: "The SMTP server's certificate was rejected. It must match the hostname and be issued by the configured CA certificate or, if none is configured, by a CA the system trusts."}
		}
		return &Failure{cause: err, Words: "The SMTP server returned an unexpected response for this encryption setting."}
	}
	if settings.Security == TLS {
		wrapped := tls.Client(conn, secure)
		if err := wrapped.HandshakeContext(ctx); err != nil {
			return untrusted(err)
		}
		conn = wrapped
	}
	client, err := smtp.NewClient(conn, settings.Host)
	if err != nil {
		return &Failure{cause: err, Words: "The SMTP server returned an unexpected response for this encryption setting."}
	}
	defer client.Close()
	// The EHLO name is the domain of the From address.
	if err := client.Hello(settings.From[strings.LastIndexByte(settings.From, '@')+1:]); err != nil {
		return answered("The SMTP server rejected the greeting.", err)
	}
	if settings.Security == StartTLS {
		// If the server does not offer STARTTLS, nothing more is sent: a
		// message configured for encryption is never sent without it.
		if offered, _ := client.Extension("STARTTLS"); !offered {
			return &Failure{Words: "The SMTP server does not support STARTTLS."}
		}
		if err := client.StartTLS(secure); err != nil {
			return untrusted(err)
		}
	}
	if settings.User != "" {
		if err := client.Auth(smtp.PlainAuth("", settings.User, s.secret(), settings.Host)); err != nil {
			return answered("The SMTP server rejected the credentials.", err)
		}
	}
	if err := client.Mail(settings.From); err != nil {
		return answered("The SMTP server rejected the sender.", err)
	}
	if err := client.Rcpt(to); err != nil {
		return refusal("The SMTP server rejected the recipient.", "The SMTP server did not accept the recipient.", err)
	}
	body, err := client.Data()
	if err != nil {
		return refusal("The SMTP server rejected the message.", "The SMTP server did not accept the message.", err)
	}
	if _, err := body.Write(message); err != nil {
		return &Failure{cause: err, Words: "The connection to the SMTP server closed before the message was sent."}
	}
	if err := body.Close(); err != nil {
		return refusal("The SMTP server rejected the message.", "The SMTP server did not accept the message.", err)
	}
	// The server has accepted the message, so the result of QUIT does not
	// matter.
	_ = client.Quit()
	return nil
}

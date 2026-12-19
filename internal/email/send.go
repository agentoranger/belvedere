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
	"github.com/agentoranger/belvedere/internal/pace"
	"github.com/agentoranger/belvedere/internal/web"
)

// maxReplies is the most that one session reads from the SMTP server, the
// TLS handshake included. A session's replies are a few hundred bytes and
// a certificate chain a few thousand. Nothing else limits a reply: without
// this, a line that never ends is kept in memory until the session times
// out.
const maxReplies = 64 << 10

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
		return &Failure{Words: "the " + m365.Unregistered, cause: err}
	case isRefused && refused.Status == http.StatusForbidden:
		return &Failure{cause: err, Words: "Microsoft Graph denied sending as " + settings.From + ". The app registration requires the Exchange Online application role Application Mail.Send for this mailbox. A new role assignment can take up to two hours to apply."}
	case isRefused && refused.Status == http.StatusNotFound:
		return &Failure{cause: err, Words: "mailbox " + settings.From + " was not found in the tenant."}
	case isRefused && (refused.Status == http.StatusBadRequest || refused.Status == http.StatusRequestEntityTooLarge || refused.Status == http.StatusUnprocessableEntity):
		// The message or its recipient was rejected: the next message may
		// be accepted.
		return &Failure{Recipient: true, code: refused.Status, cause: err, Words: "Microsoft Graph rejected the message (" + refused.Code + ")."}
	case isRefused:
		return &Failure{cause: err, Words: "Microsoft Graph returned " + refused.Code + "."}
	}
	return &Failure{Words: "Microsoft did not respond.", cause: err}
}

// answered builds the Failure for a failed step of the SMTP session. If
// the server sent a reply, the page text ends with the start of its first
// line, and the log gets only the reply code. A temporary (4xx) reply asks
// the sender to try again later without saying when, so the Failure holds
// a *pace.Wait.
func answered(words string, err error) *Failure {
	failure := &Failure{cause: err, Words: words}
	if line, ok := errors.AsType[*textproto.Error](err); ok {
		failure.code, failure.plain = line.Code, words
		failure.Words += " Server response: " + strconv.Itoa(line.Code) + " " + m365.Brief(line.Msg)
		if line.Code >= 400 && line.Code < 500 {
			failure.cause = &pace.Wait{For: pace.Unstated, Err: err}
		}
	}
	return failure
}

// refusal classifies a server's rejection of a recipient or a message. A
// permanent (5xx) rejection applies to this message only, and the next one
// is tried. The exception is an enhanced status code of 5.7.x, a sender or
// policy problem: a relay that does not relay for this installation
// accepts no message at all.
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
			if problem, ok := errors.AsType[web.Problem](err); ok {
				return &Failure{Words: "the stored CA certificate is invalid. " + string(problem)}
			}
			return &Failure{Words: "the stored CA certificate is invalid. Save the Notifications page again.", cause: err}
		}
	}
	// A message has as long as a follower's delivery, also when it is the
	// test message of the page, which no follower sends.
	ctx, cancel := context.WithTimeout(ctx, pace.Deadline)
	defer cancel()
	dialed, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(settings.Host, strconv.Itoa(settings.Port)))
	if err != nil {
		return &Failure{Words: "the SMTP server did not respond.", cause: err}
	}
	defer dialed.Close()
	// A service shutdown ends the session immediately by closing the dialed
	// connection, whatever TLS layer is later added over it.
	defer context.AfterFunc(ctx, func() { dialed.Close() })()
	// The context always has a deadline: at the latest the one set above,
	// or the caller's if that is sooner. The connection's deadline holds the
	// TLS handshakes and every command to it, as no reply is read otherwise.
	deadline, _ := ctx.Deadline()
	_ = dialed.SetDeadline(deadline)
	// The limit is set on the dialed connection for the same reason: it
	// then counts what a TLS layer reads as well.
	conn := &certs.Metered{Conn: dialed, Left: maxReplies}
	if err := s.session(ctx, conn, secure, settings, to, message); err != nil {
		// Whichever step was reading when the limit or the deadline was
		// reached, this is why it failed.
		switch {
		case conn.Over:
			return &Failure{Words: "the SMTP server sent more than 64 KB in one session."}
		case !time.Now().Before(deadline):
			return &Failure{Words: "the SMTP server did not answer in time.", cause: err}
		}
		return err
	}
	return nil
}

// session sends one message over a connection to the SMTP server. secure
// is the TLS configuration, which a session without encryption does not
// use. An error it returns is a *Failure.
func (s *Service) session(ctx context.Context, conn net.Conn, secure *tls.Config, settings Settings, to string, message []byte) error {
	// untrusted builds the Failure for a failed TLS handshake.
	untrusted := func(err error) *Failure {
		if certs.Untrusted(err) {
			return &Failure{cause: err, Words: "the certificate of the SMTP server was rejected. It must match the hostname and be issued by the configured CA certificate or, if none is configured, by a CA the system trusts."}
		}
		return &Failure{cause: err, Words: "the SMTP server returned an unexpected response for this encryption setting."}
	}
	if settings.Security == TLS {
		wrapped := tls.Client(conn, secure)
		if err := wrapped.HandshakeContext(ctx); err != nil {
			return untrusted(err)
		}
		conn = wrapped
	}
	client, err := smtp.NewClient(conn, settings.Host)
	if _, replied := errors.AsType[*textproto.Error](err); replied {
		// A greeting other than 220, such as 421 from a server with too
		// many connections.
		return answered("the SMTP server refused the connection.", err)
	}
	if err != nil {
		return &Failure{cause: err, Words: "the SMTP server returned an unexpected response for this encryption setting."}
	}
	defer client.Close()
	// The EHLO name is the domain of the From address.
	if err := client.Hello(settings.From[strings.LastIndexByte(settings.From, '@')+1:]); err != nil {
		return answered("the SMTP server rejected the greeting.", err)
	}
	if settings.Security == StartTLS {
		// If the server does not offer STARTTLS, nothing more is sent: a
		// message configured for encryption is never sent without it.
		if offered, _ := client.Extension("STARTTLS"); !offered {
			return &Failure{Words: "the SMTP server does not support STARTTLS."}
		}
		if err := client.StartTLS(secure); err != nil {
			return untrusted(err)
		}
	}
	if settings.User != "" {
		if err := client.Auth(smtp.PlainAuth("", settings.User, s.secret(), settings.Host)); err != nil {
			return answered("the SMTP server rejected the credentials.", err)
		}
	}
	if err := client.Mail(settings.From); err != nil {
		return answered("the SMTP server rejected the sender.", err)
	}
	if err := client.Rcpt(to); err != nil {
		return refusal("the SMTP server rejected the recipient.", "the SMTP server did not accept the recipient.", err)
	}
	body, err := client.Data()
	if err != nil {
		return refusal("the SMTP server rejected the message.", "the SMTP server did not accept the message.", err)
	}
	if _, err := body.Write(message); err != nil {
		return &Failure{cause: err, Words: "the connection to the SMTP server closed before the message was sent."}
	}
	if err := body.Close(); err != nil {
		return refusal("the SMTP server rejected the message.", "the SMTP server did not accept the message.", err)
	}
	// The server has accepted the message, so the result of QUIT does not
	// matter.
	_ = client.Quit()
	return nil
}

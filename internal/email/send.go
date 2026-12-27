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
)

// maxReplies caps what one session reads from the SMTP server, TLS handshake
// included; replies are a few hundred bytes and a chain a few thousand.
// Nothing else limits a reply line, so one that never ends would be held in
// memory until the session timed out.
const maxReplies = 64 << 10

func (s *Service) viaGraph(ctx context.Context, settings Settings, message []byte) error {
	err := s.m365.SendMail(ctx, settings.From, message)
	if err == nil {
		return nil
	}
	refused, isRefused := errors.AsType[*m365.Refused](err)
	_, unconfirmed := errors.AsType[*m365.Unconfirmed](err)
	switch {
	case unconfirmed:
		return &Failure{Unconfirmed: true, cause: err, Words: "Microsoft did not confirm the message. It may have been delivered."}
	case errors.Is(err, m365.ErrNotSetUp):
		return &Failure{Words: "the " + m365.Unregistered, cause: err}
	case isRefused && refused.Registration:
		// Before the statuses: a 400 here concerns every message, not this one.
		return &Failure{cause: err, Words: "Microsoft rejected the app registration. See the Microsoft 365 page."}
	case isRefused && refused.Status == http.StatusForbidden:
		return &Failure{cause: err, Words: "Microsoft Graph denied sending as " + settings.From + ". The app registration requires the Exchange Online application role Application Mail.Send for this mailbox. A new role assignment can take up to two hours to apply."}
	case isRefused && refused.Status == http.StatusNotFound:
		return &Failure{cause: err, Words: "mailbox " + settings.From + " was not found in the tenant."}
	case isRefused && (refused.Status == http.StatusBadRequest || refused.Status == http.StatusRequestEntityTooLarge || refused.Status == http.StatusUnprocessableEntity):
		// Only this message or recipient was rejected.
		return &Failure{Recipient: true, code: refused.Status, cause: err, Words: "Microsoft Graph rejected the message (" + refused.Code + ")."}
	case isRefused:
		return &Failure{cause: err, Words: "Microsoft Graph returned " + refused.Code + "."}
	}
	return &Failure{Words: m365.Unanswered(err), cause: err}
}

// answered builds the Failure for a failed SMTP step. A server reply adds its
// brief first line to the page text and only its code to the log. A 4xx reply
// means try later without saying when, so the Failure holds a *pace.Wait.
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

// refusal classifies a rejected recipient or message. A 5xx applies to this
// message only, except an enhanced status 5.7.x (sender or policy): a relay
// that refuses this installation accepts no message at all. A 4xx with the
// enhanced status 4.2.1 or 4.2.2 speaks of the recipient's mailbox, which is
// disabled or full; any other, and every 421, with which a server ends the
// session, asks to wait with all messages.
func refusal(words, otherwise string, err error) *Failure {
	line, ok := errors.AsType[*textproto.Error](err)
	if !ok {
		return answered(otherwise, err)
	}
	status, _, _ := strings.Cut(strings.TrimSpace(line.Msg), " ")
	later := line.Code > 421 && line.Code < 500 && (status == "4.2.1" || status == "4.2.2")
	if !later && (line.Code < 500 || strings.HasPrefix(status, "5.7.")) {
		return answered(otherwise, err)
	}
	failure := answered(words, err)
	// The wait that a 4xx asks for is this recipient's alone.
	failure.Recipient, failure.Later, failure.cause = true, later, err
	return failure
}

func (s *Service) viaSMTP(ctx context.Context, settings Settings, to string, message []byte) error {
	var secure *tls.Config
	if settings.Security != Plain {
		var err error
		if secure, err = certs.ClientTLS(settings.Host, settings.CA, s.now()); err != nil {
			// It was valid when saved, so it has usually expired since.
			return &Failure{Words: "the stored CA certificate is invalid. " + err.Error()}
		}
	}
	// The same limit as a follower's delivery, also for the page's test
	// message, which no follower sends.
	ctx, cancel := context.WithTimeout(ctx, pace.Deadline)
	defer cancel()
	dialed, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(settings.Host, strconv.Itoa(settings.Port)))
	if err != nil {
		return &Failure{Words: "the SMTP server did not respond.", cause: err}
	}
	defer dialed.Close()
	// Shutdown ends the session at once by closing the dialed connection,
	// under whatever TLS layer.
	defer context.AfterFunc(ctx, func() { dialed.Close() })()
	// The context always has a deadline. Set on the connection, it bounds
	// the TLS handshakes and every command, which net/smtp does not.
	deadline, _ := ctx.Deadline()
	_ = dialed.SetDeadline(deadline)
	// Metered under any TLS layer, so it counts the handshake too.
	conn := &certs.Metered{Conn: dialed, Left: maxReplies}
	if err := s.session(ctx, conn, secure, settings, to, message); err != nil {
		// Whatever step was reading, the limit or deadline is the cause,
		// unless the whole message was sent: then it may have been delivered.
		failed, _ := errors.AsType[*Failure](err)
		switch {
		case conn.Over:
			return &Failure{Words: "the SMTP server sent more than 64 KB in one session."}
		case failed != nil && failed.Unconfirmed:
			return err
		case !time.Now().Before(deadline):
			return &Failure{Words: "the SMTP server did not answer in time.", cause: err}
		}
		return err
	}
	return nil
}

// session sends one message over conn; secure is unused without encryption.
// Its errors are *Failure.
func (s *Service) session(ctx context.Context, conn net.Conn, secure *tls.Config, settings Settings, to string, message []byte) error {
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
		// A greeting other than 220, such as 421 for too many connections.
		return answered("the SMTP server refused the connection.", err)
	}
	if err != nil {
		return &Failure{cause: err, Words: "the SMTP server returned an unexpected response for this encryption setting."}
	}
	defer client.Close()
	if err := client.Hello(settings.From[strings.LastIndexByte(settings.From, '@')+1:]); err != nil {
		return answered("the SMTP server rejected the greeting.", err)
	}
	if settings.Security == StartTLS {
		// Never fall back to sending unencrypted.
		if offered, _ := client.Extension("STARTTLS"); !offered {
			return &Failure{Words: "the SMTP server does not support STARTTLS."}
		}
		if err := client.StartTLS(secure); err != nil {
			if _, replied := errors.AsType[*textproto.Error](err); replied {
				// A reply other than 220, such as 454 while the server
				// cannot encrypt, is the server's word and no certificate.
				return answered("the SMTP server refused STARTTLS.", err)
			}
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
		if _, replied := errors.AsType[*textproto.Error](err); !replied {
			// Close does not say that the end of the message was not sent.
			// The writer does: it keeps the error.
			if err := client.Text.W.Flush(); err != nil {
				return &Failure{cause: err, Words: "the connection to the SMTP server closed before the message was sent."}
			}
			return &Failure{Unconfirmed: true, cause: err, Words: "the SMTP server did not confirm the message. It may have been delivered."}
		}
		return refusal("the SMTP server rejected the message.", "the SMTP server did not accept the message.", err)
	}
	// The message is accepted; QUIT's result does not matter.
	_ = client.Quit()
	return nil
}

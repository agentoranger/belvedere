package email

import (
	"context"
	"crypto/tls"
	"crypto/x509"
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

// patience is how long one message may take to leave by SMTP, from the
// first byte of the connection to the server's last word.
const patience = 30 * time.Second

// viaGraph hands a message to Exchange Online, to be sent as the mailbox
// the From address names.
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
		// The message, or whom it is for: the next one may be taken.
		return &Failure{Recipient: true, code: refused.Status, cause: err, Words: "Microsoft Graph rejected the message (" + refused.Code + ")."}
	case isRefused:
		return &Failure{cause: err, Words: "Microsoft Graph failed to send the message (" + refused.Code + ")."}
	}
	return &Failure{Words: "Microsoft did not respond.", cause: err}
}

// answered is the failure of a step of the conversation. Where the server
// answered with a line of its own, the words for a page end with it, and the
// log gets its number alone.
func answered(words string, err error) *Failure {
	failure := &Failure{cause: err, Words: words}
	if line, ok := errors.AsType[*textproto.Error](err); ok {
		failure.code, failure.plain = line.Code, words
		failure.Words += " Server response: " + strconv.Itoa(line.Code) + " " + strings.TrimSpace(line.Msg)
	}
	return failure
}

// refusal sorts a server's no to a recipient or to a message. A permanent
// one is this message's alone, and the next is tried, unless the server
// says it is about who is sending: a relay that does not relay for this
// installation takes no message at all.
func refusal(words, otherwise string, err error) *Failure {
	line, ok := errors.AsType[*textproto.Error](err)
	if ok && line.Code >= 500 && !strings.HasPrefix(strings.TrimSpace(line.Msg), "5.7.") {
		failure := answered(words, err)
		failure.Recipient = true
		return failure
	}
	return answered(otherwise, err)
}

// viaSMTP hands a message to the SMTP server.
func (s *Service) viaSMTP(ctx context.Context, settings Settings, to string, message []byte) error {
	ctx, cancel := context.WithTimeout(ctx, patience)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(settings.Host, strconv.Itoa(settings.Port)))
	if err != nil {
		return &Failure{Words: "The SMTP server did not respond.", cause: err}
	}
	defer conn.Close()
	// A stop of the service ends the conversation where it stands: on the
	// connection that was dialed, whatever is laid over it further down.
	dialed := conn
	defer context.AfterFunc(ctx, func() { dialed.Close() })()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	secure := &tls.Config{ServerName: settings.Host, MinVersion: tls.VersionTLS12}
	if settings.CA != "" {
		// The pasted authority is the only one trusted, as for the directory.
		chain, err := certs.ReadChain([]byte(settings.CA))
		if err != nil {
			return &Failure{Words: "The saved CA certificate is invalid. Save the Notifications page again.", cause: err}
		}
		secure.RootCAs = x509.NewCertPool()
		for _, authority := range chain {
			secure.RootCAs.AddCert(authority)
		}
	}
	// What a handshake ends with when it does not end with a connection.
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
	// The server is greeted by the name of the address the messages are from.
	if err := client.Hello(settings.From[strings.LastIndexByte(settings.From, '@')+1:]); err != nil {
		return answered("The SMTP server rejected the greeting.", err)
	}
	if settings.Security == StartTLS {
		// A server that does not offer it is told nothing more: a message
		// that was promised encryption does not leave without.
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
	// The message is the server's now, whatever it makes of the goodbye.
	_ = client.Quit()
	return nil
}

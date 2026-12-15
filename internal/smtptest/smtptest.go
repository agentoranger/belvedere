// Package smtptest is a stand-in for a mail server, for the tests and the
// lab: it speaks as much of SMTP as a message needs to be handed over, with
// STARTTLS, TLS from the first byte or neither, and with an account or
// without one. It keeps what it took and delivers nothing. It refuses what
// a mail server refuses, so that what works here is said as one wants it
// said. It is never in the binary.
package smtptest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/textproto"
	"slices"
	"strings"
	"sync"
	"time"
)

// The kinds of connection a server offers, as the service names them.
const (
	StartTLS = "starttls"
	TLS      = "tls"
	Plain    = "plain"
)

// Message is one message the server took.
type Message struct {
	From string
	To   []string
	// Data is the message itself, its lines ending in a line feed alone.
	Data []byte
	// Secure is whether it came over TLS, and Account the account that
	// handed it over, where one signed in.
	Secure  bool
	Account string
}

// Server is the stand-in.
type Server struct {
	listener net.Listener
	security string
	config   *tls.Config
	ca       []byte

	mu sync.Mutex
	// user and password are the one account, which whoever sends has to
	// sign in with where there is one.
	user, password string
	// refused are the lines the server answers a recipient with in place of
	// its yes, and refuseAll the line it answers every message's text with.
	refused   map[string]string
	refuseAll string
	messages  []Message
}

// Start listens on an address, such as 127.0.0.1:0, and answers until it is
// closed. Its certificate is its own authority's, good for the names given
// and for the address it listens on.
func Start(address, security string, names ...string) (*Server, error) {
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	s := &Server{listener: listener, security: security, refused: map[string]string{}}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		listener.Close()
		return nil, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{CommonName: "a mail server"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(1, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA: true, BasicConstraintsValid: true, DNSNames: append([]string{"localhost"}, names...),
	}
	if host, _, err := net.SplitHostPort(listener.Addr().String()); err == nil {
		if ip := net.ParseIP(host); ip != nil {
			template.IPAddresses = []net.IP{ip}
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		listener.Close()
		return nil, err
	}
	s.ca = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	s.config = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12}
	go s.accept()
	return s, nil
}

// Close stops the server.
func (s *Server) Close() error {
	return s.listener.Close()
}

// Host and Port are where the server listens.
func (s *Server) Host() string {
	host, _, _ := net.SplitHostPort(s.listener.Addr().String())
	return host
}

func (s *Server) Port() int {
	return s.listener.Addr().(*net.TCPAddr).Port
}

// CA is the authority of the server's certificate, as PEM.
func (s *Server) CA() []byte {
	return s.ca
}

// Account makes the server ask for an account, and take no message from
// whoever has not signed in with it.
func (s *Server) Account(user, password string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.user, s.password = user, password
}

// Refuse makes the server answer a recipient with a line of its own, such
// as "550 5.1.1 User unknown", in place of its yes. An empty line takes the
// recipient again.
func (s *Server) Refuse(recipient, line string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if line == "" {
		delete(s.refused, strings.ToLower(recipient))
		return
	}
	s.refused[strings.ToLower(recipient)] = line
}

// RefuseAll makes the server answer the text of every message with a line
// of its own; an empty line takes messages again.
func (s *Server) RefuseAll(line string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.refuseAll = line
}

// Messages returns what the server took, in order.
func (s *Server) Messages() []Message {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.messages)
}

// Read returns a message's subject and its plain text, as a mail reader
// that shows no HTML has them: the subject's encoding undone, and the first
// part of plain text with its own.
func Read(message []byte) (subject, text string, err error) {
	m, err := mail.ReadMessage(bytes.NewReader(message))
	if err != nil {
		return "", "", err
	}
	if subject, err = new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject")); err != nil {
		return "", "", err
	}
	_, params, err := mime.ParseMediaType(m.Header.Get("Content-Type"))
	if err != nil {
		return "", "", err
	}
	for reader := multipart.NewReader(m.Body, params["boundary"]); ; {
		part, err := reader.NextRawPart()
		if err != nil {
			return "", "", errors.New("smtptest: the message has no part of plain text")
		}
		if kind, _, _ := mime.ParseMediaType(part.Header.Get("Content-Type")); kind != "text/plain" {
			continue
		}
		body, err := io.ReadAll(quotedprintable.NewReader(part))
		return subject, string(body), err
	}
}

func (s *Server) accept() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		go s.serve(conn)
	}
}

// path returns the address between the angle brackets of MAIL FROM:<a> or
// RCPT TO:<a>.
func path(rest string) string {
	_, after, _ := strings.Cut(rest, "<")
	address, _, _ := strings.Cut(after, ">")
	return address
}

// serve speaks with one client until it leaves.
func (s *Server) serve(conn net.Conn) {
	defer func() { conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	secure := false
	if s.security == TLS {
		wrapped := tls.Server(conn, s.config)
		if wrapped.Handshake() != nil {
			return
		}
		conn, secure = wrapped, true
	}
	text := textproto.NewConn(conn)
	say := func(line string) bool { return text.PrintfLine("%s", line) == nil }
	if !say("220 mail.example.test ESMTP") {
		return
	}
	var from, account string
	var to []string
	for {
		line, err := text.ReadLine()
		if err != nil {
			return
		}
		verb, rest, _ := strings.Cut(line, " ")
		s.mu.Lock()
		user, password, refuseAll := s.user, s.password, s.refuseAll
		s.mu.Unlock()
		switch strings.ToUpper(verb) {
		case "EHLO":
			offers := []string{"mail.example.test", "8BITMIME"}
			if s.security == StartTLS && !secure {
				offers = append(offers, "STARTTLS")
			}
			if user != "" && (secure || s.security == Plain) {
				offers = append(offers, "AUTH PLAIN")
			}
			for i, offer := range offers {
				mark := "-"
				if i == len(offers)-1 {
					mark = " "
				}
				say("250" + mark + offer)
			}
		case "HELO":
			say("250 mail.example.test")
		case "STARTTLS":
			if s.security != StartTLS || secure {
				say("502 5.5.1 STARTTLS is not offered")
				continue
			}
			say("220 2.0.0 Ready to start TLS")
			wrapped := tls.Server(conn, s.config)
			if wrapped.Handshake() != nil {
				return
			}
			// Whatever was said in the clear is forgotten.
			conn, secure, text = wrapped, true, textproto.NewConn(wrapped)
			from, to, account = "", nil, ""
		case "AUTH":
			how, proof, _ := strings.Cut(rest, " ")
			raw, err := base64.StdEncoding.DecodeString(proof)
			parts := strings.Split(string(raw), "\x00")
			switch {
			case user == "" || !secure && s.security != Plain || !strings.EqualFold(how, "PLAIN"):
				say("504 5.5.4 That way of signing in is not offered")
			case err != nil || len(parts) != 3 || parts[1] != user || parts[2] != password:
				say("535 5.7.8 Authentication credentials invalid")
			default:
				account = user
				say("235 2.7.0 Authentication successful")
			}
		case "MAIL":
			switch {
			case s.security == StartTLS && !secure:
				say("530 5.7.0 Must issue a STARTTLS command first")
			case user != "" && account == "":
				say("530 5.7.57 Client not authenticated to send mail")
			default:
				from, to = path(rest), nil
				say("250 2.1.0 Sender OK")
			}
		case "RCPT":
			recipient := path(rest)
			s.mu.Lock()
			refusal, refused := s.refused[strings.ToLower(recipient)]
			s.mu.Unlock()
			switch {
			case from == "":
				say("503 5.5.1 MAIL first")
			case refused:
				say(refusal)
			default:
				to = append(to, recipient)
				say("250 2.1.5 Recipient OK")
			}
		case "DATA":
			if len(to) == 0 {
				say("503 5.5.1 No valid recipients")
				continue
			}
			say("354 End the message with a line that holds a dot alone")
			data, err := text.ReadDotBytes()
			if err != nil {
				return
			}
			if refuseAll != "" {
				say(refuseAll)
			} else {
				s.mu.Lock()
				s.messages = append(s.messages, Message{From: from, To: to, Data: data, Secure: secure, Account: account})
				s.mu.Unlock()
				say("250 2.0.0 Queued")
			}
			from, to = "", nil
		case "RSET":
			from, to = "", nil
			say("250 2.0.0 OK")
		case "NOOP":
			say("250 2.0.0 OK")
		case "QUIT":
			say("221 2.0.0 Bye")
			return
		default:
			say("502 5.5.2 Command not recognized")
		}
	}
}

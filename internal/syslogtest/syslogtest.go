// Package syslogtest is a stand-in for a syslog collector, for the tests
// and the lab. It accepts RFC 5424 messages over TLS, TCP or UDP and keeps
// them in memory. It rejects what a real collector rejects, so a sender that
// works against it frames and formats its messages correctly.
package syslogtest

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/ldaptest"
)

// The transports a collector listens on, with the names the service uses
// for them.
const (
	TLS = "tls"
	TCP = "tcp"
	UDP = "udp"
)

// largest is the longest message the collector accepts, in bytes: no longer
// one than RFC 5425 expects of a collector.
const largest = 8192

// Line is one message the collector accepted.
type Line struct {
	// Priority is the facility times eight plus the severity.
	Priority int
	At       time.Time
	Host     string
	App      string
	// Text is the message body: one line of the service's log.
	Text string
	// Secure reports whether the message arrived over TLS.
	Secure bool
}

// Server is the stand-in.
type Server struct {
	way      string
	listener net.Listener
	packets  net.PacketConn
	ca       []byte
	secure   *tls.Config

	mu    sync.Mutex
	conns map[net.Conn]bool
	lines []Line
	bad   []string
}

// Start listens on an address, such as 127.0.0.1:0, and accepts messages
// until it is closed. Over TLS its certificate is self-signed and valid for
// localhost, the given names, and the address it listens on.
func Start(address, way string, names ...string) (*Server, error) {
	s := &Server{way: way, conns: map[net.Conn]bool{}}
	if way == UDP {
		packets, err := net.ListenPacket("udp", address)
		if err != nil {
			return nil, err
		}
		s.packets = packets
		go s.receive()
		return s, nil
	}
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	if way == TLS {
		host, _, _ := net.SplitHostPort(listener.Addr().String())
		certificate, authority, err := ldaptest.Certificate("a syslog collector", 365*24*time.Hour, append([]string{"localhost", host}, names...)...)
		if err != nil {
			listener.Close()
			return nil, err
		}
		s.ca = []byte(authority)
		s.secure = &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12}
		listener = tls.NewListener(listener, s.secure)
	}
	s.listener = listener
	go s.accept()
	return s, nil
}

// Require makes a collector over TLS accept only a sender that presents a
// certificate issued by the CA, given as PEM. It is called before the first
// connection.
func (s *Server) Require(ca []byte) {
	s.secure.ClientAuth, s.secure.ClientCAs = tls.RequireAndVerifyClientCert, x509.NewCertPool()
	s.secure.ClientCAs.AppendCertsFromPEM(ca)
}

// Close stops the collector and closes every open connection to it.
func (s *Server) Close() error {
	if s.packets != nil {
		return s.packets.Close()
	}
	err := s.listener.Close()
	s.mu.Lock()
	defer s.mu.Unlock()
	for conn := range s.conns {
		conn.Close()
	}
	return err
}

func (s *Server) address() net.Addr {
	if s.packets != nil {
		return s.packets.LocalAddr()
	}
	return s.listener.Addr()
}

// Host and Port return the address the collector listens on.
func (s *Server) Host() string {
	host, _, _ := net.SplitHostPort(s.address().String())
	return host
}

func (s *Server) Port() int {
	_, port, _ := net.SplitHostPort(s.address().String())
	n, _ := strconv.Atoi(port)
	return n
}

// CA returns the CA certificate of the collector's certificate, as PEM. It
// is empty when the collector does not use TLS.
func (s *Server) CA() []byte {
	return s.ca
}

// Lines returns the messages accepted so far, in order of arrival.
func (s *Server) Lines() []Line {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.lines)
}

// Await waits up to 20 seconds for a message whose text contains words,
// and returns the first one. If none arrives, it fails the test with the
// messages that did.
func (s *Server) Await(t testing.TB, words string) Line {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		lines := s.Lines()
		for _, line := range lines {
			if strings.Contains(line.Text, words) {
				return line
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no message containing %s reached the collector within 20 seconds; it received %+v", words, lines)
		}
	}
}

// Open returns the number of connections that are open.
func (s *Server) Open() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.conns)
}

// Bad returns the reason for each rejected message, in order of arrival.
// For a correct sender it is empty.
func (s *Server) Bad() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.bad)
}

func (s *Server) accept() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.conns[conn] = true
		s.mu.Unlock()
		go s.serve(conn)
	}
}

// serve reads messages with octet-counting framing (RFC 5425): each message
// is preceded by its length. It closes the connection at the first message
// that is not framed this way.
func (s *Server) serve(conn net.Conn) {
	defer func() {
		conn.Close()
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
	}()
	// A sender refused in the handshake sends no message.
	if secure, ok := conn.(*tls.Conn); ok && secure.Handshake() != nil {
		return
	}
	in := bufio.NewReader(conn)
	for {
		count, err := in.ReadString(' ')
		if err != nil {
			if !errors.Is(err, io.EOF) || count != "" {
				s.refuse("a connection ended inside a message")
			}
			return
		}
		length, err := strconv.Atoi(strings.TrimSuffix(count, " "))
		if err != nil || length < 1 {
			s.refuse("a message without its length ahead of it")
			return
		}
		if length > largest {
			s.refuse("a message of " + strconv.Itoa(length) + " bytes")
			return
		}
		message := make([]byte, length)
		if _, err := io.ReadFull(in, message); err != nil {
			s.refuse("a message shorter than its length")
			return
		}
		s.take(string(message), s.way == TLS)
	}
}

// receive reads messages sent as one UDP datagram each (RFC 5426).
func (s *Server) receive() {
	packet := make([]byte, 64<<10)
	for {
		n, _, err := s.packets.ReadFrom(packet)
		if err != nil {
			return
		}
		if n > largest {
			s.refuse("a datagram of " + strconv.Itoa(n) + " bytes")
			continue
		}
		s.take(string(packet[:n]), false)
	}
}

func (s *Server) refuse(why string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bad = append(s.bad, why)
}

// take stores a message if it is a valid RFC 5424 message with the fields
// the service sends: a priority, version 1, a timestamp, a host name, an
// app name, no process ID, no message ID, no structured data, and the text.
// Otherwise it records the reason for rejecting it.
func (s *Server) take(message string, secure bool) {
	parts := strings.SplitN(message, " ", 8)
	if len(parts) != 8 {
		s.refuse("a message with fewer parts than a header has: " + message)
		return
	}
	head, found := strings.CutPrefix(parts[0], "<")
	number, version, cut := strings.Cut(head, ">")
	priority, err := strconv.Atoi(number)
	if !found || !cut || err != nil || priority < 0 || priority > 191 || version != "1" {
		s.refuse("a message that does not begin with a priority and the version 1: " + message)
		return
	}
	at, err := time.Parse(time.RFC3339Nano, parts[1])
	if err != nil {
		s.refuse("a message whose time is none: " + message)
		return
	}
	for _, name := range parts[2:4] {
		if name == "" || strings.ContainsFunc(name, func(r rune) bool { return r <= ' ' || r > '~' }) {
			s.refuse("a message with a name that is not printable ASCII: " + message)
			return
		}
	}
	if parts[4] != "-" || parts[5] != "-" || parts[6] != "-" {
		s.refuse("a message with a process ID, a message ID or structured data, which the service sends none of: " + message)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lines = append(s.lines, Line{Priority: priority, At: at, Host: parts[2], App: parts[3], Text: parts[7], Secure: secure})
}

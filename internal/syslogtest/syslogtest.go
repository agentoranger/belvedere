// Package syslogtest is a stand-in for a syslog collector, for the tests
// and the lab: it takes messages of RFC 5424 over TLS, over TCP or as
// datagrams, keeps them and stores nothing. It refuses what a collector
// refuses, so that what arrives here is framed and written as one wants it.
// It is never in the binary.
package syslogtest

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The ways a collector listens, as the service names them.
const (
	TLS = "tls"
	TCP = "tcp"
	UDP = "udp"
)

// Line is one message the collector took.
type Line struct {
	// Priority is the facility times eight and the severity.
	Priority int
	At       time.Time
	Host     string
	App      string
	// Text is the message itself: a line of the service's log.
	Text string
	// Secure is whether it came over TLS.
	Secure bool
}

// Server is the stand-in.
type Server struct {
	way      string
	listener net.Listener
	packets  net.PacketConn
	ca       []byte

	mu    sync.Mutex
	conns map[net.Conn]bool
	lines []Line
	bad   []string
}

// Start listens on an address, such as 127.0.0.1:0, and takes messages
// until it is closed. Over TLS its certificate is its own authority's, good
// for the names given and for the address it listens on.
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
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			listener.Close()
			return nil, err
		}
		now := time.Now()
		template := &x509.Certificate{
			SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{CommonName: "a syslog collector"},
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
		listener = tls.NewListener(listener, &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12})
	}
	s.listener = listener
	go s.accept()
	return s, nil
}

// Close stops the collector, and ends every connection to it.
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

// Host and Port are where the collector listens.
func (s *Server) Host() string {
	host, _, _ := net.SplitHostPort(s.address().String())
	return host
}

func (s *Server) Port() int {
	_, port, _ := net.SplitHostPort(s.address().String())
	n, _ := strconv.Atoi(port)
	return n
}

// CA is the authority of the collector's certificate, as PEM. It is empty
// where the collector does not speak TLS.
func (s *Server) CA() []byte {
	return s.ca
}

// Lines returns the messages taken so far, in the order they came.
func (s *Server) Lines() []Line {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.lines)
}

// Bad returns why each message that was refused was, in the order they
// came. A sender that is right leaves it empty.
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

// serve reads messages that are counted in octets ahead of themselves
// (RFC 5425), and ends the connection at the first that is not.
func (s *Server) serve(conn net.Conn) {
	defer func() {
		conn.Close()
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
	}()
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
		if err != nil || length < 1 || length > 64<<10 {
			s.refuse("a message without its length ahead of it")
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

// receive reads messages that are a datagram each (RFC 5426).
func (s *Server) receive() {
	packet := make([]byte, 64<<10)
	for {
		n, _, err := s.packets.ReadFrom(packet)
		if err != nil {
			return
		}
		s.take(string(packet[:n]), false)
	}
}

func (s *Server) refuse(why string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bad = append(s.bad, why)
}

// take keeps a message that is one of RFC 5424: a priority, the version 1,
// a time, a host, an application, a process, no message ID, no structured
// data, and the text.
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
	for _, name := range parts[2:5] {
		if name == "" || strings.ContainsFunc(name, func(r rune) bool { return r <= ' ' || r > '~' }) {
			s.refuse("a message with a name that is not printable ASCII: " + message)
			return
		}
	}
	if parts[5] != "-" || parts[6] != "-" {
		s.refuse("a message with a message ID or structured data, which the service sends none of: " + message)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lines = append(s.lines, Line{Priority: priority, At: at, Host: parts[2], App: parts[3], Text: parts[7], Secure: secure})
}

package system

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/agentoranger/belvedere/internal/web"
)

// The paths of the web server's files, named in the configuration. The root
// job writes the certificate and the key; the service creates the socket.
const (
	CertificateFile = "/etc/visitor/tls/cert.pem"
	KeyFile         = "/etc/visitor/tls/key.pem"
	Socket          = "/run/visitor/visitor.sock"
	// Challenges is where the ACME client answers an HTTP-01 challenge that
	// Caddy passes on from port 80. The port is below 1024, where the service
	// may not listen: whoever answers here can have a certificate issued for
	// the kiosk's hostname.
	Challenges = "127.0.0.1:81"
)

// refusal is the body of the answer to a request from a network that its
// audience is not open to. It is the same for both audiences and says
// nothing of the networks or of the client's address.
const refusal = `"Access from this network is not allowed."`

// ranges returns a list of networks as Caddy's matchers and its trusted
// proxies take it: each entry, and behind an IPv4 one its IPv4-mapped form.
// Caddy compares an address as it is written, so without the second form an
// IPv4 client that a proxy names in the mapped form would be in no list.
func ranges(list []string) []string {
	var all []string
	for _, prefix := range prefixes(list) {
		if all = append(all, written(prefix)); prefix.Addr().Is4() {
			all = append(all, written(netip.PrefixFrom(netip.AddrFrom16(prefix.Addr().As16()), prefix.Bits()+96)))
		}
	}
	return all
}

// Caddyfile returns the web server's complete configuration for these
// choices, which must already be clean. deploy/caddy/Caddyfile is this text
// for the defaults, and a test checks that they match.
func (w Web) Caddyfile() string {
	return w.CaddyfileWith(CertificateFile, KeyFile)
}

// CaddyfileWith returns the configuration with another certificate and key,
// so the root job can validate staged files before putting them in place.
func (w Web) CaddyfileWith(certificate, key string) string {
	var b strings.Builder
	b.WriteString(`# Caddy terminates TLS and hands every request to the service on its Unix
# socket. This text is made by the service's own code from the choices on the
# Web server page (internal/system): the file in the repository is what the
# defaults make, and an installation whose choices differ runs the same text
# with its own lines in the marked places.
#
# The security headers are set by the service, where its tests cover them.
# No request is logged, not even one that failed: a search's URL holds what
# an admin typed, which can be a visitor's name. The service's own log names
# the route instead.
{
	# No admin endpoint: nothing on the container can reconfigure Caddy. A
	# change to this file takes a restart, which root's own run does.
	admin off
	persist_config off
	# The certificate is two files. Caddy asks no certificate authority for
	# anything.
	auto_https off
	# A restart ends the connections still open after this time. Without a
	# limit an idle HTTP/3 connection alone would hold it up for half a minute.
	grace_period 3s`)
	if binds := w.Binds(); binds != nil {
		b.WriteString("\n\t# A choice: the addresses listened on, for every port. The loopback\n\t# address is always among them: the container's own checks of the web\n\t# server connect there.\n\tdefault_bind " + strings.Join(binds, " "))
	}
	b.WriteString(`
	servers {
		# A choice: HTTP/3 as well, which opens UDP port 443.
		protocols h1 h2`)
	if w.HTTP3 {
		b.WriteString(" h3")
	}
	if w.StrictSNI {
		b.WriteString("\n\t\t# A choice: a request whose Host header is not the server name of its\n\t\t# TLS connection is refused.\n\t\tstrict_sni_host on")
	}
	if w.TrustProxies {
		b.WriteString("\n\t\t# A choice: the proxies whose X-Forwarded-For header names the client.\n\t\t# It is read from the right, and the first address that is no listed\n\t\t# proxy is the client's. From any other peer the header counts for\n\t\t# nothing.\n\t\ttrusted_proxies static " +
			strings.Join(ranges(w.Proxies), " ") + "\n\t\ttrusted_proxies_strict\n\t\tclient_ip_headers X-Forwarded-For")
	}
	if w.HeaderTimeout != 0 || w.IdleTimeout != 0 {
		// Neither limits a body or a response, which uploads, the export
		// and a backup's download need to be long.
		b.WriteString("\n\t\t# A choice: how long to wait for a request's headers, and how long\n\t\t# an idle connection stays open.\n\t\ttimeouts {\n")
		if w.HeaderTimeout != 0 {
			b.WriteString("\t\t\tread_header " + strconv.Itoa(w.HeaderTimeout) + "s\n")
		}
		if w.IdleTimeout != 0 {
			b.WriteString("\t\t\tidle " + strconv.Itoa(w.IdleTimeout) + "s\n")
		}
		b.WriteString("\t\t}")
	}
	b.WriteString(`
	}
	log {
		output file /var/log/caddy/caddy.log {
			roll_size 10MiB
			roll_keep 5
		}
		# Caddy writes a request that ended in an error to the first logger,
		# and one whose response was cut off to the second, with its URL and
		# its headers. No access log is configured, so no other logger would
		# write a request down.
		exclude http.log.error http.handlers.reverse_proxy
	}
}

https:// {
	tls ` + certificate + ` ` + key + ` {
		# Choices: TLS 1.2 as well, the key exchange groups, and the cipher
		# suites of TLS 1.2. Go ignores the order of the groups and picks a
		# post-quantum hybrid whenever the client supports one.
		protocols `)
	if w.TLS12 {
		b.WriteString("tls1.2 ")
	}
	b.WriteString("tls1.3\n\t\tcurves " + strings.Join(w.Groups, " ") + "\n")
	if w.TLS12 {
		b.WriteString("\t\tciphers " + strings.Join(w.Suites, " ") + "\n")
	}
	b.WriteString("\t}\n")
	if w.Restrict {
		b.WriteString("\t# A choice: a request for any other name is not answered.\n\t@stranger not host " +
			strings.Join(w.Names, " ") + "\n\tabort @stranger\n")
	}
	// Every path that is not named belongs to the staff pages, so a route
	// that the service gains is theirs until it is named here.
	if w.AdminRestrict {
		b.WriteString("\t# A choice: the networks that the staff pages answer. They are every\n\t# path but the kiosk's and those that both need.\n\t@staff_elsewhere {\n\t\tnot path " +
			strings.Join(append(slices.Clone(web.KioskPaths), web.SharedPaths...), " ") + "\n\t\tnot client_ip " + strings.Join(ranges(w.AdminNetworks), " ") + "\n\t}\n\trespond @staff_elsewhere " + refusal + " 403\n")
	}
	if w.KioskRestrict {
		b.WriteString("\t# A choice: the networks that the kiosk's page and its API answer.\n\t@kiosk_elsewhere {\n\t\tpath " +
			strings.Join(web.KioskPaths, " ") + "\n\t\tnot client_ip " + strings.Join(ranges(w.KioskNetworks), " ") + "\n\t}\n\trespond @kiosk_elsewhere " + refusal + " 403\n")
	}
	if len(w.Compress) > 0 {
		b.WriteString("\tencode " + strings.Join(w.Compress, " ") + "\n")
	}
	b.WriteString(`	reverse_proxy unix/` + Socket + ` {
		# While the service starts again, for a release or a restore, a request
		# waits for it here and is answered by the new start: a tablet and a
		# page that follows an update run ride the restart out.
		lb_try_duration 15s
		# A choice: the Strict-Transport-Security header, which the service
		# sends as it is named here. No value that a client sent under this
		# name reaches the service.
		header_up ` + web.HSTSHeader + ` "` + w.StrictTransport() + `"
		# The client's address as this server determined it, which is the
		# connection's unless a listed proxy named another.
		header_up ` + web.ClientHeader + ` {client_ip}
		# By this the service knows a configuration that sets the two headers
		# above: Caddy sets this one itself for every request, and the service
		# decides nothing by a forwarded host.
		header_up -X-Forwarded-Host
	}
}
`)
	if w.HTTP == HTTPOff {
		// Without a site for http:// and with automatic HTTPS off, Caddy
		// does not listen on port 80 at all.
		b.WriteString("\n# A choice: nothing listens on port 80.\n")
		return b.String()
	}
	// The path is passed on whatever the validation method and the hostname,
	// so that a change of either never restarts the web server. The client
	// answers only for the hostname and the token of its own order.
	b.WriteString(`
http:// {
	# HTTP-01 validation of certificates from Let's Encrypt, which the ACME
	# client answers itself while it orders one; at any other time nothing
	# listens there and the path answers 502.
	handle /.well-known/acme-challenge/* {
		reverse_proxy ` + Challenges + `
	}
`)
	switch {
	case w.HTTP == HTTPChallenges:
		b.WriteString("\t# A choice: no other request is answered or redirected.\n\thandle {\n\t\trespond 404\n\t}\n")
	case w.Restrict:
		// A redirect names the host that the request named, so only a listed
		// name is redirected. Two blocks, because Caddy runs redir before
		// abort within one.
		b.WriteString("\t# Every other request for a listed name is redirected to HTTPS, and one\n\t# for any other name is not answered.\n\t@listed host " +
			strings.Join(w.Names, " ") + "\n\thandle @listed {\n\t\tredir https://{host}{uri} permanent\n\t}\n\thandle {\n\t\tabort\n\t}\n")
	default:
		b.WriteString("\t# Every other request is redirected to HTTPS.\n\thandle {\n\t\tredir https://{host}{uri} permanent\n\t}\n")
	}
	b.WriteString("}\n")
	return b.String()
}

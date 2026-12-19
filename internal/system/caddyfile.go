package system

import (
	"strconv"
	"strings"
)

// The paths of the web server's files, all three named in the
// configuration. The root job writes the certificate and the key; the service
// creates the socket.
const (
	CertificateFile = "/etc/visitor/tls/cert.pem"
	KeyFile         = "/etc/visitor/tls/key.pem"
	Socket          = "/run/visitor/visitor.sock"
	// Webroot is the folder of the ACME client's HTTP-01 challenge files,
	// which port 80 serves under /.well-known/acme-challenge/.
	Webroot = "/var/lib/visitor-acme-http"
)

// Caddyfile returns the web server's complete configuration for these
// choices, which must already be clean. deploy/caddy/Caddyfile is this text
// for the defaults, and a test checks that they match.
func (w Web) Caddyfile() string {
	return w.CaddyfileWith(CertificateFile, KeyFile)
}

// CaddyfileWith returns the configuration with another certificate and key,
// which is how the root job validates staged files before it puts them in
// place.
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
	servers {
		# A choice: HTTP/3 as well, which opens UDP port 443.
		protocols h1 h2`)
	if w.HTTP3 {
		b.WriteString(" h3")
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
		# Caddy writes a request that ended in an error to this logger, with
		# its URL and its headers. No access log is configured, so this is
		# the only logger that would write a request down.
		exclude http.log.error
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
	if len(w.Compress) > 0 {
		b.WriteString("\tencode " + strings.Join(w.Compress, " ") + "\n")
	}
	b.WriteString(`	reverse_proxy unix/` + Socket + ` {
		# While the service starts again, for a release or a restore, a request
		# waits for it here and is answered by the new start: a tablet and a
		# page that follows an update run ride the restart out.
		lb_try_duration 15s
	}
}
`)
	if w.HTTP == HTTPOff {
		// Without a site for http:// and with automatic HTTPS off, Caddy
		// does not listen on port 80 at all.
		b.WriteString("\n# A choice: nothing listens on port 80.\n")
	} else {
		// The challenge files are served whatever the method, so that a
		// change of method never restarts the web server; without HTTP-01 the
		// folder is empty and the path answers 404.
		b.WriteString(`
http:// {
	# HTTP-01 validation of certificates from Let's Encrypt. Every other
	# request is redirected to HTTPS.
	handle /.well-known/acme-challenge/* {
		root * ` + Webroot + `
		file_server
	}
	handle {
		redir https://{host}{uri} permanent
	}
}
`)
	}
	return b.String()
}

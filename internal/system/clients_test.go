package system

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/certs"
)

// anchor returns a CA certificate for client certificates, as an authority
// that is trusted nowhere, made for the test.
func anchor(t *testing.T, name string, adjust func(*x509.Certificate)) Authority {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	if adjust != nil {
		adjust(template)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return Authority{Certificate: base64.StdEncoding.EncodeToString(der)}
}

// listed returns the defaults restricted to hostnames that must match the
// TLS server name, which separate hostnames and client certificates need.
func listed(names ...string) Web {
	return with(func(w *Web) { w.Restrict, w.StrictSNI, w.Names = true, true, names })
}

// separate returns choices with one hostname for each audience.
func separate(edit func(*Web)) Web {
	w := listed("admin.example.com", "kiosk.example.com")
	w.Split, w.AdminNames, w.KioskNames = true, []string{"admin.example.com"}, []string{"kiosk.example.com"}
	if edit != nil {
		edit(&w)
	}
	return w
}

// Every listed hostname serves exactly one audience, and only with the
// restriction and the matching server name that hold a request to it.
func TestSeparateHostnamesAreAssignedToOneAudience(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		what    string
		web     Web
		problem string
	}{
		{"one hostname each", separate(nil), ""},
		{"two hostnames for the staff pages", separate(func(w *Web) {
			w.Names, w.AdminNames = append(w.Names, "staff.example.com"), []string{"Admin.Example.com ", "staff.example.com", "admin.example.com"}
		}), ""},
		{"lists that are kept while the hostnames are shared", with(func(w *Web) {
			w.AdminNames, w.KioskNames = []string{"admin.example.com"}, []string{"admin.example.com"}
		}), ""},
		{"without the restriction", separate(func(w *Web) { w.Restrict = false }), "require Restrict to listed hostnames"},
		{"without the matching server name", separate(func(w *Web) { w.StrictSNI = false }), "require Require matching TLS server name"},
		{"no hostname for the staff pages", separate(func(w *Web) { w.AdminNames = nil }), "Administration hostnames: at least one"},
		{"no hostname for the kiosk", separate(func(w *Web) { w.KioskNames = []string{" "} }), "Kiosk hostnames: at least one"},
		{"a hostname for both", separate(func(w *Web) { w.KioskNames = []string{"kiosk.example.com", "ADMIN.example.com"} }), "admin.example.com is assigned to both"},
		{"a listed hostname for neither", separate(func(w *Web) { w.Names = append(w.Names, "other.example.com") }), "other.example.com is listed, but assigned to neither"},
		{"an assigned hostname that is not listed", separate(func(w *Web) { w.KioskNames = append(w.KioskNames, "lobby.example.com") }), "lobby.example.com is assigned, but it is not in the list"},
		{"a hostname that is none", separate(func(w *Web) { w.KioskNames = []string{"kiosk example"} }), "Kiosk hostnames: invalid hostname"},
		{"an administration hostname that is none", separate(func(w *Web) { w.AdminNames = []string{"admin.example.com {"} }), "Administration hostnames: invalid hostname"},
		{"an address", separate(func(w *Web) {
			w.Names, w.KioskNames = []string{"admin.example.com", "192.0.2.5"}, []string{"192.0.2.5"}
		}), "a client sends no server name for an address"},
	} {
		clean, err := c.web.Clean()
		switch {
		case c.problem == "" && err != nil:
			t.Errorf("%s: %v", c.what, err)
		case c.problem != "" && (err == nil || !strings.Contains(err.Error(), c.problem)):
			t.Errorf("%s: %v, want a problem with %q", c.what, err, c.problem)
		case c.problem == "":
			if again, err := clean.Clean(); err != nil || !reflect.DeepEqual(again, clean) {
				t.Errorf("%s: cleaned again: %+v, %v", c.what, again, err)
			}
		}
	}
	clean, err := separate(func(w *Web) { w.AdminNames = []string{" ADMIN.example.com", "admin.example.com"} }).Clean()
	if err != nil || !slices.Equal(clean.AdminNames, []string{"admin.example.com"}) {
		t.Errorf("the hostnames as stored: %v, %v", clean.AdminNames, err)
	}
	sites := clean.Sites()
	if len(sites) != 2 || !sites[0].Staff || sites[0].Kiosk || sites[1].Staff || !sites[1].Kiosk ||
		!slices.Equal(sites[0].Names, []string{"admin.example.com"}) || !slices.Equal(sites[1].Names, []string{"kiosk.example.com"}) {
		t.Errorf("the sites of separate hostnames: %+v", sites)
	}
	if shared := listed("visitor.example.com").Sites(); len(shared) != 1 || !shared[0].Staff || !shared[0].Kiosk || !slices.Equal(shared[0].Names, []string{"visitor.example.com"}) {
		t.Errorf("the site of shared hostnames: %+v", shared)
	}
	if open := Defaults().Web.Sites(); len(open) != 1 || open[0].Names != nil || Defaults().Web.Guarded() {
		t.Errorf("the site of the defaults: %+v", open)
	}
}

// Client certificates are asked for only where the web server can hold a
// connection to its hostname, with at least one authority to verify them
// against, and only what parses as a CA certificate is kept, in one form.
func TestClientCertificateChoicesAreChecked(t *testing.T) {
	t.Parallel()
	one, two := anchor(t, "Example Client CA 1", nil), anchor(t, "Example Client CA 2", nil)
	trusted := func(a Authority, shared, admin, kiosk bool) Authority {
		a.Shared, a.Admin, a.Kiosk = shared, admin, kiosk
		return a
	}
	required := func(edit func(*Web)) Web {
		w := listed("visitor.example.com")
		w.Clients, w.Authorities = ClientsRequired, []Authority{trusted(one, true, false, false)}
		if edit != nil {
			edit(&w)
		}
		return w
	}
	leaf := anchor(t, "A client", func(c *x509.Certificate) { c.IsCA = false })
	many := make([]Authority, maxAuthorities+1)
	for i := range many {
		many[i] = anchor(t, "Example Client CA", nil)
	}
	for _, c := range []struct {
		what    string
		web     Web
		problem string
	}{
		{"required on shared hostnames", required(nil), ""},
		{"optional on shared hostnames", required(func(w *Web) { w.Clients = ClientsOptional }), ""},
		{"two authorities during a rotation", required(func(w *Web) { w.Authorities = append(w.Authorities, trusted(two, true, true, true)) }), ""},
		{"an authority that is trusted nowhere, with no certificate asked for", with(func(w *Web) { w.Authorities = []Authority{one} }), ""},
		{"modes that are kept while the hostnames are shared", with(func(w *Web) { w.AdminClients, w.KioskClients = ClientsRequired, ClientsOptional }), ""},
		{"required for the staff pages alone", separate(func(w *Web) {
			w.AdminClients, w.Authorities = ClientsRequired, []Authority{trusted(one, false, true, false)}
		}), ""},
		{"another policy for each audience", separate(func(w *Web) {
			w.AdminClients, w.KioskClients, w.Authorities = ClientsRequired, ClientsOptional, []Authority{trusted(one, false, true, false), trusted(two, false, false, true)}
		}), ""},
		{"a mode that is none", required(func(w *Web) { w.Clients = "always" }), "Unknown choice of client certificates"},
		{"a kept mode that is none", with(func(w *Web) { w.KioskClients = "always" }), "Unknown choice of client certificates"},
		{"no authority", required(func(w *Web) { w.Authorities = nil }), "for all hostnames require at least one CA certificate"},
		{"an authority that is trusted elsewhere", required(func(w *Web) { w.Authorities = []Authority{trusted(one, false, true, true)} }), "for all hostnames require at least one CA certificate"},
		{"no authority for the kiosk", separate(func(w *Web) {
			w.KioskClients, w.Authorities = ClientsOptional, []Authority{trusted(one, true, true, false)}
		}),
			"for the Kiosk hostnames require at least one CA certificate"},
		{"no authority for the staff pages", separate(func(w *Web) {
			w.AdminClients, w.Authorities = ClientsRequired, []Authority{trusted(one, true, false, true)}
		}),
			"for the Administration hostnames require at least one CA certificate"},
		{"without the restriction", required(func(w *Web) { w.Restrict = false }), "Client certificates require Restrict to listed hostnames"},
		{"without the matching server name", required(func(w *Web) { w.StrictSNI = false }), "Client certificates require Require matching TLS server name"},
		{"with TLS 1.2", required(func(w *Web) { w.TLS12 = true }), "Client certificates require TLS 1.3 only"},
		{"optional with TLS 1.2", required(func(w *Web) { w.Clients, w.TLS12 = ClientsOptional, true }), "Client certificates require TLS 1.3 only"},
		{"behind trusted proxies", required(func(w *Web) { w.TrustProxies, w.Proxies = true, []string{"192.0.2.10"} }), "cannot be combined with trusted proxies"},
		{"with the name of the server's own checks", required(func(w *Web) { w.Names = append(w.Names, "LocalHost") }), "The hostname localhost cannot be listed"},
		{"the same authority twice", required(func(w *Web) { w.Authorities = append(w.Authorities, one) }), "Example Client CA 1 is listed already"},
		{"an authority that is a client's certificate", required(func(w *Web) { w.Authorities = append(w.Authorities, leaf) }), "is not a CA certificate"},
		{"an authority that is no certificate", required(func(w *Web) { w.Authorities = append(w.Authorities, Authority{Certificate: "AAAA"}) }), "cannot be read"},
		{"an authority that is no base64", required(func(w *Web) { w.Authorities = append(w.Authorities, Authority{Certificate: "{ trust_der"}) }), "A trusted CA certificate cannot be read."},
		{"more authorities than the limit", with(func(w *Web) { w.Authorities = many }), "A maximum of 8 CA certificates"},
		{"as many authorities as the limit", with(func(w *Web) { w.Authorities = many[:maxAuthorities] }), ""},
	} {
		clean, err := c.web.Clean()
		switch {
		case c.problem == "" && err != nil:
			t.Errorf("%s: %v", c.what, err)
		case c.problem != "" && (err == nil || !strings.Contains(err.Error(), c.problem)):
			t.Errorf("%s: %v, want a problem with %q", c.what, err, c.problem)
		case c.problem == "":
			if again, err := clean.Clean(); err != nil || !reflect.DeepEqual(again, clean) {
				t.Errorf("%s: cleaned again: %+v, %v", c.what, again, err)
			}
		}
	}
	// The name of the server's own checks is anyone's to list while no
	// hostname requires a certificate.
	if _, err := required(func(w *Web) { w.Clients, w.Names = ClientsOptional, append(w.Names, "localhost") }).Clean(); err != nil {
		t.Errorf("localhost listed beside optional client certificates: %v", err)
	}
	// What is stored of an authority is the text that this code writes for
	// the certificate, whatever spelling of it a request holds.
	der, err := base64.StdEncoding.DecodeString(one.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	spelled := trusted(Authority{Certificate: one.Certificate[:40] + "\r\n" + one.Certificate[40:]}, true, false, false)
	clean, err := required(func(w *Web) { w.Authorities = []Authority{spelled} }).Clean()
	if err != nil || len(clean.Authorities) != 1 || clean.Authorities[0].Certificate != one.Certificate || !clean.Authorities[0].Shared {
		t.Errorf("an authority spelled with a line break: %+v, %v; want the one form of it", clean.Authorities, err)
	}
	if cert, err := one.Parsed(); err != nil || Trust(cert) != one || Print(one.Certificate) != strings.ReplaceAll(certs.Describe(cert, nil).Fingerprint, ":", "") || len(der) == 0 {
		t.Errorf("the authority parsed, trusted again and named: %v", err)
	}
	if Print("not base64") != "" {
		t.Errorf("text that is no base64 has the fingerprint %q", Print("not base64"))
	}
	// Each of the choices alone puts a request in the format that no earlier
	// release reads, so that none takes the web server for open to all.
	for what, edit := range map[string]func(*Request){
		"separate hostnames":                   func(r *Request) { r.Web.Split = true },
		"hostnames of the staff pages":         func(r *Request) { r.Web.AdminNames = []string{"admin.example.com"} },
		"hostnames of the kiosk":               func(r *Request) { r.Web.KioskNames = []string{"kiosk.example.com"} },
		"client certificates":                  func(r *Request) { r.Web.Clients = ClientsOptional },
		"client certificates for the staff":    func(r *Request) { r.Web.AdminClients = ClientsRequired },
		"client certificates for the kiosk":    func(r *Request) { r.Web.KioskClients = ClientsRequired },
		"an authority that is trusted nowhere": func(r *Request) { r.Web.Authorities = []Authority{one} },
	} {
		r := Request{Web: Defaults().Web.Earlier(), Updates: Defaults().Updates}
		if edit(&r); r.needs() != 3 {
			t.Errorf("%s: format %d, want 3, which no earlier release reads", what, r.needs())
		}
	}
	// A request is decoded strictly, down into an authority.
	text := `{"version":3,"serial":1,"web":{"groups":["x25519"],"authorities":[{"certificate":"` + one.Certificate + `","everywhere":true}]},"updates":{"days":[]}}`
	if _, err := ReadRequest([]byte(text)); err == nil {
		t.Error("a request with an unknown field in an authority was read")
	}
	if r, err := ReadRequest([]byte(strings.Replace(text, `,"everywhere":true`, "", 1))); err != nil || len(r.Web.Authorities) != 1 {
		t.Errorf("the same request without the unknown field: %v", err)
	}
}

// The configuration gives every group of hostnames a site of its own, each
// with the TLS choices, and verifies client certificates only against the
// authorities that are trusted for the site. A site that requires them
// leaves the health route to the server itself under a name of its own.
func TestCaddyfileOfSeparateHostnamesAndClientCertificates(t *testing.T) {
	t.Parallel()
	plain := Defaults().Web.Caddyfile()
	for _, absent := range []string{"client_auth", "trust_pool", "https://localhost", "remote_ip", "@kiosk_here", "@staff_here", "redir / "} {
		if strings.Contains(plain, absent) {
			t.Errorf("the default configuration contains %q", absent)
		}
	}
	one, two := anchor(t, "Example Client CA 1", nil), anchor(t, "Example Client CA 2", nil)
	one.Shared, one.Admin = true, true
	two.Kiosk = true
	pool := func(mode string, a Authority) string {
		return "\t\tclient_auth {\n\t\t\tmode " + mode + "\n\t\t\ttrust_pool inline {\n\t\t\t\ttrust_der " + a.Certificate + "\n\t\t\t}\n\t\t}\n\t}\n"
	}
	const policy = "\t\tprotocols tls1.3\n\t\tcurves x25519mlkem768 x25519 secp256r1 secp384r1\n"
	const health = "https://localhost {\n\ttls /etc/visitor/tls/cert.pem /etc/visitor/tls/key.pem {\n" + policy + "\t}\n" +
		"\t@own {\n\t\tremote_ip 127.0.0.1 ::1\n\t\tpath /healthz\n\t}\n\thandle @own {\n\t\treverse_proxy unix//run/visitor/visitor.sock {\n"

	// Shared hostnames: one site, one policy.
	shared, err := with(func(w *Web) {
		*w = listed("visitor.example.com")
		w.Clients, w.Authorities = ClientsOptional, []Authority{one, two}
	}).Clean()
	if err != nil {
		t.Fatal(err)
	}
	text := shared.Caddyfile()
	if !strings.Contains(text, pool("verify_if_given", one)) || strings.Count(text, "client_auth") != 1 || strings.Contains(text, two.Certificate) ||
		strings.Contains(text, "https://localhost") || strings.Count(text, "\nhttps://") != 1 {
		t.Errorf("optional client certificates on shared hostnames:\n%s", text)
	}
	shared.Clients = ClientsRequired
	text = shared.Caddyfile()
	if !strings.Contains(text, pool("require_and_verify", one)) || strings.Count(text, "client_auth") != 1 || !strings.Contains(text, health) ||
		!strings.Contains(text, "\thandle {\n\t\tabort\n\t}\n}\n") || strings.Count(text, "header_up X-Visitor-Client {client_ip}") != 2 {
		t.Errorf("required client certificates on shared hostnames:\n%s", text)
	}

	// Separate hostnames: a site for each audience, a third that answers no
	// other name, and the trust of each.
	split, err := separate(func(w *Web) {
		w.Names, w.AdminNames = append(w.Names, "staff.example.com"), append(w.AdminNames, "staff.example.com")
		w.AdminClients, w.KioskClients, w.Authorities = ClientsRequired, ClientsOptional, []Authority{one, two}
		w.AdminRestrict, w.AdminNetworks, w.KioskRestrict, w.KioskNetworks = true, []string{"198.51.100.0/24"}, true, []string{"203.0.113.0/24"}
	}).Clean()
	if err != nil {
		t.Fatal(err)
	}
	text = split.Caddyfile()
	staff, rest, _ := strings.Cut(text[strings.Index(text, "\nhttps://"):], "\n}\n")
	kiosk, rest, _ := strings.Cut(rest, "\n}\n")
	other, rest, _ := strings.Cut(rest, "\n}\n")
	for _, c := range []struct {
		what, site string
		has, lacks []string
	}{
		{"the staff pages' site", staff, []string{
			"\nhttps://admin.example.com, https://staff.example.com {\n", pool("require_and_verify", one),
			"\t@kiosk_here path /enroll /enroll/key /api/*\n\trespond @kiosk_here 404\n\tredir / /admin/\n", "@staff_elsewhere", "198.51.100.0/24", "\treverse_proxy unix/",
		}, []string{"@kiosk_elsewhere", "@staff_here", two.Certificate, "203.0.113.0/24", "abort"}},
		{"the kiosk's site", kiosk, []string{
			"\nhttps://kiosk.example.com {\n", pool("verify_if_given", two),
			"\t@staff_here not path / /enroll /enroll/key /api/* /static/* /look/* /media/* /healthz\n\trespond @staff_here 404\n", "@kiosk_elsewhere", "203.0.113.0/24", "\treverse_proxy unix/",
		}, []string{"@staff_elsewhere", "@kiosk_here", one.Certificate, "198.51.100.0/24", "redir", "abort"}},
		{"the site of every other name", other, []string{"\nhttps:// {\n", policy + "\t}\n\tabort"}, []string{"client_auth", "reverse_proxy"}},
	} {
		for _, want := range c.has {
			if !strings.Contains(c.site, want) {
				t.Errorf("%s lacks %q:\n%s", c.what, want, c.site)
			}
		}
		for _, absent := range c.lacks {
			if strings.Contains(c.site, absent) {
				t.Errorf("%s contains %q:\n%s", c.what, absent, c.site)
			}
		}
	}
	if !strings.Contains(rest, health) || strings.Count(text, policy) != 4 || strings.Contains(text, "@stranger") ||
		!strings.Contains(text, "\t@listed host admin.example.com kiosk.example.com staff.example.com\n") {
		t.Errorf("separate hostnames lack the health route's site, the TLS choices in each site, or the listed names on port 80:\n%s", text)
	}
	// Without a hostname that requires a certificate, the health route needs
	// no name of its own.
	split.AdminClients = ClientsOptional
	if text := split.Caddyfile(); strings.Contains(text, "https://localhost") || strings.Count(text, policy) != 3 {
		t.Errorf("separate hostnames without a required certificate:\n%s", text)
	}
	// A site whose trust is empty, which no clean choices are, is written
	// with an empty pool, which Caddy refuses, and never without one, which
	// Caddy would verify against the system's roots.
	shared.Authorities = nil
	if text := shared.Caddyfile(); !strings.Contains(text, "\t\t\ttrust_pool inline {\n\t\t\t}\n") {
		t.Errorf("a site without a trusted authority is not written with an empty pool:\n%s", text)
	}
}

// A browser can be shut out by hostnames that are given to one audience and
// by a certificate that is asked for or no longer trusted, and by nothing
// that only adds to what is accepted.
func TestHostnameAndClientCertificateChangesThatNarrow(t *testing.T) {
	t.Parallel()
	one, two := anchor(t, "Example Client CA 1", nil), anchor(t, "Example Client CA 2", nil)
	both := func(a Authority) Authority {
		a.Shared, a.Admin, a.Kiosk = true, true, true
		return a
	}
	policy := func(w Web) Effective {
		t.Helper()
		clean, err := w.Clean()
		if err != nil {
			t.Fatal(err)
		}
		e, err := clean.Resolve(Capabilities{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	shared := func(mode string, trust ...Authority) Web {
		w := listed("admin.example.com", "kiosk.example.com")
		w.Clients, w.Authorities = mode, trust
		return w
	}
	split := func(staff, guests string, trust ...Authority) Web {
		return separate(func(w *Web) { w.AdminClients, w.KioskClients, w.Authorities = staff, guests, trust })
	}
	const (
		moved     = "requests to the staff pages under a Kiosk hostname, and to the kiosk under an Administration hostname"
		staffNeed = "connections to the staff pages without a certificate from a trusted CA"
		kioskNeed = "connections to the kiosk without a certificate from a trusted CA"
		staffHeld = "connections to the staff pages that present a certificate from no trusted CA"
		kioskHeld = "connections to the kiosk that present a certificate from no trusted CA"
	)
	for _, c := range []struct {
		what      string
		was, next Web
		lost      []string
	}{
		{"nothing changes", shared(ClientsRequired, both(one)), shared(ClientsRequired, both(one)), nil},
		{"hostnames are separated", shared(""), split("", ""), []string{moved}},
		{"a hostname moves to the other audience", split("", ""), separate(func(w *Web) {
			w.AdminNames, w.KioskNames = []string{"kiosk.example.com"}, []string{"admin.example.com"}
		}), []string{moved}},
		{"hostnames are shared again", split("", ""), shared(""), nil},
		{"separate hostnames stay as they are", split("", ""), split("", ""), nil},
		{"the staff pages get one more hostname", split("", ""), separate(func(w *Web) {
			w.Names, w.AdminNames = append(w.Names, "staff.example.com"), append(w.AdminNames, "staff.example.com")
		}), []string{moved}},
		{"the kiosk gets one more hostname", split("", ""), separate(func(w *Web) {
			w.Names, w.KioskNames = append(w.Names, "tablet.example.com"), append(w.KioskNames, "tablet.example.com")
		}), []string{moved}},
		{"certificates become optional", shared(""), shared(ClientsOptional, both(one)), []string{staffHeld, kioskHeld}},
		{"certificates become required", shared(""), shared(ClientsRequired, both(one)), []string{staffNeed, kioskNeed}},
		{"optional becomes required", shared(ClientsOptional, both(one)), shared(ClientsRequired, both(one)), []string{staffNeed, kioskNeed}},
		{"required becomes optional", shared(ClientsRequired, both(one)), shared(ClientsOptional, both(one)), nil},
		{"certificates are no longer asked for", shared(ClientsRequired, both(one)), shared("", both(one)), nil},
		{"an authority is added", shared(ClientsRequired, both(one)), shared(ClientsRequired, both(one), both(two)), nil},
		{"an authority is removed", shared(ClientsRequired, both(one), both(two)), shared(ClientsRequired, both(two)), []string{staffNeed, kioskNeed}},
		{"an authority is removed where certificates are optional", shared(ClientsOptional, both(one), both(two)), shared(ClientsOptional, both(two)), []string{staffHeld, kioskHeld}},
		{"an authority is replaced", shared(ClientsRequired, both(one)), shared(ClientsRequired, both(two)), []string{staffNeed, kioskNeed}},
		{"the staff pages alone require one", split("", "", both(one)), split(ClientsRequired, "", both(one)), []string{staffNeed}},
		{"the kiosk alone verifies one", split(ClientsRequired, "", both(one)), split(ClientsRequired, ClientsOptional, both(one)), []string{kioskHeld}},
		{"separated, and the staff pages require one", shared(""), split(ClientsRequired, "", both(one)), []string{moved, staffNeed}},
		{"an authority that is trusted nowhere is removed", shared("", one, both(two)), shared("", both(two)), nil},
	} {
		was, next := policy(c.was), policy(c.next)
		if lost := was.Lost(next); !slices.Equal(lost, c.lost) || was.Narrows(next) != (len(c.lost) > 0) {
			t.Errorf("%s: lost %q, want %q", c.what, lost, c.lost)
		}
	}
	// The policy names who must present a certificate, and the authorities
	// by fingerprint alone.
	e := policy(split(ClientsRequired, "", both(one), two))
	if !e.Split || !slices.Equal(e.StaffNames, []string{"admin.example.com"}) || !slices.Equal(e.KioskNames, []string{"kiosk.example.com"}) ||
		e.StaffClients != ClientsRequired || e.KioskClients != "" || !slices.Equal(e.StaffTrust, []string{Print(one.Certificate)}) || e.KioskTrust != nil {
		t.Errorf("the policy of separate hostnames: %+v", e)
	}
	if e := policy(shared(ClientsOptional, both(one))); e.Split || e.StaffNames != nil || e.StaffClients != ClientsOptional || e.KioskClients != ClientsOptional ||
		!slices.Equal(e.StaffTrust, e.KioskTrust) || len(e.StaffTrust) != 1 {
		t.Errorf("the policy of shared hostnames: %+v", e)
	}
}

// One certificate serves every hostname, so separate hostnames are refused
// until it covers each, by the page, by the root job and for a certificate
// that is offered later.
func TestSeparateHostnamesNeedACertificateForEachName(t *testing.T) {
	t.Parallel()
	single, err := certs.SelfSigned([]string{"admin.example.com"}, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	double, err := certs.SelfSigned([]string{"admin.example.com", "kiosk.example.com"}, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	wild, err := certs.SelfSigned([]string{"*.example.com"}, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	clean, err := separate(nil).Clean()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := clean.Resolve(Capabilities{}, single.Leaf); err == nil || !strings.Contains(err.Error(), "does not cover kiosk.example.com.") ||
		!strings.Contains(err.Error(), "TLS Certificate page") {
		t.Errorf("separate hostnames with a certificate for one: %v, want the other named and the remedy", err)
	}
	for what, bundle := range map[string]*certs.Bundle{"both names": double, "a wildcard": wild} {
		if _, err := clean.Resolve(Capabilities{}, bundle.Leaf); err != nil {
			t.Errorf("separate hostnames with a certificate for %s: %v", what, err)
		}
	}
	if _, err := clean.Resolve(Capabilities{}, nil); err != nil {
		t.Errorf("separate hostnames before the certificate is known: %v", err)
	}
	shared := listed("admin.example.com", "kiosk.example.com")
	if _, err := shared.Resolve(Capabilities{}, single.Leaf); err != nil || shared.Uncovered(single.Leaf) != nil {
		t.Errorf("shared hostnames with a certificate for one: %v, want them saved as before", err)
	}

	desk := openDesk(t)
	if err := desk.SaveWeb(clean); err != nil {
		t.Fatal(err)
	}
	serial := desk.Request().Serial
	if err := desk.Offer(single); err == nil || !strings.Contains(err.Error(), "does not cover kiosk.example.com") || desk.Request().Serial != serial {
		t.Errorf("a certificate for one of the separate hostnames was offered: %v", err)
	}
	if err := desk.Offer(double); err != nil || desk.Request().Serial != serial+1 {
		t.Errorf("a certificate for both hostnames: %v", err)
	}
}

// An order from Let's Encrypt names one hostname, so it is saved beside
// shared hostnames alone, whichever of the two is asked for first.
func TestSeparateHostnamesAndLetsEncryptRefuseEachOther(t *testing.T) {
	t.Parallel()
	clean, err := separate(nil).Clean()
	if err != nil {
		t.Fatal(err)
	}
	order := ACME{Name: "admin.example.com", Method: MethodPersist}

	desk := openDesk(t)
	if err := desk.SaveACME(order); err != nil {
		t.Fatal(err)
	}
	serial := desk.Request().Serial
	if err := desk.SaveWeb(clean); err != SplitOrdered || desk.Request().Web.Split || desk.Request().Serial != serial {
		t.Errorf("separate hostnames beside an order: %v, want them refused and nothing saved", err)
	}
	if err := desk.SaveACME(ACME{}); err != nil {
		t.Fatal(err)
	}
	if err := desk.SaveWeb(clean); err != nil {
		t.Errorf("separate hostnames once Let's Encrypt is off: %v", err)
	}
	serial = desk.Request().Serial
	if err := desk.SaveACME(order); err != SplitOrdered || desk.Request().ACME.Name != "" || desk.Request().Serial != serial {
		t.Errorf("an order beside separate hostnames: %v, want it refused and nothing saved", err)
	}
	for _, page := range []string{"Web Server page", "TLS Certificate page"} {
		if !strings.Contains(string(SplitOrdered), page) {
			t.Errorf("the refusal does not name the %s: %s", page, SplitOrdered)
		}
	}
	// A request that holds both all the same is read, and the root job
	// decides what becomes of it.
	text := `{"version":3,"serial":2,"web":{"groups":["x25519"],"restrict":true,"strict_sni":true,"names":["admin.example.com","kiosk.example.com"],` +
		`"split":true,"admin_names":["admin.example.com"],"kiosk_names":["kiosk.example.com"]},"updates":{"days":[]},"acme":{"name":"admin.example.com"}}`
	if _, err := ReadRequest([]byte(text)); err != nil {
		t.Errorf("a request with both: %v, want it read", err)
	}
}

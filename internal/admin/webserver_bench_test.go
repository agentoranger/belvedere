package admin

// The Web Server page of a busy installation: separate hostnames, networks
// for both audiences and client CA certificates in force, with the root
// job's proof, the configuration it copied and the certificate it serves.
// The page is read, a narrowing change is previewed, and one is saved; the
// page is also read on a new installation, which has no request file. Each
// reports its rendered size as page-bytes.
//
//	go test -run '^$' -bench WebServer ./internal/admin

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/system"
)

func BenchmarkWebServer(b *testing.B) {
	f := setup(b)
	session := f.signIn()
	f.installCaddy("v2.11.9-go1.27.5+v4_7b9623a3")
	names := []string{"visitor.example.com", "kiosk.example.com", "tablet.example.com"}
	served, err := certs.SelfSigned(names, "", f.now)
	if err != nil {
		b.Fatal(err)
	}
	f.rootServes(served)

	busy := system.Defaults().Web
	busy.HTTP3, busy.Restrict, busy.StrictSNI, busy.Names = true, true, true, names
	busy.Split, busy.AdminNames, busy.KioskNames = true, names[:1], names[1:]
	busy.AdminRestrict, busy.AdminNetworks = true, []string{"192.0.2.0/24", "2001:db8::/32"}
	busy.KioskRestrict, busy.KioskNetworks = true, []string{"198.51.100.0/24", "203.0.113.0/24"}
	busy.AdminClients, busy.KioskClients = system.ClientsOptional, system.ClientsRequired
	form := url.Values{
		"tls": {"1.3"}, "group": busy.Groups, "pqc": {"prefer"}, "compress": busy.Compress, "http": {""}, "http3": {"on"},
		"versions": {"1"}, "http1": {"on"}, "http2": {"on"}, "hsts": {"on"}, "hsts_age": {"31536000"},
		"restrict": {"on"}, "strict_sni": {"on"}, "names": {strings.Join(names, "\n")},
		"split": {"on"}, "admin_names": {names[0]}, "kiosk_names": {strings.Join(names[1:], "\n")},
		"admin_access": {"restrict"}, "admin_networks": {strings.Join(busy.AdminNetworks, "\n")},
		"kiosk_access": {"restrict"}, "kiosk_networks": {strings.Join(busy.KioskNetworks, "\n")},
		"clients": {""}, "admin_clients": {busy.AdminClients}, "kiosk_clients": {busy.KioskClients},
	}
	for range 2 {
		authority, _ := newAuthority(b, f.now)
		trusted := system.Trust(authority)
		trusted.Admin, trusted.Kiosk = true, true
		busy.Authorities = append(busy.Authorities, trusted)
		form.Add("ca_admin", system.Print(trusted.Certificate))
		form.Add("ca_kiosk", system.Print(trusted.Certificate))
	}
	if err := f.system.SaveWeb(busy); err != nil {
		b.Fatal(err)
	}
	// The root job answers with the choices in force as it stored them, its
	// proof and the configuration it wrote for them.
	active := f.system.Request().Web
	f.rootStatus(system.Status{Zone: "America/New_York", Web: system.WebState{
		Capabilities: system.Capabilities{Caddy: "v2.11.9", Go: "go1.27.5", Suites: system.Values(system.Suites), At: f.now,
			Groups: []string{"x25519mlkem768", "x25519", "secp256r1", "secp384r1", "secp521r1"}},
		Active: &active,
		Verified: &system.Verification{At: f.now, Version: "TLS 1.3", Group: "X25519MLKEM768", Suite: "TLS_AES_128_GCM_SHA256",
			Fingerprint: strings.Repeat("ab", 32), Checks: 24, Requests: 18, QUIC: system.QUICPassed},
	}})
	if err := os.WriteFile(filepath.Join(f.answers, system.ConfigFile), []byte(active.Caddyfile()), 0o644); err != nil {
		b.Fatal(err)
	}

	// The change takes a key exchange group and a Kiosk hostname away, which
	// a browser must confirm.
	narrowed := url.Values{}
	for name, values := range form {
		narrowed[name] = values
	}
	narrowed["group"] = busy.Groups[:len(busy.Groups)-1]
	narrowed["names"], narrowed["kiosk_names"] = []string{strings.Join(names[:2], "\n")}, names[1:2]
	previewed := url.Values{"preview": {"1"}}
	for name, values := range narrowed {
		previewed[name] = values
	}

	// A new installation serves the defaults, and nothing was saved on it.
	fresh := setup(b)
	defaults := system.Defaults().Web
	fresh.rootStatus(system.Status{Zone: "America/New_York", Web: system.WebState{Capabilities: system.Capabilities{Caddy: "v2.11.9"}, Active: &defaults}})
	fresh.rootServes(served)

	for _, c := range []struct {
		name    string
		on      *fixture
		session map[string]string
		method  string
		form    url.Values
		wants   []string
	}{
		{"page", f, session, "GET", nil, []string{"<dt>Negotiated</dt>", "tablet.example.com"}},
		{"preview", f, session, "POST", previewed, []string{"Successfully generated a preview", "<span>requests for tablet.example.com</span>",
			"A tablet without an installed client certificate cannot open the kiosk."}},
		{"saved", f, session, "POST", narrowed, []string{"Successfully saved the settings.", "No longer accepted: requests for tablet.example.com.",
			"A tablet without an installed client certificate cannot open the kiosk."}},
		{"page_new", fresh, fresh.signIn(), "GET", nil, []string{`<option value="31536000" selected>1 year</option>`}},
	} {
		b.Run(c.name, func(b *testing.B) {
			var last *httptest.ResponseRecorder
			for b.Loop() {
				last = c.on.request(c.method, "/admin/web", c.session, c.form)
				if last.Code != http.StatusOK {
					b.Fatalf("%s /admin/web: status %d: %s", c.method, last.Code, last.Body)
				}
			}
			// Outside the timed work: the answer is the one that the case names.
			b.StopTimer()
			body := last.Body.String()
			for _, want := range c.wants {
				if !strings.Contains(body, want) {
					b.Errorf("the answer lacks %q", want)
				}
			}
			b.ReportMetric(float64(len(body)), "page-bytes")
		})
	}
}

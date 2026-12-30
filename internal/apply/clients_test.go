package apply

import (
	"crypto/tls"
	"crypto/x509"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/system"
)

// hosted is how the test's web server answers one server name: which
// audience's paths, and with which client authentication.
type hosted struct {
	staff, kiosk bool
	clients      tls.ClientAuthType
	// curves are its key exchange groups, where they are not the server's.
	curves []tls.CurveID
	// down makes its health route answer 503.
	down bool
	// health makes it answer the health route alone and hang up on every
	// other path, as the name kept for the container's own checks does.
	health bool
}

// The root job holds no client certificate that the web server trusts. It
// proves each hostname's audience and its client authentication from the
// outside: what is refused without a certificate and with a stranger's.
func TestVerifyChecksSeparateHostnamesAndClientCertificates(t *testing.T) {
	t.Parallel()
	bundle, err := certs.SelfSigned([]string{"admin.example.com", "kiosk.example.com"}, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	ca := newCA(t, "Test Clients")
	pool := x509.NewCertPool()
	pool.AddCert(ca.root)
	authority := func() system.Authority { return system.Trust(ca.root) }
	split := func(w *system.Web) {
		w.Split, w.AdminNames, w.KioskNames = true, []string{"admin.example.com"}, []string{"kiosk.example.com"}
	}
	shared := func(mode string) func(*system.Web) {
		return func(w *system.Web) {
			a := authority()
			a.Shared = true
			w.Clients, w.Authorities = mode, []system.Authority{a}
		}
	}
	each := func(admin, kiosk string) func(*system.Web) {
		return func(w *system.Web) {
			split(w)
			a := authority()
			a.Admin, a.Kiosk = admin != "", kiosk != ""
			w.AdminClients, w.KioskClients, w.Authorities = admin, kiosk, []system.Authority{a}
		}
	}
	const none, given, required, anyone = tls.NoClientCert, tls.VerifyClientCertIfGiven, tls.RequireAndVerifyClientCert, tls.RequireAnyClientCert
	both := func(mode tls.ClientAuthType) map[string]hosted {
		return map[string]hosted{"admin.example.com": {staff: true, kiosk: true, clients: mode}, "kiosk.example.com": {staff: true, kiosk: true, clients: mode},
			system.HealthHost: {health: true}}
	}
	apart := func(admin, kiosk hosted) map[string]hosted {
		admin.staff, kiosk.kiosk = true, true
		return map[string]hosted{"admin.example.com": admin, "kiosk.example.com": kiosk, system.HealthHost: {health: true}}
	}
	for _, c := range []struct {
		what    string
		edit    func(*system.Web)
		sites   map[string]hosted
		host    string
		problem string
	}{
		{"separate hostnames", split, apart(hosted{}, hosted{}), "admin.example.com", ""},
		{"the kiosk answered under a hostname of the staff pages", split, apart(hosted{kiosk: true}, hosted{}), "admin.example.com",
			"A request to the kiosk under the hostname admin.example.com, which serves the other audience alone, was answered with 200, not with 404."},
		{"the staff pages answered under a hostname of the kiosk", split, apart(hosted{}, hosted{staff: true}), "admin.example.com",
			"A request to the staff pages under the hostname kiosk.example.com, which serves the other audience alone, was answered with 200, not with 404."},
		{"a group that the policy leaves out, under the kiosk's hostname alone", split,
			apart(hosted{}, hosted{curves: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}}), "admin.example.com",
			"Under the hostname kiosk.example.com: A client that offers only secp521r1 connected, which the policy does not allow."},
		{"certificates required", shared(system.ClientsRequired), both(required), system.HealthHost, ""},
		{"certificates required, but none asked for", shared(system.ClientsRequired), both(none), system.HealthHost,
			"A client without a certificate was answered with 200 under the hostname admin.example.com, not refused."},
		{"certificates required, but optional", shared(system.ClientsRequired), both(given), system.HealthHost,
			"A client without a certificate was answered with 200 under the hostname admin.example.com, not refused."},
		{"certificates required, but any accepted", shared(system.ClientsRequired), both(anyone), system.HealthHost,
			"A client with a certificate that no trusted authority issued was answered with 200 under the hostname admin.example.com, not refused."},
		{"certificates optional", shared(system.ClientsOptional), both(given), "admin.example.com", ""},
		{"certificates optional, but required", shared(system.ClientsOptional), both(required), "admin.example.com",
			"The health route was not answered over HTTP/1.1 through the verified connection."},
		{"optional for the kiosk, but required", each(system.ClientsRequired, system.ClientsOptional), apart(hosted{clients: required}, hosted{clients: required}), system.HealthHost,
			"A client without a certificate was refused under the hostname kiosk.example.com, where a certificate is optional."},
		{"certificates optional, but not verified", shared(system.ClientsOptional), both(none), "admin.example.com",
			"A client with a certificate that no trusted authority issued was answered with 200 under the hostname admin.example.com, not refused."},
		{"optional for the kiosk, whose hostname answers that the service is down", each("", system.ClientsOptional), apart(hosted{}, hosted{clients: given, down: true}), "admin.example.com",
			"A client without a certificate was answered with 503 under the hostname kiosk.example.com, where a certificate is optional."},
		{"required of the staff pages alone", each(system.ClientsRequired, ""), apart(hosted{clients: required}, hosted{}), system.HealthHost, ""},
		{"required of the kiosk, optional for the staff pages", each(system.ClientsOptional, system.ClientsRequired),
			apart(hosted{clients: given}, hosted{clients: required}), system.HealthHost, ""},
		{"required of the staff pages, but served to the kiosk's hostname", each(system.ClientsRequired, ""), apart(hosted{}, hosted{clients: required}), system.HealthHost,
			"A client without a certificate was answered with 200 under the hostname admin.example.com, not refused."},
		{"required of the kiosk alone, and of the staff pages all the same", each("", system.ClientsRequired),
			apart(hosted{clients: required}, hosted{clients: required}), system.HealthHost,
			"A request to the kiosk under the hostname admin.example.com, which serves the other audience alone, was answered with 0, not with 404."},
		{"the name of the health check answering pages", shared(system.ClientsRequired),
			map[string]hosted{"admin.example.com": {staff: true, kiosk: true, clients: required}, "kiosk.example.com": {staff: true, kiosk: true, clients: required},
				system.HealthHost: {staff: true, kiosk: true}}, system.HealthHost,
			"The hostname of the health check, localhost, answered a request for /admin/login with 200. It must answer the health route alone."},
	} {
		t.Run(c.what, func(t *testing.T) {
			t.Parallel()
			wanted := system.Defaults().Web
			wanted.Restrict, wanted.StrictSNI, wanted.Names = true, true, []string{"admin.example.com", "kiosk.example.com"}
			c.edit(&wanted)
			choices, err := wanted.Clean()
			if err != nil {
				t.Fatal(err)
			}
			s := server{tls: &tls.Config{MinVersion: tls.VersionTLS13, ClientCAs: pool, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}}, sites: c.sites, listed: []string{"admin.example.com", "kiosk.example.com", system.HealthHost}, strict: true, hsts: []string{choices.StrictTransport()}}
			s.start(t, bundle)
			next, err := choices.Resolve(system.Capabilities{}, bundle.Leaf)
			if err != nil {
				t.Fatal(err)
			}
			e := expected(choices, next, append(chainOf(Paths{}), bundle.Leaf))
			if e.Host != c.host {
				t.Errorf("the health route is asked under %q, want %q", e.Host, c.host)
			}
			e.Address, e.Plain, e.Current = s.https, s.plain, true
			p := &prober{ctx: t.Context(), e: e}
			if problem := p.run(&system.Verification{}); problem != c.problem {
				t.Errorf("the problem is %q, want %q", problem, c.problem)
			}
		})
	}
}

// Port 80 is asked under a hostname that the web server answers as a site,
// and under the health route's where the expectation names no site.
func TestPort80IsAskedUnderAListedHostname(t *testing.T) {
	t.Parallel()
	if host := (&prober{e: expect{Host: "visitor.example.com"}}).listed(); host != "visitor.example.com" {
		t.Errorf("without a site, port 80 is asked under %q, want the health route's name", host)
	}
	if host := (&prober{e: expect{Host: system.HealthHost, Sites: []site{{Host: "admin.example.com"}}}}).listed(); host != "admin.example.com" {
		t.Errorf("with a site, port 80 is asked under %q, want the site's name", host)
	}
}

// A stranger's certificate is one that a web server asking for client
// certificates is shown, whichever authorities it names.
func TestStrangerPresentsACertificateOfNoAuthority(t *testing.T) {
	t.Parallel()
	unknown, err := stranger()
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(unknown.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if now := time.Now(); cert.IsCA || now.Before(cert.NotBefore) || now.After(cert.NotAfter) || len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth ||
		!strings.Contains(cert.Subject.String(), "verification") {
		t.Errorf("the stranger's certificate is %+v, want a client's, valid now, of no authority", cert.Subject)
	}
}

// separated returns a box whose installed certificate covers a hostname for
// each audience, and choices that separate the two and require a client
// certificate of the staff pages, issued by the returned authority.
func separated(t *testing.T) (*box, system.Web, *testCA) {
	t.Helper()
	b := newBox(t)
	bundle, err := certs.SelfSigned([]string{"admin.example.com", "kiosk.example.com"}, "", noon)
	if err != nil {
		t.Fatal(err)
	}
	certificate, key, err := bundle.PEM()
	if err != nil {
		t.Fatal(err)
	}
	b.write(b.paths.Certificate, string(certificate))
	b.write(b.paths.Key, string(key))
	ca := newCA(t, "Test Clients")
	web := system.Defaults().Web
	web.Restrict, web.StrictSNI, web.Names = true, true, []string{"admin.example.com", "kiosk.example.com"}
	web.Split, web.AdminNames, web.KioskNames = true, []string{"admin.example.com"}, []string{"kiosk.example.com"}
	trusted := system.Trust(ca.root)
	trusted.Admin = true
	web.AdminClients, web.Authorities = system.ClientsRequired, []system.Authority{trusted}
	return b, web, ca
}

// Hostnames that are separated and a client certificate that is required
// both refuse what was answered, so they wait for a browser on the staff
// pages. The trusted certificates are part of the one configuration file,
// which the journal holds, so an undone change restores the earlier trust.
func TestSeparateHostnamesAndClientCertificatesWaitForABrowser(t *testing.T) {
	t.Parallel()
	b, web, ca := separated(t)
	b.run(noon)
	open := b.config()
	b.save(web)
	ran := b.run(noon.Add(time.Minute))
	first, status := b.config(), b.desk.Status()
	trusted := "trust_der " + system.Trust(ca.root).Certificate
	for _, want := range []string{"https://admin.example.com {", "https://kiosk.example.com {", "https://" + system.HealthHost + " {", "mode require_and_verify", trusted} {
		if !strings.Contains(first, want) {
			t.Errorf("the configuration lacks %q", want)
		}
	}
	if !strings.HasSuffix(ran, "rc-service caddy restart") || status.Web.Pending == nil || status.Problem != "" || b.asked != system.HealthHost {
		t.Fatalf("separate hostnames with a required certificate ran %q, asked the health route under %q and left %+v; want a restart, the name kept for the health check, and the change waiting",
			ran, b.asked, status)
	}
	// The proof asks the health route under the name kept for it, and each
	// group of hostnames under a name of its own.
	proved := b.proved[len(b.proved)-1]
	if want := []site{{Host: "admin.example.com", Staff: true, Clients: system.ClientsRequired}, {Host: "kiosk.example.com", Kiosk: true}}; proved.Host != system.HealthHost ||
		!slices.Equal(proved.Sites, want) {
		t.Errorf("the proof asked under %q for the sites %+v, want %q and %+v", proved.Host, proved.Sites, system.HealthHost, want)
	}
	if active := status.Web.Active; active == nil || !active.Split || active.AdminClients != system.ClientsRequired || len(active.Authorities) != 1 {
		t.Errorf("the choices in force are %+v, want the separated hostnames and the required certificate", active)
	}

	// Nobody confirms: the configuration without the trust is back.
	b.run(noon.Add(5 * time.Minute))
	if status := b.desk.Status(); b.config() != open || strings.Contains(b.config(), "client_auth") || status.Web.Pending != nil || status.Web.Active.Split ||
		!strings.Contains(status.Problem, "no browser confirmed it within 3 minutes. The previous settings were restored.") {
		t.Fatalf("the run after the deadline left %+v with %q, want the earlier configuration and choices, and the problem", status.Web, status.Problem)
	}

	// Confirmed, it stays. A second authority beside the first is a change
	// that refuses nothing, and needs no browser.
	b.save(web)
	b.run(noon.Add(6 * time.Minute))
	if err := b.desk.Confirm(b.desk.Status().Web.Pending.Serial); err != nil {
		t.Fatal(err)
	}
	b.run(noon.Add(7 * time.Minute))
	next := newCA(t, "Test Clients")
	second := system.Trust(next.root)
	second.Admin = true
	web.Authorities = append(web.Authorities, second)
	b.save(web)
	b.run(noon.Add(8 * time.Minute))
	rotating := b.config()
	if status := b.desk.Status(); status.Web.Pending != nil || status.Problem != "" || !strings.Contains(rotating, trusted) || !strings.Contains(rotating, "trust_der "+second.Certificate) {
		t.Fatalf("a second trusted authority left %+v waiting with %q, want it in force beside the first at once", status.Web.Pending, status.Problem)
	}
	// Ending the trust in the first refuses its certificates, and waits.
	web.Authorities = web.Authorities[1:]
	b.save(web)
	b.run(noon.Add(9 * time.Minute))
	if status := b.desk.Status(); status.Web.Pending == nil || strings.Contains(b.config(), trusted) {
		t.Fatalf("removing a trusted authority left %+v waiting, want the change in force until a browser confirms it", status.Web.Pending)
	}
	// A web server that answers without a certificate does not serve the
	// choices: the change is undone at once, and the earlier trust is back.
	b.run(noon.Add(14 * time.Minute))
	if b.config() != rotating {
		t.Fatal("the unconfirmed removal of an authority was not undone")
	}
	web.KioskClients, web.Authorities[0].Kiosk = system.ClientsRequired, true
	b.save(web)
	b.wrong = "A client without a certificate was answered with 200 under the hostname kiosk.example.com, not refused."
	b.run(noon.Add(15 * time.Minute))
	if status := b.desk.Status(); b.config() != rotating || b.serves != rotating || !strings.Contains(status.Problem, b.wrong) ||
		!strings.Contains(status.Problem, "The previous settings were restored") || status.Web.Active.KioskClients != "" {
		t.Errorf("a required certificate that is not asked for: %q with %+v in force, want the change undone", status.Problem, status.Web.Active)
	}
}

// A run cut off while the configuration with new trust was being installed
// leaves the journal's copy, and the next run restores it: no authority is
// trusted that the choices in force do not name.
func TestInterruptedChangeOfTrustIsUndone(t *testing.T) {
	t.Parallel()
	b, web, _ := separated(t)
	b.save(web)
	b.run(noon)
	if err := b.desk.Confirm(b.desk.Status().Web.Pending.Serial); err != nil {
		t.Fatal(err)
	}
	b.run(noon.Add(time.Minute))
	good := b.config()
	other := system.Trust(newCA(t, "Another Authority").root)
	other.Admin = true
	wider := web
	wider.Authorities = []system.Authority{other}
	config := filepath.Join(b.paths.Web, configFile)
	if _, _, err := begin(b.paths, &state{}, 9, wider, []kept{{Path: config}}); err != nil {
		t.Fatal(err)
	}
	b.write(config, strings.ReplaceAll(good, web.Authorities[0].Certificate, other.Certificate))
	ran := b.run(noon.Add(2 * time.Minute))
	if !strings.Contains(ran, "rc-service caddy restart") || b.config() != good || strings.Contains(b.config(), other.Certificate) ||
		!strings.Contains(b.desk.Status().Problem, "it was interrupted. The previous settings were restored.") {
		t.Errorf("the run after an interrupted change of trust ran %q with %q; want a restart, the earlier trust restored and the problem", ran, b.desk.Status().Problem)
	}
}

// The root job reads the installed certificate itself: hostnames are not
// separated under a certificate that leaves one of them without its name.
func TestRootJobRefusesSeparateHostnamesThatTheCertificateDoesNotCover(t *testing.T) {
	t.Parallel()
	b, web, _ := separated(t)
	bundle, err := certs.SelfSigned([]string{"admin.example.com"}, "", noon)
	if err != nil {
		t.Fatal(err)
	}
	certificate, _, _ := bundle.PEM()
	b.write(b.paths.Certificate, string(certificate))
	b.run(noon)
	config := b.config()
	b.save(web)
	ran := b.run(noon.Add(time.Minute))
	if status := b.desk.Status(); strings.Contains(ran, "restart") || b.config() != config || status.Web.Pending != nil ||
		!strings.Contains(status.Problem, "The certificate does not cover kiosk.example.com. Separate hostnames require one certificate that covers every listed hostname.") {
		t.Errorf("separate hostnames under a certificate for one of them ran %q and reported %q, want nothing changed and the reason", ran, status.Problem)
	}
}

// A certificate from Let's Encrypt names one hostname. A request that
// separates the hostnames beside such an order changes nothing, also when the
// service wrote it all the same, and no certificate is ordered while the
// hostnames are separate.
func TestRootJobRefusesSeparateHostnamesBesideLetsEncrypt(t *testing.T) {
	t.Parallel()
	b, _ := acmeBox(t)
	_, web, _ := separated(t)
	web.AdminClients, web.Authorities = "", nil
	if err := b.desk.SaveWeb(web); err != nil {
		t.Fatal(err)
	}
	if err := b.desk.SaveACME(system.ACME{Name: acmeName, Method: system.MethodHTTP}); err != system.SplitOrdered {
		t.Errorf("an order saved beside separate hostnames: %v, want it refused for them", err)
	}
	b.run(noon)
	if err := b.desk.Confirm(b.desk.Status().Web.Pending.Serial); err != nil {
		t.Fatal(err)
	}
	b.run(noon.Add(time.Minute))
	// Separate already, they stay so, and the step for Let's Encrypt says
	// why it orders nothing.
	request := b.desk.Request()
	request.Serial++
	request.ACME = system.ACME{Name: acmeName, Method: system.MethodHTTP, Test: request.Serial}
	b.write(filepath.Join(b.paths.Data, system.Folder, system.RequestFile), marshal(t, request))
	if ran, status := b.run(noon.Add(2*time.Minute)), b.desk.Status(); strings.Contains(ran, startedRun) || status.Problem != "" || !status.Web.Active.Split ||
		status.ACME.Ready != "The Web Server page separates the Administration and Kiosk hostnames, which one certificate must cover. A certificate is ordered here for one hostname." {
		t.Errorf("an order beside separate hostnames ran %q, is ready %q, with the problem %q", ran, status.ACME.Ready, status.Problem)
	}

	// With an order in force first, the hostnames are not separated.
	b, _ = acmeBox(t)
	b.acme(system.ACME{Name: acmeName, Method: system.MethodHTTP})
	if err := b.desk.SaveWeb(web); err != system.SplitOrdered {
		t.Errorf("separate hostnames saved beside an order: %v, want them refused for it", err)
	}
	b.run(noon)
	config := b.config()
	request = b.desk.Request()
	request.Serial++
	request.Web = web
	b.write(filepath.Join(b.paths.Data, system.Folder, system.RequestFile), marshal(t, request))
	ran := b.run(noon.Add(time.Minute))
	if status := b.desk.Status(); strings.Contains(ran, "restart") || b.config() != config || status.Web.Active == nil || status.Web.Active.Split ||
		status.Problem != "Failed to apply the web server change: "+string(system.SplitOrdered) {
		t.Errorf("a request that separates the hostnames beside an order ran %q and reported %q, want nothing changed and the reason", ran, status.Problem)
	}
}

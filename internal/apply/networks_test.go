package apply

import (
	"crypto/tls"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/agentoranger/belvedere/internal/certs"
	"github.com/agentoranger/belvedere/internal/system"
)

// The root job has one address to ask from, the loopback address, so it
// proves each audience's networks by what that address must be answered.
func TestVerifyChecksTheNetworksOfEachAudience(t *testing.T) {
	t.Parallel()
	bundle, err := certs.SelfSigned([]string{"visitor.example.com"}, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	elsewhere, here := []string{"192.0.2.0/24", "2001:db8::/32"}, []string{"192.0.2.0/24", "127.0.0.0/8"}
	const refusedOpen = "from an address that its networks hold, or that no list restricts, was refused."
	for _, c := range []struct {
		what          string
		staff, guests []string
		denied        []string
		requests      int
		problem       string
	}{
		{"no restriction", nil, nil, []string{staffPath, kioskPath}, 0, ""},
		{"staff pages restricted to other networks", elsewhere, nil, []string{staffPath}, 2, ""},
		{"both restricted to other networks", elsewhere, elsewhere, []string{staffPath, kioskPath}, 2, ""},
		{"the kiosk restricted to other networks", nil, elsewhere, []string{kioskPath}, 2, ""},
		{"both restricted to networks with the loopback address", here, here, nil, 2, ""},
		{"a mapped loopback address in the list", []string{"::ffff:127.0.0.1"}, nil, nil, 2, ""},
		{"staff pages answered from a network that is not listed", elsewhere, nil, nil, 0,
			"A request to the staff pages from an address that is not listed was answered with 404, not refused with 403."},
		{"the kiosk answered from a network that is not listed", elsewhere, elsewhere, []string{staffPath}, 0,
			"A request to the kiosk from an address that is not listed was answered with 404, not refused with 403."},
		{"staff pages refused from a listed network", here, nil, []string{staffPath}, 0, "A request to the staff pages " + refusedOpen},
		{"the kiosk refused although only the staff pages are restricted", elsewhere, nil, []string{staffPath, kioskPath}, 0, "A request to the kiosk " + refusedOpen},
		{"staff pages refused although only the kiosk is restricted", nil, elsewhere, []string{staffPath, kioskPath}, 0, "A request to the staff pages " + refusedOpen},
	} {
		t.Run(c.what, func(t *testing.T) {
			t.Parallel()
			choices := system.Defaults().Web
			choices.AdminRestrict, choices.AdminNetworks = c.staff != nil, c.staff
			choices.KioskRestrict, choices.KioskNetworks = c.guests != nil, c.guests
			choices, err := choices.Clean()
			if err != nil {
				t.Fatal(err)
			}
			s := server{tls: &tls.Config{MinVersion: tls.VersionTLS13}, denied: c.denied}
			s.start(t, bundle)
			next, err := choices.Resolve(system.Capabilities{}, bundle.Leaf)
			if err != nil {
				t.Fatal(err)
			}
			e := expected(choices, next, append(chainOf(Paths{}), bundle.Leaf))
			e.Host, e.Address, e.Plain = "visitor.example.com", s.https, s.plain
			p := &prober{ctx: t.Context(), e: e}
			if problem := p.audiences(e.Sites[0]); problem != c.problem {
				t.Errorf("the problem is %q, want %q", problem, c.problem)
			}
			if c.problem == "" && (p.requests != c.requests || p.checks != c.requests) {
				t.Errorf("the proof made %d requests on %d connections, want %d, each on its own", p.requests, p.checks, c.requests)
			}
		})
	}
	// A server that cannot be asked proves nothing.
	choices := system.Defaults().Web
	choices.AdminRestrict, choices.AdminNetworks = true, elsewhere
	next, err := choices.Resolve(system.Capabilities{}, bundle.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	e := expected(choices, next, append(chainOf(Paths{}), bundle.Leaf))
	e.Host, e.Address = "visitor.example.com", refusing(t)
	if problem := (&prober{ctx: t.Context(), e: e}).audiences(e.Sites[0]); !strings.HasPrefix(problem, "The networks of the staff pages were not verified: ") {
		t.Errorf("without a server the problem is %q, want that the networks were not verified", problem)
	}
}

// refusing returns a loopback address with a port that refuses connections
// for as long as the test runs.
func refusing(t *testing.T) string {
	t.Helper()
	s := server{tls: &tls.Config{MinVersion: tls.VersionTLS13}, noPlain: true}
	bundle, err := certs.SelfSigned([]string{"visitor.example.com"}, "", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	s.start(t, bundle)
	return s.plain
}

func TestVerifyChecksWhereTheWebServerListens(t *testing.T) {
	t.Parallel()
	listening := func() string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		return ln.Addr().String()
	}
	open, other, shut := listening(), listening(), refusing(t)
	for _, c := range []struct {
		what       string
		open, shut []string
		problem    string
	}{
		{"nothing to check", nil, nil, ""},
		{"every address as selected", []string{open, other}, []string{shut}, ""},
		{"a selected address without a listener", []string{open, shut}, nil, "The web server does not listen on " + shut + ", which is among its listening addresses."},
		{"a listener on an address that is left out", []string{open}, []string{shut, other},
			"The web server listens on " + other + ", which is not among its listening addresses."},
	} {
		p := &prober{ctx: t.Context(), e: expect{Open: c.open, Shut: c.shut}}
		if problem := p.sockets(); problem != c.problem {
			t.Errorf("%s: the problem is %q, want %q", c.what, problem, c.problem)
		}
	}
	// Caddy does not start with an address that the server lacks, so the
	// proof names the address before it asks anything.
	v := verify(t.Context(), expect{Address: refusing(t), Missing: "192.0.2.99"})
	if !strings.HasPrefix(v.Problem, "The selected address 192.0.2.99 is not an address of this server") || v.Checks != 0 {
		t.Errorf("with a selected address that is gone the proof says %q after %d connections, want the address named and no connection", v.Problem, v.Checks)
	}
}

// The service refuses an address that is not the server's, and the root job
// does again: for a request written all the same, and for an address that is
// gone since. What is in force is then proven with the address named.
func TestSelectedAddressesMustBeTheServersOwn(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.local = []string{"192.0.2.5", "2001:db8::5"}
	b.run(noon)
	config := b.config()
	choices := system.Defaults().Web
	choices.Listen, choices.Addresses = system.ListenSelected, []string{"192.0.2.5", "192.0.2.99"}
	b.save(choices)
	ran := b.run(noon.Add(time.Minute))
	if status := b.desk.Status(); strings.Contains(ran, "restart") || b.config() != config || status.Web.Active == nil || status.Web.Active.Listen != "" ||
		status.Problem != "Failed to apply the web server change: 192.0.2.99 is not an address of this server. Select addresses that the Web Server page lists for this server." {
		t.Fatalf("a request with an address the server lacks ran %q and reported %q, want nothing changed and the reason", ran, status.Problem)
	}

	choices.Addresses = []string{"192.0.2.5"}
	b.save(choices)
	ran = b.run(noon.Add(2 * time.Minute))
	e := b.proved[len(b.proved)-1]
	if !strings.Contains(ran, "restart") || !strings.Contains(b.config(), "\tdefault_bind tcp4/127.0.0.1 tcp4/192.0.2.5\n") ||
		!slices.Equal(e.Open, []string{"192.0.2.5:443"}) || !slices.Equal(e.Shut, []string{"[2001:db8::5]:443"}) || e.Missing != "" {
		t.Fatalf("a request with the server's own address ran %q, and its proof expects %v open and %v shut; want it applied, 192.0.2.5 open and 2001:db8::5 shut",
			ran, e.Open, e.Shut)
	}
	// The change narrows, so it waits for a browser; the address is lost
	// meanwhile, and the next proof names it.
	b.local = []string{"2001:db8::5"}
	if err := b.desk.VerifyNow(); err != nil {
		t.Fatal(err)
	}
	b.run(noon.Add(3 * time.Minute))
	if e := b.proved[len(b.proved)-1]; e.Missing != "192.0.2.5" || len(e.Open) != 0 || !slices.Equal(e.Shut, []string{"[2001:db8::5]:443"}) {
		t.Errorf("after the address is gone the proof expects %q missing, %v open and %v shut; want 192.0.2.5 missing and nothing open", e.Missing, e.Open, e.Shut)
	}
}

// A selected address that the container loses is reported, and the report
// ends when the container has the address again, as the operator reference
// says to give it back. The choices are in force all the while, so nothing
// is restarted, and no save is needed to end a report that no longer holds.
func TestProblemOfAMissingAddressEndsWhenItReturns(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.local = []string{"192.0.2.5", "2001:db8::5"}
	b.run(noon)
	choices := system.Defaults().Web
	choices.Listen, choices.Addresses = system.ListenSelected, []string{"192.0.2.5"}
	b.save(choices)
	b.run(noon.Add(time.Minute))
	pending := b.desk.Status().Web.Pending
	if pending == nil {
		t.Fatal("the change to one address waits for no browser")
	}
	if err := b.desk.Confirm(pending.Serial); err != nil {
		t.Fatal(err)
	}
	b.run(noon.Add(2 * time.Minute))
	const gone = "Failed to apply the web server change: 192.0.2.5 is not an address of this server. Select addresses that the Web Server page lists for this server."
	b.local = []string{"2001:db8::5"}
	b.run(noon.Add(3 * time.Minute))
	b.run(noon.Add(4 * time.Minute))
	if status := b.desk.Status(); status.Problem != gone || status.Web.Active == nil || status.Web.Active.Listen != system.ListenSelected {
		t.Fatalf("while the selected address is gone: the problem %q and the choices %+v; want the address named and the choices still in force", status.Problem, status.Web.Active)
	}
	b.local = []string{"192.0.2.5", "2001:db8::5"}
	ran := b.run(noon.Add(5 * time.Minute))
	if status := b.desk.Status(); status.Problem != "" || strings.Contains(ran, "restart") {
		t.Errorf("once the address is back, the run ran %q and reports %q; want no restart and no problem", ran, status.Problem)
	}
}

// The health check asks under a name the web server answers. An IPv6 address
// stands in brackets where a URL or a Host header holds it, and without them
// where a TLS client names the server.
func TestCheckedHostOfAnIPv6Address(t *testing.T) {
	t.Parallel()
	choices := system.Defaults().Web
	choices.Names = []string{"[2001:DB8::5]", "visitor.example.com"}
	clean, err := choices.Clean()
	if err != nil {
		t.Fatal(err)
	}
	if host := checkedHost(clean); host != "localhost" {
		t.Errorf("without a restriction the host is %q, want localhost", host)
	}
	clean.Restrict = true
	if host := checkedHost(clean); host != "visitor.example.com" || bare(host) != host {
		t.Errorf("restricted to an IPv6 address and a name, the host is %q, want the name", host)
	}
	clean.Names = []string{"2001:db8::5", "2001:db8::6"}
	if host := checkedHost(clean); host != "[2001:db8::5]" || bare(host) != "2001:db8::5" {
		t.Errorf("restricted to IPv6 addresses alone, the host is %q and its server name %q, want [2001:db8::5] and 2001:db8::5", host, bare(host))
	}
}

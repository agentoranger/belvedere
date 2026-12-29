package system

import (
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// A list of networks holds addresses and CIDR ranges of both families in one
// canonical form, and nothing that only resembles one: what a list accepts
// decides who reaches the staff pages.
func TestNetworksAreCanonicalAddressesAndRanges(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		entry, want string
	}{
		{"192.0.2.7", "192.0.2.7"},
		{" 192.0.2.7\t", "192.0.2.7"},
		{"192.0.2.7/32", "192.0.2.7"},
		{"192.0.2.0/24", "192.0.2.0/24"},
		{"0.0.0.0/0", "0.0.0.0/0"},
		{"2001:db8::1", "2001:db8::1"},
		{"2001:DB8:0:0:0:0:0:1", "2001:db8::1"},
		{"2001:db8::1/128", "2001:db8::1"},
		{"2001:db8::/32", "2001:db8::/32"},
		{"::/0", "::/0"},
		{"fe80::/10", "fe80::/10"},
		// An IPv4-mapped entry is the IPv4 one.
		{"::ffff:192.0.2.7", "192.0.2.7"},
		{"::ffff:192.0.2.0/120", "192.0.2.0/24"},
		{"::ffff:c000:200/120", "192.0.2.0/24"},
	} {
		got, err := Networks("Trusted proxies", []string{c.entry})
		if err != nil || !slices.Equal(got, []string{c.want}) {
			t.Errorf("Networks(%q) = %q, %v; want %q", c.entry, got, err, c.want)
		}
	}
	for _, c := range []struct {
		entry, problem string
	}{
		{"192.0.2.5/24", "It has address bits after its prefix. Enter 192.0.2.0/24 for the network, or 192.0.2.5 for the one address."},
		{"2001:db8::1/32", "It has address bits after its prefix. Enter 2001:db8::/32 for the network, or 2001:db8::1 for the one address."},
		{"::ffff:192.0.2.0/95", "An IPv4-mapped range needs a prefix length of 96 or more. Enter the IPv4 range itself."},
		{"::ffff:192.0.2.5/120", "It has address bits after its prefix. Enter 192.0.2.0/24 for the network, or 192.0.2.5 for the one address."},
		{"fe80::1%eth0", "Enter the address without an interface name, which is the part from the percent sign on."},
		{"fe80::%eth0/64", "Enter the address without an interface name, which is the part from the percent sign on."},
		{"visitor.example.com", ""},
		{"localhost", ""},
		{"192.0.2.7:443", ""},
		{"[2001:db8::1]", ""},
		{"[2001:db8::1]:443", ""},
		{"192.0.2.0/24 office", ""},
		{"192.0.2.0/24,198.51.100.0/24", ""},
		{"192.0.2.0/24;", ""},
		{"192.0.2.0/33", ""},
		{"192.0.2.0/-1", ""},
		{"192.0.2.0/+24", ""},
		{"192.0.2.0/024", ""},
		{"192.0.2.0/", ""},
		{"192.0.2.0/24/24", ""},
		{"2001:db8::/129", ""},
		{"192.0.2", ""},
		{"192.0.2.256", ""},
		{"192.0.02.1", ""},
		{"0x7f.0.0.1", ""},
		{"3232236033", ""},
		{"192.0.2.0-192.0.2.9", ""},
		{"192.0.2.*", ""},
		{"all", ""},
		{"{client_ip}", ""},
		{"192.0.2.7\n198.51.100.7", ""},
		{"192.0.2.7 {\n", ""},
	} {
		got, err := Networks("Trusted proxies", []string{c.entry})
		want := "Enter one IPv4 or IPv6 address or CIDR range per line, for example 192.0.2.0/24."
		if c.problem != "" {
			want = c.problem
		}
		if want = `Trusted proxies: invalid address or network "` + strings.TrimSpace(c.entry) + `". ` + want; err == nil || err.Error() != want {
			t.Errorf("Networks(%q) = %q, %v; want the problem %q", c.entry, got, err, want)
		}
	}
	// An entry of any length costs a comparison, and is not repeated.
	if _, err := Networks("Trusted proxies", []string{strings.Repeat("1", 1<<16)}); err == nil ||
		err.Error() != "Trusted proxies: an entry is longer than an address can be. Enter one IPv4 or IPv6 address or CIDR range per line, for example 192.0.2.0/24." {
		t.Errorf("an entry of 64 KB: %v", err)
	}
	// The longest entry there is fits the bound.
	if longest := "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255/128"; len(longest) > maxNetworkText {
		t.Errorf("the longest entry has %d bytes, over the bound of %d", len(longest), maxNetworkText)
	} else if _, err := Networks("Trusted proxies", []string{longest}); err != nil {
		t.Errorf("the longest entry: %v", err)
	}

	// Order is kept, empty entries are skipped, and an entry that means the
	// same as an earlier one is dropped.
	got, err := Networks("Trusted proxies", []string{"198.51.100.0/24", "", "192.0.2.7", "  ", "192.0.2.7/32", "::ffff:192.0.2.7", "2001:DB8::/32", "2001:db8::/32", "198.51.100.0/24"})
	if want := []string{"198.51.100.0/24", "192.0.2.7", "2001:db8::/32"}; err != nil || !slices.Equal(got, want) {
		t.Errorf("a list with repeated entries: %q, %v; want %q", got, err, want)
	}
	// Overlapping networks are each kept: a list is what was entered.
	got, err = Networks("Trusted proxies", []string{"192.0.2.0/24", "192.0.2.0/25", "192.0.2.7"})
	if err != nil || len(got) != 3 {
		t.Errorf("overlapping networks: %q, %v; want all three", got, err)
	}
	if got, err := Networks("Trusted proxies", nil); err != nil || got == nil || len(got) != 0 {
		t.Errorf("no entries: %#v, %v; want an empty list", got, err)
	}

	// The bound on the list.
	var many []string
	for i := range maxNetworks {
		many = append(many, "192.0.2."+strconv.Itoa(i))
	}
	if got, err := Networks("Trusted proxies", many); err != nil || len(got) != maxNetworks {
		t.Errorf("%d entries: %d kept, %v", maxNetworks, len(got), err)
	}
	if _, err := Networks("Trusted proxies", append(many, "198.51.100.1")); err == nil || err.Error() != "Trusted proxies: a maximum of 32 addresses and networks is allowed." {
		t.Errorf("%d entries: %v, want them refused", maxNetworks+1, err)
	}
	// Repeated entries do not count.
	if _, err := Networks("Trusted proxies", append(many, many...)); err != nil {
		t.Errorf("%d entries twice: %v", maxNetworks, err)
	}
}

// Whether a list holds an address is asked with the address as it arrives:
// mapped or not, with a zone or without.
func TestNetworkListCoversAnAddress(t *testing.T) {
	t.Parallel()
	list, err := Networks("Trusted proxies", []string{"192.0.2.0/24", "198.51.100.7", "2001:db8:1::/48", "2001:db8:2::9"})
	if err != nil {
		t.Fatal(err)
	}
	for address, want := range map[string]bool{
		"192.0.2.0":          true,
		"192.0.2.255":        true,
		"192.0.3.0":          false,
		"192.0.1.255":        false,
		"198.51.100.7":       true,
		"198.51.100.8":       false,
		"::ffff:192.0.2.9":   true,
		"::ffff:192.0.3.9":   false,
		"2001:db8:1::":       true,
		"2001:db8:1:ffff::1": true,
		"2001:db8:2::":       false,
		"2001:db8:2::9":      true,
		"2001:db8:2::9%eth0": true,
		"2001:db8:2::a":      false,
		"::1":                false,
		"127.0.0.1":          false,
	} {
		if got := Covers(list, netip.MustParseAddr(address)); got != want {
			t.Errorf("Covers(%s) = %v, want %v", address, got, want)
		}
	}
	if Covers(nil, netip.MustParseAddr("192.0.2.1")) || Covers(list, netip.Addr{}) {
		t.Errorf("an empty list, or no address, is covered")
	}
	// A range of one family holds no address of the other.
	four, _ := Networks("Trusted proxies", []string{"0.0.0.0/0"})
	six, _ := Networks("Trusted proxies", []string{"::/0"})
	if !Covers(four, netip.MustParseAddr("203.0.113.9")) || Covers(four, netip.MustParseAddr("2001:db8::1")) ||
		!Covers(six, netip.MustParseAddr("2001:db8::1")) || Covers(six, netip.MustParseAddr("203.0.113.9")) {
		t.Errorf("a universal range of one family covers the other, or not its own")
	}
	// An IPv4 client behind ::/0 alone is not covered, mapped or not: the
	// list is read as IPv4 and IPv6, never as bytes.
	if Covers(six, netip.MustParseAddr("::ffff:203.0.113.9")) {
		t.Errorf("::/0 covers an IPv4-mapped address")
	}
	for list, want := range map[string]string{"192.0.2.0/24": "", "0.0.0.0/0": "0.0.0.0/0", "::/0": "::/0", "::ffff:0:0/96": "0.0.0.0/0", "0.0.0.0/1": ""} {
		clean, err := Networks("Trusted proxies", []string{"198.51.100.7", list})
		if err != nil {
			t.Fatal(err)
		}
		if got := Universal(clean); got != want {
			t.Errorf("Universal with %s = %q, want %q", list, got, want)
		}
	}
}

// The addresses to listen on are single unicast addresses, and the loopback
// address is always bound: the root job, the update run and the service
// scripts reach the web server there, whatever the choice.
// An entry of the greatest length is still read as an address, and a longer
// one is refused unread.
func TestNetworkEntryLength(t *testing.T) {
	t.Parallel()
	for length, want := range map[int]string{maxNetworkText: "nvalid", maxNetworkText + 1: "an entry is longer than an address can be"} {
		entry := strings.Repeat("a", length)
		if _, err := Networks("Trusted proxies", []string{entry}); err == nil || !strings.Contains(err.Error(), want+" ") && !strings.Contains(err.Error(), want+".") {
			t.Errorf("a network of %d bytes: %v, want a problem with %q", length, err, want)
		}
		if _, err := listening([]string{entry}); err == nil || strings.Contains(err.Error(), "longer") != (length > maxNetworkText) {
			t.Errorf("a listening address of %d bytes: %v, want it called too long only beyond %d", length, err, maxNetworkText)
		}
	}
}

// The container's addresses are those of its interfaces that a choice can
// name: no link-local or multicast address, and nothing that is no address.
func TestAddressesOfTheContainer(t *testing.T) {
	t.Parallel()
	mask := net.CIDRMask(64, 128)
	got := unicast([]net.Addr{
		&net.IPNet{IP: net.ParseIP("127.0.0.1"), Mask: net.CIDRMask(8, 32)}, &net.IPNet{IP: net.ParseIP("::1"), Mask: net.CIDRMask(128, 128)},
		&net.IPNet{IP: net.ParseIP("192.0.2.5"), Mask: net.CIDRMask(24, 32)}, &net.IPNet{IP: net.ParseIP("2001:db8::5"), Mask: mask},
		&net.IPNet{IP: net.ParseIP("fe80::1"), Mask: mask}, &net.IPNet{IP: net.ParseIP("169.254.7.7"), Mask: net.CIDRMask(16, 32)},
		&net.IPNet{IP: net.ParseIP("ff02::1"), Mask: mask}, &net.IPNet{IP: net.IP{1, 2, 3}, Mask: mask},
		&net.IPAddr{IP: net.ParseIP("192.0.2.9")}, &net.UnixAddr{Name: "/run/visitor/visitor.sock", Net: "unix"},
	})
	want := []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1"), netip.MustParseAddr("192.0.2.5"), netip.MustParseAddr("2001:db8::5")}
	if !slices.Equal(got, want) {
		t.Errorf("the addresses of the container are %v, want %v", got, want)
	}
	// The container that runs this test has the loopback address at least.
	if !slices.Contains(Local(), netip.MustParseAddr(Loopback)) {
		t.Errorf("Local() = %v, want the loopback address among them", Local())
	}
}

func TestListeningAddresses(t *testing.T) {
	t.Parallel()
	got, err := listening([]string{" 192.0.2.5 ", "", "2001:DB8::5", "192.0.2.5", "::ffff:192.0.2.6", "127.0.0.1", "::1"})
	if want := []string{"192.0.2.5", "2001:db8::5", "192.0.2.6", "127.0.0.1", "::1"}; err != nil || !slices.Equal(got, want) {
		t.Errorf("listening = %q, %v; want %q", got, err, want)
	}
	form := "Enter one IPv4 or IPv6 address of this server per line, without a port, a prefix length or an interface name."
	for entry, why := range map[string]string{
		"0.0.0.0":           "It stands for every address. Select All addresses, IPv4 only or IPv6 only instead.",
		"::":                "It stands for every address. Select All addresses, IPv4 only or IPv6 only instead.",
		"fe80::1":           "A link-local address is valid on one interface only and cannot be selected.",
		"169.254.1.1":       "A link-local address is valid on one interface only and cannot be selected.",
		"fe80::1%eth0":      form,
		"224.0.0.1":         "It is a multicast address, which no server listens on.",
		"ff02::1":           "It is a multicast address, which no server listens on.",
		"192.0.2.0/24":      form,
		"192.0.2.5:443":     form,
		"[2001:db8::5]":     form,
		"[2001:db8::5]:443": form,
		"eth0":              form,
		"localhost":         form,
		"*":                 form,
		"tcp4/192.0.2.5":    form,
		"192.0.2.5 {":       form,
		"unix//run/x.sock":  form,
	} {
		if got, err := listening([]string{entry}); err == nil || err.Error() != `Invalid listening address: "`+entry+`". `+why {
			t.Errorf("listening(%q) = %q, %v; want the problem %q", entry, got, err, why)
		}
	}
	var many []string
	for i := range maxAddresses + 1 {
		many = append(many, "192.0.2."+strconv.Itoa(i+1))
	}
	if _, err := listening(many[:maxAddresses]); err != nil {
		t.Errorf("%d addresses: %v", maxAddresses, err)
	}
	if _, err := listening(many); err == nil || err.Error() != "A maximum of 16 listening addresses is allowed." {
		t.Errorf("%d addresses: %v, want them refused", maxAddresses+1, err)
	}

	for _, c := range []struct {
		web     Web
		binds   string
		reaches map[string]bool
	}{
		{Web{}, "", map[string]bool{"127.0.0.1": true, "::1": true, "192.0.2.5": true, "2001:db8::5": true}},
		{Web{Listen: ListenIPv4}, "tcp4/0.0.0.0", map[string]bool{"127.0.0.1": true, "::1": false, "192.0.2.5": true, "2001:db8::5": false}},
		{Web{Listen: ListenIPv6}, "tcp6/[::] tcp4/127.0.0.1", map[string]bool{"127.0.0.1": true, "::1": true, "192.0.2.5": false, "2001:db8::5": true}},
		{Web{Listen: ListenSelected, Addresses: []string{"192.0.2.5", "2001:db8::5", "127.0.0.1"}}, "tcp4/127.0.0.1 tcp4/192.0.2.5 tcp6/[2001:db8::5]",
			map[string]bool{"127.0.0.1": true, "::1": false, "192.0.2.5": true, "192.0.2.6": false, "2001:db8::5": true, "2001:db8::6": false, "::ffff:192.0.2.5": true}},
		// The list is kept while another choice is selected, and binds nothing.
		{Web{Addresses: []string{"192.0.2.5"}}, "", map[string]bool{"192.0.2.6": true}},
	} {
		if got := strings.Join(c.web.Binds(), " "); got != c.binds {
			t.Errorf("Binds of %+v = %q, want %q", c.web, got, c.binds)
		}
		for address, want := range c.reaches {
			if got := c.web.Reaches(netip.MustParseAddr(address)); got != want {
				t.Errorf("Reaches(%s) with %q = %v, want %v", address, c.web.Listen, got, want)
			}
		}
	}
}

// The choices about addresses are checked as one: a restriction needs a
// list, nobody trusts every address as a proxy, and each list is stored in
// its canonical form or not at all.
func TestNetworkChoicesAreChecked(t *testing.T) {
	t.Parallel()
	with := func(edit func(*Web)) Web {
		w := Defaults().Web
		edit(&w)
		return w
	}
	for what, c := range map[string]struct {
		web     Web
		problem string
	}{
		"Administration without a list": {with(func(w *Web) { w.AdminRestrict = true }),
			"Administration networks: at least one address or network is required."},
		"the guest kiosk with an empty list": {with(func(w *Web) { w.KioskRestrict, w.KioskNetworks = true, []string{" ", ""} }),
			"Guest kiosk networks: at least one address or network is required."},
		"trusted proxies without one": {with(func(w *Web) { w.TrustProxies = true }),
			"Trusted proxies: at least one address or network is required."},
		"a hostname as a network": {with(func(w *Web) { w.AdminNetworks = []string{"staff.example.com"} }),
			`Administration networks: invalid address or network "staff.example.com". Enter one IPv4 or IPv6 address or CIDR range per line, for example 192.0.2.0/24.`},
		"a bad entry in a list that is not in use": {with(func(w *Web) { w.Proxies = []string{"192.0.2.10:8080"} }),
			`Trusted proxies: invalid address or network "192.0.2.10:8080". Enter one IPv4 or IPv6 address or CIDR range per line, for example 192.0.2.0/24.`},
		"every IPv4 address as a proxy": {with(func(w *Web) { w.TrustProxies, w.Proxies = true, []string{"192.0.2.10", "0.0.0.0/0"} }),
			"Trusted proxies: 0.0.0.0/0 is every address. List the addresses of the proxies themselves."},
		"every IPv6 address as a proxy, not in use": {with(func(w *Web) { w.Proxies = []string{"::/0"} }),
			"Trusted proxies: ::/0 is every address. List the addresses of the proxies themselves."},
		"an unknown choice of addresses": {with(func(w *Web) { w.Listen = "eth0" }), "Unknown choice of listening addresses."},
		"selected addresses without one": {with(func(w *Web) { w.Listen = ListenSelected }),
			"At least one address is required to listen on selected addresses."},
		"a wildcard as a selected address": {with(func(w *Web) { w.Addresses = []string{"0.0.0.0"} }),
			`Invalid listening address: "0.0.0.0". It stands for every address. Select All addresses, IPv4 only or IPv6 only instead.`},
	} {
		if _, err := c.web.Clean(); err == nil || err.Error() != c.problem {
			t.Errorf("%s: %v, want the problem %q", what, err, c.problem)
		}
	}
	// A universal range in a list of networks is the Administrator's to
	// choose, and the page says what it means before it is saved.
	open := with(func(w *Web) { w.AdminRestrict, w.AdminNetworks = true, []string{"0.0.0.0/0", "2001:db8::/32"} })
	if clean, err := open.Clean(); err != nil || Universal(clean.AdminNetworks) != "0.0.0.0/0" {
		t.Errorf("every IPv4 address beside one IPv6 network: %v, %v", clean.AdminNetworks, err)
	}

	clean, err := with(func(w *Web) {
		w.AdminRestrict, w.AdminNetworks = true, []string{"198.51.100.0/24", "::ffff:198.51.100.0/120", "2001:DB8:1::/48"}
		w.KioskNetworks, w.Proxies = []string{"203.0.113.9/32"}, []string{""}
		w.Listen, w.Addresses = ListenSelected, []string{"192.0.2.5", "192.0.2.5"}
	}).Clean()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(clean.AdminNetworks, []string{"198.51.100.0/24", "2001:db8:1::/48"}) || !slices.Equal(clean.KioskNetworks, []string{"203.0.113.9"}) ||
		clean.Proxies != nil || !slices.Equal(clean.Addresses, []string{"192.0.2.5"}) {
		t.Errorf("the lists as stored: %+v", clean)
	}
	// Clean twice is clean, and choices that were never made are the
	// defaults, in a request that an earlier release reads.
	if again, err := clean.Clean(); err != nil || !reflect.DeepEqual(again, clean) {
		t.Errorf("cleaned again: %+v, %v", again, err)
	}
	plain, err := with(func(w *Web) {
		w.AdminNetworks, w.KioskNetworks, w.Proxies, w.Addresses = []string{}, []string{" "}, nil, []string{}
	}).Earlier().Clean()
	if want, _ := Defaults().Web.Earlier().Clean(); err != nil || !reflect.DeepEqual(plain, want) {
		t.Errorf("empty lists are stored as %+v, %v; want the defaults", plain, err)
	}
	for what, edit := range map[string]func(*Request){
		"the staff pages restricted":                 func(r *Request) { r.Web.AdminRestrict, r.Web.AdminNetworks = true, []string{"192.0.2.0/24"} },
		"a kiosk list that is not on":                func(r *Request) { r.Web.KioskNetworks = []string{"192.0.2.0/24"} },
		"trusted proxies":                            func(r *Request) { r.Web.TrustProxies, r.Web.Proxies = true, []string{"192.0.2.10"} },
		"IPv4 only":                                  func(r *Request) { r.Web.Listen = ListenIPv4 },
		"the staff pages restricted, without a list": func(r *Request) { r.Web.AdminRestrict = true },
		"the kiosk restricted, without a list":       func(r *Request) { r.Web.KioskRestrict = true },
		"proxies trusted, without a list":            func(r *Request) { r.Web.TrustProxies = true },
		"selected addresses, not used":               func(r *Request) { r.Web.Addresses = []string{"192.0.2.5"} },
	} {
		r := Request{Web: Defaults().Web.Earlier(), Updates: Defaults().Updates}
		if r.needs() != 0 {
			t.Fatalf("the earlier defaults need format %d", r.needs())
		}
		if edit(&r); r.needs() != 3 {
			t.Errorf("%s: format %d, want 3, which no earlier release reads", what, r.needs())
		}
	}
}

// The configuration names every choice about addresses with values that
// the parsers wrote, and nothing of them while no choice is made.
func TestCaddyfileOfTheNetworkChoices(t *testing.T) {
	t.Parallel()
	plain := Defaults().Web.Caddyfile()
	for _, absent := range []string{"default_bind", "trusted_proxies", "client_ip ", "403", "@staff_elsewhere", "@kiosk_elsewhere"} {
		if strings.Contains(plain, absent) {
			t.Errorf("the default configuration contains %q", absent)
		}
	}
	// Every configuration hands the client's address over, in one header
	// that Caddy sets, and marks itself by removing the forwarded host.
	for _, line := range []string{"\t\theader_up X-Visitor-Client {client_ip}\n", "\t\theader_up -X-Forwarded-Host\n"} {
		if strings.Count(plain, line) != 1 {
			t.Errorf("the default configuration has %q %d times, want once", line, strings.Count(plain, line))
		}
	}
	w, err := func() (Web, error) {
		w := Defaults().Web
		w.AdminRestrict, w.AdminNetworks = true, []string{"198.51.100.0/24", "2001:db8:1::/48"}
		w.KioskRestrict, w.KioskNetworks = true, []string{"203.0.113.9"}
		w.TrustProxies, w.Proxies = true, []string{"192.0.2.10", "2001:db8::10"}
		w.Listen, w.Addresses = ListenSelected, []string{"192.0.2.5", "2001:db8::5"}
		return w.Clean()
	}()
	if err != nil {
		t.Fatal(err)
	}
	text := w.Caddyfile()
	for _, want := range []string{
		"\tdefault_bind tcp4/127.0.0.1 tcp4/192.0.2.5 tcp6/[2001:db8::5]\n",
		"\t\ttrusted_proxies static 192.0.2.10 ::ffff:192.0.2.10 2001:db8::10\n\t\ttrusted_proxies_strict\n\t\tclient_ip_headers X-Forwarded-For\n",
		"\t@staff_elsewhere {\n\t\tnot path / /enroll /enroll/key /api/* /static/* /look/* /media/* /healthz\n" +
			"\t\tnot client_ip 198.51.100.0/24 ::ffff:198.51.100.0/120 2001:db8:1::/48\n\t}\n" +
			"\trespond @staff_elsewhere \"Access from this network is not allowed.\" 403\n",
		"\t@kiosk_elsewhere {\n\t\tpath / /enroll /enroll/key /api/*\n\t\tnot client_ip 203.0.113.9 ::ffff:203.0.113.9\n\t}\n" +
			"\trespond @kiosk_elsewhere \"Access from this network is not allowed.\" 403\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the configuration lacks\n%s\nin\n%s", want, text)
		}
	}
	// The lists are of the HTTPS site alone: validation for a certificate, on
	// port 80, is open to the authority whatever the networks.
	if _, plainSite, _ := strings.Cut(text, "\nhttp:// {"); strings.Contains(plainSite, "client_ip") || !strings.Contains(plainSite, "acme-challenge") {
		t.Errorf("the port 80 site holds a network matcher, or no challenge path:\n%s", plainSite)
	}
	// Lists that are kept but not in use write nothing.
	w.AdminRestrict, w.KioskRestrict, w.TrustProxies, w.Listen = false, false, false, ""
	if got := w.Caddyfile(); got != plain {
		t.Errorf("lists that are not in use change the configuration:\n%s", got)
	}
	for listen, bind := range map[string]string{ListenIPv4: "\tdefault_bind tcp4/0.0.0.0\n", ListenIPv6: "\tdefault_bind tcp6/[::] tcp4/127.0.0.1\n"} {
		w.Listen = listen
		if got := w.Caddyfile(); !strings.Contains(got, bind) {
			t.Errorf("listening on %s lacks %q", listen, bind)
		}
	}
}

// A list that an audience is restricted to, other proxies beside one, and
// other addresses to listen on can each shut out the browser that asks, so
// each waits for its confirmation. Opening an audience to all networks does
// not.
func TestNetworkChangesThatNarrow(t *testing.T) {
	t.Parallel()
	effective := func(edit func(*Web)) Effective {
		w := Defaults().Web
		edit(&w)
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
	open := effective(func(*Web) {})
	staff := func(w *Web) { w.AdminRestrict, w.AdminNetworks = true, []string{"198.51.100.0/24"} }
	guests := func(w *Web) { w.KioskRestrict, w.KioskNetworks = true, []string{"203.0.113.0/24"} }
	proxied := func(w *Web) { w.TrustProxies, w.Proxies = true, []string{"192.0.2.10"} }
	both := func(edits ...func(*Web)) func(*Web) {
		return func(w *Web) {
			for _, edit := range edits {
				edit(w)
			}
		}
	}
	const pages, kiosk = "requests to the staff pages from networks that are not listed", "requests to the kiosk from networks that are not listed"
	for what, c := range map[string]struct {
		from, to Effective
		lost     []string
	}{
		"the staff pages restricted": {open, effective(staff), []string{pages}},
		"the kiosk restricted":       {open, effective(guests), []string{kiosk}},
		"both restricted":            {open, effective(both(staff, guests)), []string{pages, kiosk}},
		"another list for the staff pages": {effective(staff), effective(func(w *Web) { w.AdminRestrict, w.AdminNetworks = true, []string{"198.51.100.0/25"} }),
			[]string{pages}},
		"the same lists":                {effective(both(staff, guests)), effective(both(staff, guests)), nil},
		"opened to all networks":        {effective(both(staff, guests)), open, nil},
		"a proxy trusted, nothing else": {open, effective(proxied), nil},
		"a proxy trusted beside a list": {effective(staff), effective(both(staff, proxied)),
			[]string{"requests to the staff pages from clients whose address the trusted proxies name differently"}},
		"a proxy no longer trusted beside a list": {effective(both(guests, proxied)), effective(guests),
			[]string{"requests to the kiosk from clients whose address the trusted proxies name differently"}},
		"IPv4 only":             {open, effective(func(w *Web) { w.Listen = ListenIPv4 }), []string{"connections to addresses of this server that are not selected"}},
		"back to every address": {effective(func(w *Web) { w.Listen = ListenIPv4 }), open, nil},
		"other selected addresses": {effective(func(w *Web) { w.Listen, w.Addresses = ListenSelected, []string{"192.0.2.5"} }),
			effective(func(w *Web) { w.Listen, w.Addresses = ListenSelected, []string{"192.0.2.6"} }), []string{"connections to addresses of this server that are not selected"}},
	} {
		if got := c.from.Lost(c.to); !slices.Equal(got, c.lost) || c.from.Narrows(c.to) != (len(c.lost) > 0) {
			t.Errorf("%s: lost %q, want %q", what, got, c.lost)
		}
	}
}

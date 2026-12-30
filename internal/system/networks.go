package system

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/agentoranger/belvedere/internal/web"
)

// The bounds of a list of networks or addresses: its entries, and the bytes
// of one entry as it was typed. The longest address with a prefix length is
// shorter than the second.
const (
	maxNetworks    = 32
	maxNetworkText = 64
)

// network returns one typed entry as a prefix: an IPv4 or IPv6 address, or a
// range in CIDR notation. An IPv4-mapped IPv6 entry is read as the IPv4 one
// it stands for, so that a list means the same however a client's address
// arrives. Nothing is corrected: a range with address bits after its prefix
// would name a wider network than the entry reads as, and is refused.
func network(entry string) (netip.Prefix, error) {
	refuse := func(why string) (netip.Prefix, error) {
		return netip.Prefix{}, web.Problem("invalid address or network \"" + entry + "\". " + why)
	}
	const form = "Enter one IPv4 or IPv6 address or CIDR range per line, for example 192.0.2.0/24."
	var prefix netip.Prefix
	switch address, length, ranged := strings.Cut(entry, "/"); {
	case len(entry) > maxNetworkText:
		return netip.Prefix{}, web.Problem("an entry is longer than an address can be. " + form)
	case strings.Contains(entry, "%"):
		return refuse("Enter the address without an interface name, which is the part from the percent sign on.")
	case ranged:
		parsed, err := netip.ParsePrefix(address + "/" + length)
		if err != nil {
			return refuse(form)
		}
		prefix = parsed
	default:
		parsed, err := netip.ParseAddr(address)
		if err != nil {
			return refuse(form)
		}
		prefix = netip.PrefixFrom(parsed, parsed.BitLen())
	}
	if prefix.Addr().Is4In6() {
		// The mapped range is ::ffff:0:0/96: a shorter prefix covers IPv6
		// addresses that are no IPv4 address.
		if prefix.Bits() < 96 {
			return refuse("An IPv4-mapped range needs a prefix length of 96 or more. Enter the IPv4 range itself.")
		}
		prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
	}
	if masked := prefix.Masked(); masked != prefix {
		return refuse("It has address bits after its prefix. Enter " + masked.String() + " for the network, or " +
			prefix.Addr().String() + " for the one address.")
	}
	return prefix, nil
}

// written returns a prefix as a list holds it: one address without its
// prefix length, and a range in CIDR notation.
func written(prefix netip.Prefix) string {
	if prefix.IsSingleIP() {
		return prefix.Addr().String()
	}
	return prefix.String()
}

// Networks returns a list of addresses and networks in the form a request
// holds: each entry as net/netip writes it, in the order given, and none
// twice. An empty entry is skipped. A problem begins with what, the name of
// the list on the page.
func Networks(what string, entries []string) ([]string, error) {
	list := []string{}
	for _, entry := range entries {
		if entry = strings.TrimSpace(entry); entry == "" {
			continue
		}
		prefix, err := network(entry)
		if err != nil {
			return nil, web.Problem(what + ": " + err.Error())
		}
		if text := written(prefix); !slices.Contains(list, text) {
			list = append(list, text)
		}
		// Checked inside the loop, so a list of any length costs no more
		// work than this.
		if len(list) > maxNetworks {
			return nil, web.Problem(fmt.Sprintf("%s: a maximum of %d addresses and networks is allowed.", what, maxNetworks))
		}
	}
	return list, nil
}

// prefixes returns a clean list as prefixes.
func prefixes(list []string) []netip.Prefix {
	all := make([]netip.Prefix, 0, len(list))
	for _, entry := range list {
		if prefix, err := network(entry); err == nil {
			all = append(all, prefix)
		}
	}
	return all
}

// Covers reports whether a clean list holds an address, read as the list's
// entries are: an IPv4-mapped IPv6 address as its IPv4 one, without a zone.
func Covers(list []string, address netip.Addr) bool {
	address = address.Unmap().WithZone("")
	return slices.ContainsFunc(prefixes(list), func(p netip.Prefix) bool { return p.Contains(address) })
}

// Universal returns the entry of a clean list that holds every address of
// its family, 0.0.0.0/0 or ::/0, or "" if none does.
func Universal(list []string) string {
	for _, prefix := range prefixes(list) {
		if prefix.Bits() == 0 {
			return prefix.String()
		}
	}
	return ""
}

// The values of Web.Listen besides the default, empty, which listens on
// every address of the container.
const (
	ListenIPv4     = "ipv4"
	ListenIPv6     = "ipv6"
	ListenSelected = "selected"
)

// maxAddresses is the maximum number of addresses to listen on.
const maxAddresses = 16

// Loopback is the address that the web server always listens on, whatever
// the choice: only the container itself reaches it, and the root job, the
// update run and the service scripts check the web server there.
const Loopback = "127.0.0.1"

// listening returns the addresses to listen on in the form a request holds.
// Each is one unicast address of the container: a name, a wildcard, an
// interface or a range would have the web server choose where it listens.
func listening(entries []string) ([]string, error) {
	list := []string{}
	for _, entry := range entries {
		if entry = strings.TrimSpace(entry); entry == "" {
			continue
		}
		refuse := func(why string) ([]string, error) {
			return nil, web.Problem("Invalid listening address: \"" + entry + "\". " + why)
		}
		if len(entry) > maxNetworkText {
			return nil, web.Problem("Invalid listening address: an entry is longer than an address can be.")
		}
		address, err := netip.ParseAddr(entry)
		switch address = address.Unmap(); {
		case err != nil || address.Zone() != "":
			return refuse("Enter one IPv4 or IPv6 address of this server per line, without a port, a prefix length, or an interface name.")
		case address.IsUnspecified():
			return refuse("It stands for every address. Select All addresses, IPv4 only, or IPv6 only instead.")
		case address.IsLinkLocalUnicast():
			return refuse("A link-local address is valid on one interface only and cannot be selected.")
		case address.IsMulticast():
			return refuse("It is a multicast address, which no server listens on.")
		}
		if text := address.String(); !slices.Contains(list, text) {
			list = append(list, text)
		}
		if len(list) > maxAddresses {
			return nil, web.Problem(fmt.Sprintf("A maximum of %d listening addresses is allowed.", maxAddresses))
		}
	}
	return list, nil
}

// Binds returns the addresses that Caddy binds for the choices, in the form
// of its default_bind option, or nil for every address. The loopback address
// is always among them. A network before the slash keeps the wildcard of one
// family from accepting the other's connections, as a socket for [::] does by
// default.
func (w Web) Binds() []string {
	switch w.Listen {
	case ListenIPv4:
		return []string{"tcp4/0.0.0.0"}
	case ListenIPv6:
		return []string{"tcp6/[::]", "tcp4/" + Loopback}
	case ListenSelected:
		binds := []string{"tcp4/" + Loopback}
		for _, entry := range w.Addresses {
			switch address, err := netip.ParseAddr(entry); {
			case err != nil || entry == Loopback:
			case address.Is4():
				binds = append(binds, "tcp4/"+entry)
			default:
				binds = append(binds, "tcp6/["+entry+"]")
			}
		}
		return binds
	}
	return nil
}

// Reaches reports whether the web server, with these choices, accepts a
// connection to a local address.
func (w Web) Reaches(local netip.Addr) bool {
	local = local.Unmap().WithZone("")
	switch w.Listen {
	case ListenIPv4:
		return local.Is4()
	case ListenIPv6:
		return local.Is6() || local.String() == Loopback
	case ListenSelected:
		return local.String() == Loopback || slices.Contains(w.Addresses, local.String())
	}
	return true
}

// Unassigned returns the first selected address that is none of have, the
// container's own, or "". Caddy validates a configuration that binds such an
// address and then does not start with it, so the page refuses it and the
// root job refuses it again in a request that names one all the same.
func (w Web) Unassigned(have []netip.Addr) string {
	if w.Listen != ListenSelected {
		return ""
	}
	for _, address := range w.Addresses {
		if !slices.ContainsFunc(have, func(a netip.Addr) bool { return a.String() == address }) {
			return address
		}
	}
	return ""
}

// Local returns the unicast addresses of the container's interfaces, the
// loopback addresses included. A link-local address is left out: it is valid
// on one interface only, and no choice names one.
func Local() []netip.Addr {
	assigned, _ := net.InterfaceAddrs()
	return unicast(assigned)
}

// unicast returns the addresses of interfaces that a choice can name.
func unicast(assigned []net.Addr) []netip.Addr {
	var all []netip.Addr
	for _, one := range assigned {
		if network, ok := one.(*net.IPNet); ok {
			if address, ok := netip.AddrFromSlice(network.IP); ok && !address.IsLinkLocalUnicast() && !address.IsMulticast() {
				all = append(all, address.Unmap())
			}
		}
	}
	return all
}

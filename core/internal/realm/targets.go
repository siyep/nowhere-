package realm

import (
	"net"
	"net/netip"
	"strings"

	"github.com/siyep/nowhere-/core/internal/ports"
)

type snellTargets struct {
	bindings []netip.AddrPort
	local    map[netip.Addr]bool
}

func localSnell(paths ports.Paths) *snellTargets {
	t := &snellTargets{ports.SnellBindings(paths), map[netip.Addr]bool{}}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if ip, ok := a.(*net.IPNet); ok {
			if addr, ok := netip.AddrFromSlice(ip.IP); ok {
				t.local[addr.Unmap()] = true
			}
		}
	}
	return t
}

// Never infer the backend from a shared port number or a DNS lookup.
func (t *snellTargets) matches(v map[string]string) bool {
	if t.endpoint(v["RULE_RHOST"], port(v["RULE_RPORT"])) {
		return true
	}
	for _, extra := range extraRemotes(v["RULE_EXTRA_REMOTES"]) {
		host, p, _ := net.SplitHostPort(extra)
		if t.endpoint(host, port(p)) {
			return true
		}
	}
	return false
}
func (t *snellTargets) endpoint(host string, p int) bool {
	if strings.EqualFold(strings.TrimSuffix(host, "."), "localhost") {
		return t.endpoint("127.0.0.1", p) || t.endpoint("::1", p)
	}
	dst, e := netip.ParseAddr(strings.Trim(host, "[]"))
	dst = dst.Unmap()
	if e != nil || (!dst.IsLoopback() && !t.local[dst]) {
		return false
	}
	for _, b := range t.bindings {
		ip := b.Addr().Unmap()
		// Linux [::] can also accept IPv4 when bindv6only is off.
		if int(b.Port()) == p && (ip == dst || ip.IsUnspecified() && (ip.Is6() || dst.Is4())) {
			return true
		}
	}
	return false
}

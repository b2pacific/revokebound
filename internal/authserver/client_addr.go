package authserver

import (
	"net/http"
	"net/netip"
	"slices"
	"strings"
)

const forwardedHeader = "X-Forwarded-For"

// clientAddr returns the address a request came from, as far as it can be
// trusted. Each proxy appends the address it saw to X-Forwarded-For. So reading
// from the end, the first one that is not our own proxy is the client, and
// whatever comes before it may be made up.
//
// It returns false if the address would be that of a proxy, which all users share.
func (s *Server) clientAddr(r *http.Request) (netip.Addr, bool) {
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, false
	}
	addr := peer.Addr().Unmap().WithZone("")
	proxies, header := s.cfg.TrustedProxies, strings.Join(r.Header.Values(forwardedHeader), ",")
	if len(proxies) == 0 {
		// A proxy nearby that nobody told us about.
		return addr, header == "" || publicAddr(addr)
	}
	trusted := func(a netip.Addr) bool {
		return slices.ContainsFunc(proxies, func(p netip.Prefix) bool { return p.Contains(a) })
	}
	if !trusted(addr) {
		return addr, true
	}
	for _, hop := range slices.Backward(strings.Split(header, ",")) {
		if addr, err = parseHop(strings.TrimSpace(hop)); err != nil {
			return netip.Addr{}, false
		}
		if !trusted(addr) {
			break
		}
	}
	return addr, true
}

// parseHop reads an address that may come with a port, as some proxies write it.
func parseHop(s string) (netip.Addr, error) {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.Addr().Unmap().WithZone(""), nil
	}
	a, err := netip.ParseAddr(s)
	return a.Unmap().WithZone(""), err
}

// addressCounter is what failed logins from an address count against. An IPv6
// user has a whole /64 to choose from, so that counts as one.
func addressCounter(a netip.Addr) []byte {
	bits := 32
	if a.Is6() {
		bits = 64
	}
	p, err := a.Prefix(bits)
	if err != nil {
		panic(err) // the lengths above are valid for their families
	}
	// No username contains a zero byte, so none can share this counter.
	return hashSecret("address\x00" + p.String())
}

// Package netutil holds small networking helpers.
package netutil

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// ClientIP resolves the client address of r. X-Forwarded-For is honoured only
// when the TCP peer lies inside trusted; the header is then walked right to
// left and the first untrusted address wins (leftmost if all are trusted).
// An unparseable entry reached during that walk causes the peer to be returned. If RemoteAddr
// cannot be parsed, the zero Addr is returned.
func ClientIP(r *http.Request, trusted []netip.Prefix) netip.Addr {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	peer = peer.Unmap()
	if !isTrusted(peer, trusted) {
		return peer
	}
	xff := strings.Join(r.Header.Values("X-Forwarded-For"), ",")
	if strings.TrimSpace(xff) == "" {
		return peer
	}
	parts := strings.Split(xff, ",")
	// Parse lazily, right to left: entries left of the first untrusted
	// address are attacker-controlled and must not affect the result.
	for i := len(parts) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(parts[i]))
		if err != nil {
			return peer
		}
		a = a.Unmap()
		if !isTrusted(a, trusted) || i == 0 {
			return a
		}
	}
	return peer
}

func isTrusted(a netip.Addr, trusted []netip.Prefix) bool {
	for _, p := range trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

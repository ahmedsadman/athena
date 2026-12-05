package netutil

import (
	"net/http"
	"net/netip"
	"testing"
)

func req(remote, xff string) *http.Request {
	r := &http.Request{RemoteAddr: remote, Header: http.Header{}}
	if xff != "" {
		r.Header.Set("X-Forwarded-For", xff)
	}
	return r
}

func TestClientIPIgnoresXFFFromUntrustedPeer(t *testing.T) {
	got := ClientIP(req("203.0.113.9:5555", "1.2.3.4"), nil)
	if got != netip.MustParseAddr("203.0.113.9") {
		t.Fatalf("got %v", got)
	}
}

func TestClientIPTrustedProxy(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("172.16.0.0/12")}
	got := ClientIP(req("172.18.0.2:1", "6.6.6.6, 198.51.100.7"), trusted)
	if got != netip.MustParseAddr("198.51.100.7") {
		t.Fatalf("got %v", got)
	}
}

func TestClientIPAllTrusted(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("172.16.0.0/12")}
	got := ClientIP(req("172.18.0.2:1", "172.18.0.5"), trusted)
	if got != netip.MustParseAddr("172.18.0.5") {
		t.Fatalf("got %v", got)
	}
	got = ClientIP(req("172.18.0.2:1", "172.18.0.6, 172.18.0.5"), trusted)
	if got != netip.MustParseAddr("172.18.0.6") {
		t.Fatalf("leftmost expected, got %v", got)
	}
}

func TestClientIPIPv6(t *testing.T) {
	got := ClientIP(req("[2001:db8::1]:443", ""), nil)
	if got != netip.MustParseAddr("2001:db8::1") {
		t.Fatalf("got %v", got)
	}
}

func TestClientIPUnparseableXFFReturnsPeer(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("172.16.0.0/12")}
	got := ClientIP(req("172.18.0.2:1", "6.6.6.6, garbage"), trusted)
	if got != netip.MustParseAddr("172.18.0.2") {
		t.Fatalf("got %v", got)
	}
}

func TestClientIPTrustedNoXFF(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("172.16.0.0/12")}
	got := ClientIP(req("172.18.0.2:1", ""), trusted)
	if got != netip.MustParseAddr("172.18.0.2") {
		t.Fatalf("got %v", got)
	}
}

func TestClientIPMappedAndBadRemote(t *testing.T) {
	got := ClientIP(req("[::ffff:203.0.113.9]:80", ""), nil)
	if got != netip.MustParseAddr("203.0.113.9") {
		t.Fatalf("got %v", got)
	}
	if got := ClientIP(req("bogus", ""), nil); got.IsValid() {
		t.Fatalf("expected zero, got %v", got)
	}
}

func TestClientIPLazyXFFParsing(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("172.16.0.0/12")}
	peer := netip.MustParseAddr("172.18.0.2")
	real := netip.MustParseAddr("198.51.100.7")
	cases := []struct {
		name, xff string
		want      netip.Addr
	}{
		{"garbage left of untrusted", "garbage, 198.51.100.7", real},
		{"garbage rightmost", "198.51.100.7, garbage", peer},
		{"empty left of untrusted", ",198.51.100.7", real},
		{"empty reached", "198.51.100.7,,172.18.0.9", peer},
		{"whitespace", "  6.6.6.6 ,   198.51.100.7  ", real},
		{"all trusted unparseable leftmost", "garbage, 172.18.0.5", peer},
	}
	for _, c := range cases {
		if got := ClientIP(req("172.18.0.2:1", c.xff), trusted); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

func TestClientIPMultipleXFFHeaders(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("172.16.0.0/12")}
	r := req("172.18.0.2:1", "")
	r.Header.Add("X-Forwarded-For", "6.6.6.6")
	r.Header.Add("X-Forwarded-For", "198.51.100.7")
	if got := ClientIP(r, trusted); got != netip.MustParseAddr("198.51.100.7") {
		t.Fatalf("got %v", got)
	}
}

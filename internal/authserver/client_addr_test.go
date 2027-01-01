package authserver

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestClientAddressCannotBeMadeUp(t *testing.T) {
	proxies := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("2001:db8:1::/48")}
	for name, tt := range map[string]struct {
		proxies []netip.Prefix
		peer    string
		headers []string
		want    string // empty if unknown
	}{
		"direct":                         {nil, "198.51.100.7:1", nil, "198.51.100.7"},
		"direct, made-up header":         {nil, "93.184.216.34:1", []string{"1.1.1.1"}, "93.184.216.34"},
		"proxy nobody configured":        {nil, "172.17.0.1:1", []string{"1.1.1.1"}, ""},
		"local, no proxy":                {nil, "127.0.0.1:1", nil, "127.0.0.1"},
		"through the proxy":              {proxies, "10.0.0.1:1", []string{"198.51.100.7"}, "198.51.100.7"},
		"through two":                    {proxies, "10.0.0.1:1", []string{"198.51.100.7, 10.0.0.2"}, "198.51.100.7"},
		"made-up start":                  {proxies, "10.0.0.1:1", []string{"1.1.1.1, junk, 198.51.100.7"}, "198.51.100.7"},
		"made-up start, separate header": {proxies, "10.0.0.1:1", []string{"1.1.1.1", "198.51.100.7"}, "198.51.100.7"},
		"made-up proxy address":          {proxies, "10.0.0.1:1", []string{"10.9.9.9, 198.51.100.7"}, "198.51.100.7"},
		"around the proxy":               {proxies, "192.168.1.5:1", []string{"1.1.1.1"}, "192.168.1.5"},
		"inside user":                    {proxies, "10.0.0.1:1", []string{"10.5.5.5"}, "10.5.5.5"},
		"with a port":                    {proxies, "10.0.0.1:1", []string{"198.51.100.7:4711"}, "198.51.100.7"},
		"IPv6":                           {proxies, "[2001:db8:1::1]:1", []string{"2001:db8:2::7"}, "2001:db8:2::7"},
		"IPv6 with a port":               {proxies, "10.0.0.1:1", []string{"[2001:db8:2::7]:4711"}, "2001:db8:2::7"},
		"IPv4 inside IPv6":               {proxies, "[::ffff:10.0.0.1]:1", []string{"::ffff:198.51.100.7"}, "198.51.100.7"},
		"proxy without the header":       {proxies, "10.0.0.1:1", nil, ""},
		"junk from the proxy":            {proxies, "10.0.0.1:1", []string{"unknown"}, ""},
	} {
		s := &Server{cfg: &Config{TrustedProxies: tt.proxies}}
		r := httptest.NewRequest(http.MethodPost, "/login", nil)
		r.RemoteAddr = tt.peer
		r.Header[forwardedHeader] = tt.headers
		got, ok := s.clientAddr(r)
		if ok != (tt.want != "") || ok && got.String() != tt.want {
			t.Errorf("%s: %v, %t, want %q", name, got, ok, tt.want)
		}
	}
}

func TestAddressesShareACounterOnlyWithinTheirNetwork(t *testing.T) {
	same := func(a, b string) bool {
		return bytes.Equal(addressCounter(netip.MustParseAddr(a)), addressCounter(netip.MustParseAddr(b)))
	}
	if !same("2001:db8::1", "2001:db8::ffff:1") || same("2001:db8::1", "2001:db8:0:1::1") || same("198.51.100.7", "198.51.100.8") {
		t.Error("wrong grouping")
	}
	if bytes.Equal(addressCounter(netip.MustParseAddr("198.51.100.7")), hashSecret("address198.51.100.7/32")) {
		t.Error("a username can share a counter with an address")
	}
}

func TestOnePasswordOnManyUsernamesIsLimited(t *testing.T) {
	h := newHarness(t)
	h.cfg.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	try := func(b *browser, from, user, password string) int {
		resp, _ := b.post("/login", url.Values{"username": {user}, "password": {password}, "next": {grantsPath}}, forwardedHeader, from)
		return resp.StatusCode
	}
	const attacker, elsewhere = "198.51.100.7", "198.51.100.8"
	mine := h.browser()
	if s := try(mine, attacker, "alice", testPassword); s != http.StatusSeeOther {
		t.Fatalf("login: status %d", s)
	}
	// Logins that succeed do not count, and do not clear the failures either.
	var refused atomic.Int32
	var wg sync.WaitGroup
	for i := range maxAddressFailures + 10 {
		wg.Go(func() {
			if try(h.browser(), attacker, fmt.Sprintf("user%d", i), "Winter2027") == http.StatusTooManyRequests {
				refused.Add(1)
			}
		})
		if i == 20 {
			wg.Wait()
			if s := try(h.browser(), attacker, "bob", testPassword); s != http.StatusSeeOther {
				t.Errorf("a login below the limit: status %d", s)
			}
		}
	}
	wg.Wait()
	if n := refused.Load(); n != 10 {
		t.Errorf("%d of %d were refused, want 10", n, maxAddressFailures+10)
	}
	if s := try(h.browser(), attacker, "bob", testPassword); s != http.StatusTooManyRequests {
		t.Errorf("the right password over the limit: status %d", s)
	}
	if s := try(mine, attacker, "alice", testPassword); s != http.StatusSeeOther {
		t.Errorf("a known browser at the same address: status %d", s)
	}
	if s := try(h.browser(), elsewhere, "bob", testPassword); s != http.StatusSeeOther {
		t.Errorf("another address: status %d", s)
	}
	h.now = h.now.Add(loginWindow)
	if s := try(h.browser(), attacker, "bob", testPassword); s != http.StatusSeeOther {
		t.Errorf("after the window: status %d", s)
	}
}

// Otherwise a few failures would lock everyone out at once.
func TestUnknownProxyIsNotTreatedAsOneUser(t *testing.T) {
	h := newHarness(t)
	for i := range maxAddressFailures + 1 {
		h.browser().post("/login", url.Values{"username": {fmt.Sprintf("user%d", i)}, "password": {"x"}, "next": {grantsPath}}, forwardedHeader, "198.51.100.7")
	}
	h.browser().login("alice")
	if !strings.Contains(h.logs.String(), "set trusted_proxies") {
		t.Error("the operator is not told")
	}
}

func TestTrustedProxiesInTheConfiguration(t *testing.T) {
	for raw, ok := range map[string]bool{`["10.0.0.0/8","2001:db8::/32"]`: true, `["10.0.0.1"]`: false, `["0.0.0.0/0"]`: false, `["::/0"]`: false, `["proxy"]`: false} {
		if _, err := LoadConfig(strings.NewReader(`{"issuer":"https://as.example","trusted_proxies":` + raw + `}`)); (err == nil) != ok {
			t.Errorf("%s: %v", raw, err)
		}
	}
}

package fapitest

import (
	"net"
	"strings"
	"testing"
)

// TestCheckPrivateNetwork covers New's refusal of a role a hook put
// under AssuranceProduction without Config.PrivateNetwork.
func TestCheckPrivateNetwork(t *testing.T) {
	if err := checkPrivateNetwork(Config{}, "Server", true); err == nil || !strings.Contains(err.Error(), "Config.Server") || !strings.Contains(err.Error(), "Config.PrivateNetwork") {
		t.Errorf("production without PrivateNetwork: %v, want an error naming Config.Server and Config.PrivateNetwork", err)
	}
	if err := checkPrivateNetwork(Config{PrivateNetwork: true}, "Client", true); err != nil {
		t.Errorf("production with PrivateNetwork: %v", err)
	}
	if err := checkPrivateNetwork(Config{}, "Client", false); err != nil {
		t.Errorf("development without PrivateNetwork: %v", err)
	}
}

// TestFirstPrivateIPv4 covers the address Config.PrivateNetwork serves
// on: a private IPv4 one, never loopback, link-local, public or IPv6.
func TestFirstPrivateIPv4(t *testing.T) {
	ipNet := func(cidr string) net.Addr {
		ip, n, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatal(err)
		}
		n.IP = ip
		return n
	}
	skipped := []net.Addr{
		ipNet("127.0.0.1/8"),
		ipNet("169.254.1.1/16"),
		ipNet("203.0.113.7/24"),
		ipNet("fd00::1/64"),
		&net.IPAddr{IP: net.ParseIP("10.9.9.9")},
	}
	if got := firstPrivateIPv4(skipped); got != nil {
		t.Errorf("firstPrivateIPv4(no private IPv4 network address) = %v, want nil", got)
	}
	got := firstPrivateIPv4(append(skipped, ipNet("192.168.1.20/24"), ipNet("10.1.2.3/8")))
	if !got.Equal(net.ParseIP("192.168.1.20")) {
		t.Errorf("firstPrivateIPv4 = %v, want 192.168.1.20", got)
	}
}

// TestHarnessKeySourcesFetchNothing covers the declaration that lets a
// production server take the harness's client key sources: they
// resolve keys from memory, and fetch nothing.
func TestHarnessKeySourcesFetchNothing(t *testing.T) {
	if !(&memClientKeySource{}).KeySourceCapabilities().LiveFetchHardened {
		t.Error("memClientKeySource doesn't declare LiveFetchHardened")
	}
	if !(&memClientEncryptionKeySource{}).KeySourceCapabilities().LiveFetchHardened {
		t.Error("memClientEncryptionKeySource doesn't declare LiveFetchHardened")
	}
}

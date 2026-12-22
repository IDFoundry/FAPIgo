// Package loopback recognises a URL host naming the loopback interface.
// fapihttp's loopback exceptions admit exactly these hosts. Without an
// exception, its transport and fetcher never reach a loopback address,
// so client, keys and federation refuse a URL on such a host when it's
// configured rather than failing at every request.
package loopback

import (
	"net/netip"
	"strings"

	"go.idfoundry.dev/fapigo/internal/canonical"
)

// IsHost reports whether hostname, a URL's Hostname(), names the
// loopback interface: "localhost" or a name under ".localhost", with a
// trailing dot or without, or a loopback IP literal (in 127.0.0.0/8, or
// ::1), IPv4-mapped or with an IPv6 zone included. Every name under
// ".localhost" counts: RFC 6761 §6.3 reserves them for loopback, has
// name resolution answer them with a loopback address and registries
// never delegate them.
func IsHost(hostname string) bool {
	name := strings.TrimSuffix(canonical.LowerASCII(hostname), ".")
	if name == "localhost" || strings.HasSuffix(name, ".localhost") {
		return true
	}
	addr, err := netip.ParseAddr(hostname)
	return err == nil && addr.IsLoopback()
}

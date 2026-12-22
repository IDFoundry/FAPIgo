package loopback_test

import (
	"net/url"
	"testing"

	"go.idfoundry.dev/fapigo/internal/loopback"
)

// TestIsHost checks each form against a URL's Hostname(), the way the
// callers pass it: 127.0.0.0/8 and ::1 as written, IPv4-mapped and
// zoned, "localhost" and the names under it with a trailing dot or not,
// and hosts that only resemble one.
func TestIsHost(t *testing.T) {
	for rawURL, want := range map[string]bool{
		"https://127.0.0.1":              true,
		"https://127.8.9.10:9443":        true,
		"https://[::1]":                  true,
		"https://[0:0:0:0:0:0:0:1]:9443": true,
		"https://[::ffff:127.0.0.1]":     true,
		"https://[::1%25lo0]:9443":       true,
		"https://localhost":              true,
		"https://LocalHost:9443":         true,
		"https://localhost.":             true,
		"https://as.localhost":           true,
		"https://AS.LOCALHOST.:9443":     true,
		"https://10.30.1.126":            false,
		"https://192.168.1.20":           false,
		"https://[fd00::20]":             false,
		"https://[fe80::1%25lo0]":        false,
		"https://128.0.0.1":              false,
		"https://[::ffff:10.0.0.1]":      false,
		"https://mylocalhost":            false,
		"https://localhost.example.com":  false,
		"https://localhost..":            false,
		"https://localhost.localdomain":  false,
		"https://as.example.com":         false,
	} {
		u, err := url.Parse(rawURL)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", rawURL, err)
		}
		if got := loopback.IsHost(u.Hostname()); got != want {
			t.Errorf("IsHost(%q) = %v, want %v", u.Hostname(), got, want)
		}
	}
}

// TestIsHostFoldsASCIIOnly: a non-ASCII letter that Unicode case
// folding matches to an ASCII one names another host, not localhost.
func TestIsHostFoldsASCIIOnly(t *testing.T) {
	const longS = "ſ" // strings.EqualFold matches it to "s"
	for _, host := range []string{"localho" + longS + "t", "as.localho" + longS + "t"} {
		if loopback.IsHost(host) {
			t.Errorf("IsHost(%q) = true, want false", host)
		}
	}
}

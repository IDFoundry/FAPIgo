package issuerurl_test

import (
	"net/url"
	"testing"

	"go.idfoundry.dev/fapigo/internal/issuerurl"
)

func TestHasQuery(t *testing.T) {
	for raw, want := range map[string]bool{
		"https://as.example.com":             false,
		"https://as.example.com/tenant/one":  false,
		"https://as.example.com?tenant=one":  true,
		"https://as.example.com/?tenant=one": true,
		"https://as.example.com/?":           true,
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatalf("url.Parse(%q): %v", raw, err)
		}
		if got := issuerurl.HasQuery(*u); got != want {
			t.Errorf("HasQuery(%q) = %v, want %v", raw, got, want)
		}
	}
}

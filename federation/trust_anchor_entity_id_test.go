package federation_test

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/federation"
)

// newResolverTrusting is NewResolver's error for Trust Anchors named
// entityIDs over fetcher.
func newResolverTrusting(fetcher *fapihttp.Fetcher, entityIDs ...string) error {
	var anchors []federation.TrustAnchor
	for _, id := range entityIDs {
		anchors = append(anchors, federation.TrustAnchor{EntityID: id, JWKS: json.RawMessage(`{"keys":[]}`)})
	}
	_, err := federation.NewResolver(federation.Config{
		TrustAnchors: anchors,
		Limits:       federation.Limits{MaxPathLength: 5, MaxAuthorityHints: 5, MaxStatementLifetime: time.Hour},
	}, federation.Dependencies{HTTP: fetcher, Clock: fixedClock{now: time.Unix(1_700_000_000, 0)}})
	return err
}

// TestNewResolverRefusesAMalformedTrustAnchorEntityID: a Trust Anchor
// whose EntityID isn't a valid Entity Identifier, so whose Entity
// Configuration can't be fetched, is refused when the Resolver is built,
// by its index and what's wrong with it. The fetcher makes no
// difference: one with loopback http allowed still fetches an Entity
// Configuration only over https.
func TestNewResolverRefusesAMalformedTrustAnchorEntityID(t *testing.T) {
	const at = "federation: Config.TrustAnchors[1].EntityID: federation: "
	loopbackHTTP, err := fapihttp.NewFetcher(http.DefaultClient, fapihttp.FetcherConfig{MaxResponseBytes: 1 << 16, RequestTimeout: time.Second, AllowLoopbackHTTP: true})
	if err != nil {
		t.Fatalf("fapihttp.NewFetcher: %v", err)
	}
	for id, want := range map[string]string{
		"http://ta.example.org":       `entity identifier "http://ta.example.org" must be an https URL with a host`,
		"http://127.0.0.1:8080":       `entity identifier "http://127.0.0.1:8080" must be an https URL with a host`,
		"ta.example.org":              `entity identifier "ta.example.org" must be an https URL with a host`,
		"https:///ta":                 `entity identifier "https:///ta" must be an https URL with a host`,
		"https://ta.example.org/%zz":  `invalid entity identifier "https://ta.example.org/%zz": parse "https://ta.example.org/%zz": invalid URL escape "%zz"`,
		"https://ta.example.org?x=1":  `entity identifier "https://ta.example.org?x=1" must not have a query or fragment`,
		"https://ta.example.org#x":    `entity identifier "https://ta.example.org#x" must not have a query or fragment`,
		"https://user@ta.example.org": `entity identifier "https://user@ta.example.org" must not have userinfo`,
		"https://ta.example.org.":     `entity identifier "https://ta.example.org." must not end its host with a dot`,
		"https://tä.example.org/ent":  `entity identifier "https://tä.example.org/ent" must have an ASCII host (letters, digits, hyphens and dots, the A-label form of an internationalized name), or an IP address`,
	} {
		t.Run(id, func(t *testing.T) {
			for _, fetcher := range []*fapihttp.Fetcher{mustFetcher(t), loopbackHTTP} {
				if err := newResolverTrusting(fetcher, "https://ta.example.com", id); err == nil || err.Error() != at+want {
					t.Errorf("NewResolver = %v\nwant %s", err, at+want)
				}
			}
		})
	}
	for _, id := range []string{"https://ta.example.org", "https://ta.example.org/", "https://ta.example.org:8443/a/b", "https://xn--t-xfa.example.org"} {
		if err := newResolverTrusting(mustFetcher(t), id); err != nil {
			t.Errorf("NewResolver(%s) = %v, want nil", id, err)
		}
	}
}

package federation_test

import (
	"context"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/federation"
)

func (f *threeLevelFederation) newResolverWithAlgorithms(t *testing.T, algorithms []fapi.SignatureAlgorithm) (*federation.Resolver, error) {
	t.Helper()
	return federation.NewResolver(federation.Config{
		TrustAnchors: []federation.TrustAnchor{{EntityID: f.taID, JWKS: f.taJWKS}},
		Limits: federation.Limits{
			MaxPathLength: 5, MaxAuthorityHints: 5, MaxStatementLifetime: 2 * time.Hour, MaxClockSkew: 5 * time.Second,
		},
		Algorithms: algorithms,
	}, federation.Dependencies{HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
}

// TestResolveHonoursAlgorithms: the fixture's statements are all ES256,
// so a Resolver whose Algorithms leave ES256 out can't build the chain,
// and one listing it can.
func TestResolveHonoursAlgorithms(t *testing.T) {
	f := setupThreeLevelFederation(t)
	for name, tc := range map[string]struct {
		algorithms []fapi.SignatureAlgorithm
		refused    bool
	}{
		"default":  {nil, false},
		"listed":   {[]fapi.SignatureAlgorithm{fapi.EdDSA, fapi.ES256}, false},
		"unlisted": {[]fapi.SignatureAlgorithm{fapi.PS256, fapi.EdDSA}, true},
	} {
		t.Run(name, func(t *testing.T) {
			r, err := f.newResolverWithAlgorithms(t, tc.algorithms)
			if err != nil {
				t.Fatalf("NewResolver: %v", err)
			}
			_, err = r.Resolve(context.Background(), f.leID)
			if !tc.refused {
				if err != nil {
					t.Fatalf("Resolve: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "Config.Algorithms") {
				t.Fatalf("Resolve = %v, want the ES256 statements refused", err)
			}
		})
	}
}

func TestNewResolverRefusesInvalidAlgorithm(t *testing.T) {
	f := setupThreeLevelFederation(t)
	_, err := f.newResolverWithAlgorithms(t, []fapi.SignatureAlgorithm{fapi.ES256, fapi.SignatureAlgorithm(200)})
	if err == nil || !strings.Contains(err.Error(), "Config.Algorithms") {
		t.Fatalf("NewResolver = %v, want a Config.Algorithms error", err)
	}
}

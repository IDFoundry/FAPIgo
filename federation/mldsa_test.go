package federation_test

import (
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/federation"
)

// TestFederationRefusesMLDSAOutsideItsPurposes: no federation
// statement may be signed with ML-DSA-65 or ML-DSA-87, so NewResolver
// refuses each in Algorithms, with ExtensionAlgorithms on. What an
// automatically registered client may use them for is automatic
// registration's to say (internal/fedregistration).
func TestFederationRefusesMLDSAOutsideItsPurposes(t *testing.T) {
	for _, ml := range []fapi.SignatureAlgorithm{fapi.MLDSA65, fapi.MLDSA87} {
		t.Run(ml.String(), func(t *testing.T) {
			f := setupTwoLevelFederation(t)
			_, err := federation.NewResolver(federation.Config{
				TrustAnchors:        []federation.TrustAnchor{{EntityID: f.taID, JWKS: f.taJWKS}},
				Limits:              federation.Limits{MaxPathLength: 5, MaxAuthorityHints: 5, MaxStatementLifetime: 2 * time.Hour, MaxClockSkew: 5 * time.Second},
				Algorithms:          []fapi.SignatureAlgorithm{fapi.ES256, ml},
				ExtensionAlgorithms: true,
			}, federation.Dependencies{HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
			if err == nil || !strings.Contains(err.Error(), "Algorithms[1]") || !strings.Contains(err.Error(), "client assertions, request objects and ID tokens only") {
				t.Fatalf("NewResolver = %v, want Algorithms[1] refused", err)
			}
		})
	}
}

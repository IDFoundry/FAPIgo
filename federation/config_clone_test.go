package federation_test

import (
	"context"
	"crypto/ecdsa"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/federation"
	intfed "go.idfoundry.dev/fapigo/internal/federation"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/keys"
)

// TestNewResolverCopiesTrustAnchorJWKS: overwriting the JWKS bytes of
// the Config passed to NewResolver with another key's leaves the Trust
// Anchor verified against its configured key.
func TestNewResolverCopiesTrustAnchorJWKS(t *testing.T) {
	anchor := setupSelfSignedAnchor(t)
	r, cfg := anchor.newResolver(t)
	copy(cfg.TrustAnchors[0].JWKS, jwksFor(t, "ta", generateKey(t)))
	if _, err := r.Resolve(context.Background(), anchor.entityID); err != nil {
		t.Fatalf("Resolve after the caller's Trust Anchor JWKS was overwritten: %v", err)
	}
}

// TestResolveReturnsACopyOfTrustAnchorJWKS: the ResolvedEntity.JWKS
// Resolve returns for a configured Trust Anchor is a copy, so
// overwriting it leaves the anchor verified against its configured key.
func TestResolveReturnsACopyOfTrustAnchorJWKS(t *testing.T) {
	anchor := setupSelfSignedAnchor(t)
	r, _ := anchor.newResolver(t)
	resolved, err := r.Resolve(context.Background(), anchor.entityID)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	copy(resolved.JWKS(), jwksFor(t, "ta", generateKey(t)))
	if _, err := r.Resolve(context.Background(), anchor.entityID); err != nil {
		t.Fatalf("Resolve after the returned JWKS was overwritten: %v", err)
	}
}

// TestNewResolverCopiesTrustAnchorEntityIDs: renaming the Trust Anchor
// of the Config passed to NewResolver changes nothing about which Trust
// Anchor ResolveViaEndpoint accepts.
func TestNewResolverCopiesTrustAnchorEntityIDs(t *testing.T) {
	const renamed = "https://other-ta.example.org"
	anchor := setupSelfSignedAnchor(t)
	r, cfg := anchor.newResolver(t)
	cfg.TrustAnchors[0].EntityID = renamed
	request := federation.ResolveRequest{
		Endpoint: anchor.entityID + "/resolve", Subject: anchor.entityID, ExpectedIssuer: anchor.entityID, TrustAnchor: renamed,
	}
	_, err := r.ResolveViaEndpoint(context.Background(), request)
	if err == nil || !strings.Contains(err.Error(), "is not one of this Resolver's Config.TrustAnchors") {
		t.Errorf("ResolveViaEndpoint(trust_anchor = the caller's new name) = %v, want it refused as not configured", err)
	}
	// Past the Trust Anchor check, an empty ExpectedIssuer is refused
	// before anything is fetched.
	request.TrustAnchor, request.ExpectedIssuer = anchor.entityID, ""
	_, err = r.ResolveViaEndpoint(context.Background(), request)
	if err == nil || !strings.Contains(err.Error(), "ResolveRequest.ExpectedIssuer") {
		t.Errorf("ResolveViaEndpoint(trust_anchor = the configured one) = %v, want it past the Trust Anchor check", err)
	}
}

// selfSignedAnchor is a Trust Anchor serving its own Entity
// Configuration over TLS, for the tests that a Resolver keeps its own
// copy of its Trust Anchors.
type selfSignedAnchor struct {
	entityID string
	key      *ecdsa.PrivateKey
	fetcher  *fapihttp.Fetcher
	now      time.Time
}

func setupSelfSignedAnchor(t *testing.T) selfSignedAnchor {
	t.Helper()
	a := selfSignedAnchor{key: generateKey(t), now: time.Now()}
	entityID, ts := singleEntityServer(t, func(id string) string {
		token, err := intfed.Create(intfed.CreateParams{
			Signer: a.key, Algorithm: fapi.ES256, KeyID: "ta",
			Issuer: id, Subject: id, Now: a.now, Lifetime: time.Hour, JWKS: jwksFor(t, "ta", a.key),
		})
		if err != nil {
			t.Fatalf("intfed.Create: %v", err)
		}
		return token
	}, nil)
	a.entityID, a.fetcher = entityID, fetcherFor(t, ts)
	return a
}

// newResolver returns a Resolver trusting a, and the Config it was built
// from.
func (a selfSignedAnchor) newResolver(t *testing.T) (*federation.Resolver, federation.Config) {
	t.Helper()
	cfg := federation.Config{
		TrustAnchors: []federation.TrustAnchor{{EntityID: a.entityID, JWKS: jwksFor(t, "ta", a.key)}},
		Limits:       federation.Limits{MaxPathLength: 5, MaxAuthorityHints: 5, MaxStatementLifetime: 2 * time.Hour, MaxClockSkew: 5 * time.Second},
	}
	r, err := federation.NewResolver(cfg, federation.Dependencies{HTTP: a.fetcher, Clock: fixedClock{now: a.now}})
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	return r, cfg
}

// TestNewSelfIssuerCopiesItsConfig: editing the caller's AuthorityHints,
// TrustMarkIssuers (the map or a list in it) or JWKS in place after
// NewSelfIssuer changes no Entity Configuration it signs.
func TestNewSelfIssuerCopiesItsConfig(t *testing.T) {
	const certified = "https://ta.example.org/marks/certified"
	key := generateKey(t)
	now := time.Now()
	cfg := federation.SelfIssueConfig{
		EntityID: "https://ta.example.org", Lifetime: time.Hour,
		AuthorityHints:   []string{"https://superior.example.org"},
		TrustMarkIssuers: map[string][]string{certified: {"https://issuer.example.org"}},
	}
	deps := federation.SelfIssueDependencies{
		Signer: keys.HoldSigner(key), Algorithm: fapi.ES256, KeyID: "ta", JWKS: jwksFor(t, "ta", key), Clock: fixedClock{now: now},
	}
	s, err := federation.NewSelfIssuer(cfg, deps)
	if err != nil {
		t.Fatalf("NewSelfIssuer: %v", err)
	}
	cfg.AuthorityHints[0] = "https://other-superior.example.org"
	cfg.TrustMarkIssuers[certified][0] = "https://other-issuer.example.org"
	cfg.TrustMarkIssuers["https://ta.example.org/marks/open"] = nil
	copy(deps.JWKS, jwksFor(t, "ta", generateKey(t)))

	token, err := s.EntityConfiguration(context.Background(), federation.EntityConfigurationParams{})
	if err != nil {
		t.Fatalf("EntityConfiguration: %v", err)
	}
	stmt, err := intfed.Parse(token)
	if err != nil {
		t.Fatalf("intfed.Parse: %v", err)
	}
	// Verified against its own claimed jwks, as Resolver.verifySelfSigned
	// does: overwritten, it would name another key.
	candidates, err := jose.ParseJWKSet(stmt.ClaimedJWKS())
	if err != nil || len(candidates) != 1 {
		t.Fatalf("jose.ParseJWKSet(ClaimedJWKS) = %d keys, %v; want 1", len(candidates), err)
	}
	claims, err := stmt.Verify(candidates[0].PublicKey, intfed.VerifyPolicy{
		ExpectedIssuer: "https://ta.example.org", ExpectedSubject: "https://ta.example.org",
		Algorithm: fapi.ES256, Now: now, MaxLifetime: 2 * time.Hour,
	})
	if err != nil {
		t.Fatalf("Verify against the claimed jwks: %v", err)
	}
	if got, want := stmt.ClaimedAuthorityHints(), []string{"https://superior.example.org"}; !slices.Equal(got, want) {
		t.Errorf("authority_hints = %q, want %q", got, want)
	}
	if got, want := claims.TrustMarkIssuers, map[string][]string{certified: {"https://issuer.example.org"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("trust_mark_issuers = %q, want %q", got, want)
	}
}

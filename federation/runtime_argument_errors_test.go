package federation_test

import (
	"context"
	"crypto"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/federation"
	intfed "go.idfoundry.dev/fapigo/internal/federation"
	"go.idfoundry.dev/fapigo/keys"
)

// runtimeArgumentError is a method call refused for something its caller
// passed, and the error it should return, after "federation: ".
type runtimeArgumentError struct {
	call func() error
	want string
}

func checkRuntimeArgumentErrors(t *testing.T, cases map[string]runtimeArgumentError) {
	t.Helper()
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if err := tc.call(); err == nil || err.Error() != "federation: "+tc.want {
				t.Errorf("error = %v\nwant federation: %s", err, tc.want)
			}
		})
	}
}

// TestResolverErrorsNameTheArgument: a Resolver method refusing something
// its caller passed names it the way Go does: a request's field by its
// path from the request's type, any other argument by the method and the
// parameter.
func TestResolverErrorsNameTheArgument(t *testing.T) {
	anchor := setupSelfSignedAnchor(t)
	r, _ := anchor.newResolver(t)
	ctx, id := context.Background(), anchor.entityID
	viaEndpoint := func(req federation.ResolveRequest) func() error {
		return func() error { _, err := r.ResolveViaEndpoint(ctx, req); return err }
	}
	historicalKeys := func(endpoint, entityID string) func() error {
		return func() error {
			_, err := r.FetchHistoricalKeys(ctx, federation.HistoricalKeysRequest{Endpoint: endpoint, EntityID: entityID})
			return err
		}
	}
	verifyTrustMark := func(subject federation.ResolvedEntity, accreditation federation.TrustMarkAccreditation) func() error {
		return func() error {
			_, err := r.VerifyTrustMark(ctx, subject, federation.RawTrustMark{}, accreditation)
			return err
		}
	}
	checkRuntimeArgumentErrors(t, map[string]runtimeArgumentError{
		"Resolve subject": {func() error { _, err := r.Resolve(ctx, ""); return err }, "Resolver.Resolve: subjectID is empty"},

		"endpoint":              {viaEndpoint(federation.ResolveRequest{}), "ResolveRequest.Endpoint is empty"},
		"subject":               {viaEndpoint(federation.ResolveRequest{Endpoint: id}), "ResolveRequest.Subject is empty"},
		"trust anchor":          {viaEndpoint(federation.ResolveRequest{Endpoint: id, Subject: id}), "ResolveRequest.TrustAnchor is empty"},
		"unknown trust anchor":  {viaEndpoint(federation.ResolveRequest{Endpoint: id, Subject: id, TrustAnchor: "https://other.example"}), `ResolveRequest.TrustAnchor "https://other.example" is not one of this Resolver's Config.TrustAnchors`},
		"expected issuer":       {viaEndpoint(federation.ResolveRequest{Endpoint: id, Subject: id, TrustAnchor: id}), `ResolveRequest.ExpectedIssuer: federation: entity identifier "" must be an https URL with a host`},
		"endpoint not a URL":    {viaEndpoint(federation.ResolveRequest{Endpoint: ":", Subject: id, TrustAnchor: id, ExpectedIssuer: id}), `ResolveRequest.Endpoint ":" is not a URL: parse ":": missing protocol scheme`},
		"endpoint without TLS":  {viaEndpoint(federation.ResolveRequest{Endpoint: "http://ta.example/resolve", Subject: id, TrustAnchor: id, ExpectedIssuer: id}), `ResolveRequest.Endpoint "http://ta.example/resolve" must use https`},
		"keys endpoint":         {historicalKeys("", id), "HistoricalKeysRequest.Endpoint is empty"},
		"keys entity ID":        {historicalKeys(id, ""), "HistoricalKeysRequest.EntityID is empty"},
		"keys endpoint no URL":  {historicalKeys(":", id), `HistoricalKeysRequest.Endpoint ":" is not a URL: parse ":": missing protocol scheme`},
		"keys endpoint no TLS":  {historicalKeys("http://ta.example/keys", id), `HistoricalKeysRequest.Endpoint "http://ta.example/keys" must use https`},
		"trust mark subject":    {verifyTrustMark(federation.ResolvedEntity{}, federation.RequireFederationAccreditation), "Resolver.VerifyTrustMark: subject is empty: pass the ResolvedEntity Resolve returned for the subject"},
		"trust mark anchor":     {verifyTrustMark(federation.NewResolvedEntityForTest(federation.ResolvedEntityFields{EntityID: id, TrustAnchor: "https://other.example"}), federation.RequireFederationAccreditation), `Resolver.VerifyTrustMark: subject's Trust Anchor "https://other.example" is not one of this Resolver's Config.TrustAnchors`},
		"trust mark policy":     {verifyTrustMark(federation.NewResolvedEntityForTest(federation.ResolvedEntityFields{EntityID: id, TrustAnchor: id}), 0), "Resolver.VerifyTrustMark: accreditation must be RequireFederationAccreditation or AcceptAnyFederationIssuer"},
		"trust mark for status": {func() error { _, err := r.CheckTrustMarkStatus(ctx, ""); return err }, "Resolver.CheckTrustMarkStatus: trustMarkToken is empty"},
	})
}

// TestIssuerErrorsNameTheArgument: so does an issuer's method.
func TestIssuerErrorsNameTheArgument(t *testing.T) {
	const markType, subject = "https://federation.example.org/marks/certified", "https://rp.example.org"
	marks, err := federation.NewTrustMarkIssuer(validTrustMarkIssueConfig(), validTrustMarkIssueDeps(t))
	if err != nil {
		t.Fatalf("NewTrustMarkIssuer: %v", err)
	}
	subordinates, err := federation.NewSubordinateIssuer(validSubordinateIssueConfig(), validSubordinateIssueDeps(t))
	if err != nil {
		t.Fatalf("NewSubordinateIssuer: %v", err)
	}
	resolves, err := federation.NewResolveIssuer(validResolveIssueConfig(), validResolveIssueDependencies(t))
	if err != nil {
		t.Fatalf("NewResolveIssuer: %v", err)
	}
	trustMark := func(p federation.TrustMarkParams) func() error {
		return func() error { _, err := marks.TrustMark(context.Background(), p); return err }
	}
	delegation := func(p federation.DelegationParams) func() error {
		return func() error { _, err := marks.Delegation(context.Background(), p); return err }
	}
	status := func(p federation.StatusResponseParams) func() error {
		return func() error { _, err := marks.StatusResponse(context.Background(), p); return err }
	}
	resolve := func(resolved federation.ResolvedEntity, trustAnchors ...string) func() error {
		return func() error {
			_, err := resolves.Response(context.Background(), federation.ResolveResponseParams{Resolved: resolved, TrustAnchors: trustAnchors})
			return err
		}
	}
	const invalid = `federation: entity identifier "not-a-url" must be an https URL with a host`
	checkRuntimeArgumentErrors(t, map[string]runtimeArgumentError{
		"trust mark subject":         {trustMark(federation.TrustMarkParams{TrustMarkType: markType}), "TrustMarkParams.Subject is required"},
		"trust mark subject invalid": {trustMark(federation.TrustMarkParams{Subject: "not-a-url", TrustMarkType: markType}), "TrustMarkParams.Subject: " + invalid},
		"trust mark type":            {trustMark(federation.TrustMarkParams{Subject: subject}), "TrustMarkParams.TrustMarkType is required"},
		"delegation subject":         {delegation(federation.DelegationParams{TrustMarkType: markType}), "DelegationParams.Subject is required"},
		"delegation subject invalid": {delegation(federation.DelegationParams{Subject: "not-a-url", TrustMarkType: markType}), "DelegationParams.Subject: " + invalid},
		"delegation to the owner":    {delegation(federation.DelegationParams{Subject: validTrustMarkIssueConfig().EntityID, TrustMarkType: markType}), "DelegationParams.Subject must not equal TrustMarkIssueConfig.EntityID, the owner's own identifier"},
		"delegation type":            {delegation(federation.DelegationParams{Subject: subject}), "DelegationParams.TrustMarkType is required"},
		"status trust mark":          {status(federation.StatusResponseParams{Status: intfed.TrustMarkStatusActive}), "StatusResponseParams.TrustMark is required"},
		"status":                     {status(federation.StatusResponseParams{TrustMark: "a.b.c"}), "StatusResponseParams.Status is required"},
		"subordinate JWKS": {func() error {
			_, err := subordinates.SubordinateStatement(context.Background(), federation.SubordinateStatementParams{Subject: "https://le.example.org"})
			return err
		}, "SubordinateStatementParams.JWKS is required"},
		"resolved entity tokens": {resolve(federation.ResolvedEntity{}, subject), "ResolveResponseParams.Resolved is empty: pass the ResolvedEntity a Resolver returned"},
		"resolved entity anchor": {resolve(federation.NewResolvedEntityForTest(federation.ResolvedEntityFields{EntityID: "https://le.example.org", Tokens: []string{"a.b.c"}, TrustAnchor: subject, Metadata: map[string]json.RawMessage{}}), "https://ta.example.org"),
			`ResolveResponseParams.Resolved's Trust Anchor "https://rp.example.org" is not among TrustAnchors, the requested trust anchors ["https://ta.example.org"]`},
	})
}

// TestHistoricalKeysIssuerErrorsNameTheKeysField: Response names the
// field at fault of the key at fault, by its index in keys.
func TestHistoricalKeysIssuerErrorsNameTheKeysField(t *testing.T) {
	current, overlap := generateKey(t), generateKey(t)
	deps := federation.HistoricalKeysIssueDependencies{
		Keys:  issuerKeys(t, current, fapi.ES256, "current-key", keys.PublicKeyInfo{KeyID: "overlap-key", PublicKey: &overlap.PublicKey}),
		Clock: federation.SystemClock{},
	}
	issuer, err := federation.NewHistoricalKeysIssuer(validHistoricalKeysIssueConfig(), deps)
	if err != nil {
		t.Fatalf("NewHistoricalKeysIssuer: %v", err)
	}
	retired, first, now := generateKey(t), generateKey(t), time.Now()
	key := func(kid string, pub crypto.PublicKey) federation.HistoricalKeyParams {
		return federation.HistoricalKeyParams{KeyID: kid, Algorithm: fapi.ES256, PublicKey: pub, IssuedAt: now.Add(-48 * time.Hour), ExpiresAt: now.Add(-time.Hour)}
	}
	cases := map[string]runtimeArgumentError{}
	for want, change := range map[string]func(*federation.HistoricalKeyParams){
		".KeyID is required":                                               func(k *federation.HistoricalKeyParams) { k.KeyID = "" },
		`.KeyID "first" repeats an earlier key's`:                          func(k *federation.HistoricalKeyParams) { k.KeyID = "first" },
		`.PublicKey is required, for kid "old"`:                            func(k *federation.HistoricalKeyParams) { k.PublicKey = nil },
		`.ExpiresAt is required, for kid "old"`:                            func(k *federation.HistoricalKeyParams) { k.ExpiresAt = time.Time{} },
		`, kid "old", is the active signing key`:                           func(k *federation.HistoricalKeyParams) { k.PublicKey = &current.PublicKey },
		`.PublicKey, for kid "old", is a private key: pass the public key`: func(k *federation.HistoricalKeyParams) { k.PublicKey = retired },
		`.ExpiresAt, for kid "old", is before its IssuedAt or NotBefore`:   func(k *federation.HistoricalKeyParams) { k.ExpiresAt = k.IssuedAt.Add(-time.Second) },
		`, kid "overlap-key", is still published in the entity's jwks`:     func(k *federation.HistoricalKeyParams) { k.KeyID = "overlap-key" },
		`.Revoked.RevokedAt is required, for kid "old"`:                    func(k *federation.HistoricalKeyParams) { k.Revoked = &federation.KeyRevocation{} },
		`.Revoked.Reason, for kid "old", is "Compromised", which isn't a known reason`: func(k *federation.HistoricalKeyParams) {
			k.Revoked = &federation.KeyRevocation{RevokedAt: now, Reason: "Compromised"}
		},
	} {
		k := key("old", &retired.PublicKey)
		change(&k)
		cases[want] = runtimeArgumentError{func() error {
			_, err := issuer.Response(context.Background(), []federation.HistoricalKeyParams{key("first", &first.PublicKey), k})
			return err
		}, fmt.Sprintf("HistoricalKeysIssuer.Response: keys[1]%s", want)}
	}
	checkRuntimeArgumentErrors(t, cases)
}

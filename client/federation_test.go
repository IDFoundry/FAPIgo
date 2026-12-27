package client_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/federation"
	intfed "go.idfoundry.dev/fapigo/internal/federation"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/keys"
)

func federationConfiguredConfig(t *testing.T) client.Config {
	t.Helper()
	cfg := validConfig(t)
	// OpenID Federation 1.0 §12.1: the RP's Entity Identifier is its
	// client_id.
	cfg.ClientID = "https://rp.example.org"
	cfg.Federation = client.FederationConfig{
		EntityID:  "https://rp.example.org",
		Lifetime:  time.Hour,
		Algorithm: fapi.ES256,
	}
	return cfg
}

func federationConfiguredDependencies(t *testing.T) client.Dependencies {
	t.Helper()
	deps := validDependencies(t)
	deps.Keys = newFakeKeyManager(t,
		keys.ClientAuthentication, keys.RequestObjectSigning, keys.DPoPProofSigning, keys.FederationEntitySigning)
	return deps
}

func TestNewAcceptsZeroValueFederationConfig(t *testing.T) {
	cfg := validConfig(t)
	if cfg.Federation.EntityID != "" {
		t.Fatalf("validConfig's zero-value Federation.EntityID = %q, want empty", cfg.Federation.EntityID)
	}
	c, err := client.New(cfg, validDependencies(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := c.EntityConfiguration(context.Background(), federation.EntityConfigurationParams{}); err == nil {
		t.Fatalf("EntityConfiguration(federation not configured) = nil error, want error")
	}
}

func TestNewRejectsInvalidFederationConfig(t *testing.T) {
	validCfg := federationConfiguredConfig(t)

	cases := map[string]func(*client.Config){
		"non-https entity ID": func(c *client.Config) { c.Federation.EntityID = "http://rp.example.org" },
		"zero lifetime":       func(c *client.Config) { c.Federation.Lifetime = 0 },
		"zero algorithm":      func(c *client.Config) { c.Federation.Algorithm = 0 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := validCfg
			mutate(&cfg)
			if _, err := client.New(cfg, federationConfiguredDependencies(t)); err == nil {
				t.Fatalf("New(%s) = nil error, want error", name)
			}
		})
	}
}

func TestClientEntityConfigurationRejectsMissingSigningKey(t *testing.T) {
	cfg := federationConfiguredConfig(t)
	deps := validDependencies(t)
	// Deliberately omit keys.FederationEntitySigning: this client's own
	// Keys never registered a federation signing key, mirroring a
	// deployment that enables Config.Federation without actually
	// provisioning one.
	deps.Keys = newFakeKeyManager(t, keys.ClientAuthentication, keys.RequestObjectSigning, keys.DPoPProofSigning)
	if _, err := client.New(cfg, deps); err == nil || !strings.Contains(err.Error(), "federation_entity_signing") {
		t.Fatalf("New(no federation signing key registered) = %v, want it refused naming federation_entity_signing", err)
	}
}

// emptyKidKeyManager wraps a real key manager but reports an empty
// "kid" for every purpose — reachable in practice through a
// misconfigured KeyManager backend, so keys.PublicJWKS's own explicit
// empty-kid guard can be exercised directly.
type emptyKidKeyManager struct{ *fakeKeyManager }

func (m emptyKidKeyManager) PublicKey(ctx context.Context, purpose keys.SigningPurpose, algorithm fapi.SignatureAlgorithm) (keys.PublicKeyInfo, error) {
	info, err := m.fakeKeyManager.PublicKey(ctx, purpose, algorithm)
	if err != nil {
		return keys.PublicKeyInfo{}, err
	}
	info.KeyID = ""
	return info, nil
}

func TestClientEntityConfigurationRejectsEmptyKeyID(t *testing.T) {
	cfg := federationConfiguredConfig(t)
	deps := validDependencies(t)
	deps.Keys = emptyKidKeyManager{newFakeKeyManager(t, keys.ClientAuthentication, keys.RequestObjectSigning, keys.DPoPProofSigning, keys.FederationEntitySigning)}
	if _, err := client.New(cfg, deps); err == nil || !strings.Contains(err.Error(), "empty kid") {
		t.Fatalf("New(key manager returns empty kid) = %v, want it refused", err)
	}
}

func TestClientEntityConfiguration(t *testing.T) {
	cfg := federationConfiguredConfig(t)
	cfg.Federation.AuthorityHints = []string{"https://ta.example.org"}
	c, err := client.New(cfg, federationConfiguredDependencies(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	metadata := map[string]json.RawMessage{
		"openid_relying_party": json.RawMessage(`{"redirect_uris":["https://rp.example.org/cb"]}`),
	}
	token, err := c.EntityConfiguration(context.Background(), federation.EntityConfigurationParams{Metadata: metadata})
	if err != nil {
		t.Fatalf("EntityConfiguration: %v", err)
	}

	stmt, err := intfed.Parse(token)
	if err != nil {
		t.Fatalf("intfed.Parse: %v", err)
	}
	if stmt.ClaimedIssuer() != "https://rp.example.org" || stmt.ClaimedSubject() != "https://rp.example.org" {
		t.Errorf("iss/sub = %q/%q, want both equal to the configured entity ID", stmt.ClaimedIssuer(), stmt.ClaimedSubject())
	}
	if got := stmt.ClaimedAuthorityHints(); len(got) != 1 || got[0] != "https://ta.example.org" {
		t.Errorf("ClaimedAuthorityHints = %v, want [https://ta.example.org]", got)
	}

	// Full round trip: verify the statement's signature against its own
	// claimed jwks, exactly as federation.Resolver.verifySelfSigned
	// does for any self-signed Entity Configuration it encounters.
	candidates, err := jose.ParseJWKSet(stmt.ClaimedJWKS())
	if err != nil {
		t.Fatalf("jose.ParseJWKSet(ClaimedJWKS): %v", err)
	}
	if len(candidates) != 1 {
		t.Fatalf("ParseJWKSet returned %d keys, want 1", len(candidates))
	}
	claims, err := stmt.Verify(candidates[0].PublicKey, intfed.VerifyPolicy{
		ExpectedIssuer: "https://rp.example.org", ExpectedSubject: "https://rp.example.org",
		Algorithm: fapi.ES256, Now: time.Now(), MaxLifetime: 2 * time.Hour,
	})
	if err != nil {
		t.Fatalf("Verify(self-issued statement against its own claimed key): %v", err)
	}
	rp, ok := claims.Metadata["openid_relying_party"]
	if !ok {
		t.Fatalf("Metadata missing openid_relying_party: %v", claims.Metadata)
	}
	var rpMeta struct {
		RedirectURIs []string `json:"redirect_uris"`
	}
	if err := json.Unmarshal(rp, &rpMeta); err != nil || len(rpMeta.RedirectURIs) != 1 {
		t.Errorf("openid_relying_party = %s, want the redirect_uris passed through", rp)
	}
}

// TestClientEntityConfigurationPublishesTrustMarks: the Trust Marks
// given with the metadata are published as the statement's
// "trust_marks" claim, unchanged, and the claim is left out without any.
func TestClientEntityConfigurationPublishesTrustMarks(t *testing.T) {
	c, err := client.New(federationConfiguredConfig(t), federationConfiguredDependencies(t))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	markKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const markType = "https://federation.example.org/marks/member"
	markJWT, err := intfed.CreateTrustMark(intfed.CreateTrustMarkParams{
		Signer: markKey, Algorithm: fapi.ES256, KeyID: "tmi",
		Issuer: "https://tmi.example.org", Subject: "https://rp.example.org",
		TrustMarkType: markType, Now: time.Now(),
	})
	if err != nil {
		t.Fatalf("CreateTrustMark: %v", err)
	}
	mark := federation.RawTrustMark{TrustMarkType: markType, TrustMark: markJWT}

	for name, marks := range map[string][]federation.RawTrustMark{"one": {mark}, "none": nil} {
		t.Run(name, func(t *testing.T) {
			token, err := c.EntityConfiguration(context.Background(), federation.EntityConfigurationParams{
				Metadata:   map[string]json.RawMessage{"openid_relying_party": json.RawMessage(`{}`)},
				TrustMarks: marks,
			})
			if err != nil {
				t.Fatalf("EntityConfiguration: %v", err)
			}
			if got := selfIssuedClaims(t, token).TrustMarks; !slices.Equal(got, marks) {
				t.Fatalf("TrustMarks = %v, want %v", got, marks)
			}
		})
	}
}

// selfIssuedClaims verifies the client's Entity Configuration with the
// one key its own "jwks" claim publishes, and returns its claims.
func selfIssuedClaims(t *testing.T, token string) intfed.Claims {
	t.Helper()
	stmt, err := intfed.Parse(token)
	if err != nil {
		t.Fatalf("intfed.Parse: %v", err)
	}
	candidates, err := jose.ParseJWKSet(stmt.ClaimedJWKS())
	if err != nil || len(candidates) != 1 {
		t.Fatalf("ParseJWKSet(ClaimedJWKS) = %d keys, %v, want 1", len(candidates), err)
	}
	claims, err := stmt.Verify(candidates[0].PublicKey, intfed.VerifyPolicy{
		ExpectedIssuer: "https://rp.example.org", ExpectedSubject: "https://rp.example.org",
		Algorithm: fapi.ES256, Now: time.Now(), MaxLifetime: 2 * time.Hour,
	})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	return claims
}

// selfAnchoredOpenIDProvider starts an httptest.TLSServer that is its
// own OpenID Federation Trust Anchor (a degenerate, zero-hop chain —
// federation.Resolver.Resolve's own "subject may itself be a configured
// Trust Anchor" case) and serves a self-issued Entity Configuration
// carrying buildMetadata's own return value as its own "metadata"
// claim. buildMetadata is called with the entity ID (== the server's
// own URL, known only once the server has started) so a caller can
// embed it as the "issuer" field of an "openid_provider" object — see
// metadata.ParseAndValidate's anti-spoofing check, which requires
// exactly that. buildMetadata may be nil (an Entity Configuration with
// no metadata claim at all). Returns the entity ID and a
// *federation.Resolver already configured to trust it.
func selfAnchoredOpenIDProvider(t *testing.T, buildMetadata func(entityID string) map[string]json.RawMessage) (entityID string, resolver *federation.Resolver) {
	t.Helper()
	entityID, resolver, _ = selfAnchoredOpenIDProviderKeys(t, buildMetadata, nil)
	return entityID, resolver
}

// selfAnchoredOpenIDProviderKeys is selfAnchoredOpenIDProvider, also
// returning the federation entity key the Entity Configuration is
// signed with (the Trust Anchor's key for it). extra, when set, is
// published in the Entity Configuration's "jwks" beside that key, but
// isn't in the Trust Anchor's JWK Set.
func selfAnchoredOpenIDProviderKeys(t *testing.T, buildMetadata func(entityID string) map[string]json.RawMessage, extra *ecdsa.PublicKey) (entityID string, resolver *federation.Resolver, entityKey *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	jwkJSON := marshalTestJWK(t, &key.PublicKey, "as-federation-key")
	jwks := mustMarshal(t, map[string][]json.RawMessage{"keys": {jwkJSON}})
	configurationJWKS := jwks
	if extra != nil {
		configurationJWKS = mustMarshal(t, map[string][]json.RawMessage{"keys": {jwkJSON, marshalTestJWK(t, extra, "as-federation-key-2")}})
	}

	mux := http.NewServeMux()
	ts := httptest.NewTLSServer(mux)
	t.Cleanup(ts.Close)
	entityID = ts.URL

	var metadata map[string]json.RawMessage
	if buildMetadata != nil {
		metadata = buildMetadata(entityID)
	}
	// Unchecked, so a test can publish metadata a conformant issuer
	// wouldn't (an openid_provider issuer that isn't the Entity ID) and
	// check the client still refuses it.
	token, err := intfed.CreateUncheckedForTesting(intfed.CreateParams{
		Signer: key, Algorithm: fapi.ES256, KeyID: "as-federation-key",
		Issuer: entityID, Subject: entityID, Now: time.Now(), Lifetime: time.Hour,
		JWKS: configurationJWKS, Metadata: metadata,
	})
	if err != nil {
		t.Fatalf("intfed.CreateUncheckedForTesting: %v", err)
	}
	mux.HandleFunc(federation.WellKnownPath, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", federation.EntityStatementContentType)
		w.Write([]byte(token))
	})

	pool := x509.NewCertPool()
	pool.AddCert(ts.Certificate())
	httpClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	fetcher, err := fapihttp.NewFetcher(httpClient, fapihttp.FetcherConfig{
		MaxResponseBytes: 1 << 16, RequestTimeout: 5 * time.Second, MaxRedirects: 1,
		AllowLoopbackHTTP: true,
	})
	if err != nil {
		t.Fatalf("fapihttp.NewFetcher: %v", err)
	}
	resolver, err = federation.NewResolver(federation.Config{
		TrustAnchors: []federation.TrustAnchor{{EntityID: entityID, JWKS: jwks}},
		Limits:       federation.Limits{MaxPathLength: 5, MaxAuthorityHints: 5, MaxStatementLifetime: 2 * time.Hour, MaxClockSkew: 5 * time.Second},
	}, federation.Dependencies{HTTP: fetcher, Clock: federation.SystemClock{}})
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	return entityID, resolver, key
}

// marshalTestJWK is pub as an ES256 JWK with kid.
func marshalTestJWK(t *testing.T, pub *ecdsa.PublicKey, kid string) json.RawMessage {
	t.Helper()
	jwk, err := jose.NewJWK(pub, fapi.ES256)
	if err != nil {
		t.Fatalf("jose.NewJWK: %v", err)
	}
	out, err := jwk.WithKeyID(kid).MarshalJSON()
	if err != nil {
		t.Fatalf("marshal jwk: %v", err)
	}
	return out
}

func mustMarshal(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return b
}

func TestDiscoverViaFederationRejectsNilResolver(t *testing.T) {
	if _, err := client.DiscoverViaFederation(context.Background(), nil, "https://as.example.org"); err == nil || err.Error() != "client: DiscoverViaFederation: resolver is required" {
		t.Fatalf("DiscoverViaFederation(nil resolver) = %v, want resolver named", err)
	}
}

func TestDiscoverViaFederationRejectsEmptyIssuer(t *testing.T) {
	_, resolver := selfAnchoredOpenIDProvider(t, nil)
	if _, err := client.DiscoverViaFederation(context.Background(), resolver, ""); err == nil || err.Error() != "client: DiscoverViaFederation: issuer is required" {
		t.Fatalf("DiscoverViaFederation(empty issuer) = %v, want issuer named", err)
	}
}

func TestDiscoverViaFederationRejectsMissingOpenIDProviderMetadata(t *testing.T) {
	entityID, resolver := selfAnchoredOpenIDProvider(t, nil)
	if _, err := client.DiscoverViaFederation(context.Background(), resolver, entityID); err == nil {
		t.Fatalf("DiscoverViaFederation(no openid_provider metadata) = nil error, want error")
	}
}

// TestDiscoverViaFederation confirms DiscoverViaFederation produces the
// identical DiscoveredMetadata shape client.Discover does, sourced from
// a Trust-Chain-verified "openid_provider" object instead of a live
// ".well-known/openid-configuration" fetch.
func TestDiscoverViaFederation(t *testing.T) {
	entityID, resolver := selfAnchoredOpenIDProvider(t, func(entityID string) map[string]json.RawMessage {
		openIDProvider := map[string]json.RawMessage{
			"issuer":                                mustMarshal(t, entityID),
			"token_endpoint":                        mustMarshal(t, entityID+"/token"),
			"jwks_uri":                              mustMarshal(t, entityID+"/jwks"),
			"id_token_signing_alg_values_supported": mustMarshal(t, []string{"ES256"}),
			"authorization_response_iss_parameter_supported": mustMarshal(t, true),
			"client_registration_types_supported":            mustMarshal(t, []string{"automatic"}),
		}
		return map[string]json.RawMessage{"openid_provider": mustMarshal(t, openIDProvider)}
	})

	md, err := client.DiscoverViaFederation(context.Background(), resolver, entityID)
	if err != nil {
		t.Fatalf("DiscoverViaFederation: %v", err)
	}
	if got, want := md.Endpoints.Token.String(), entityID+"/token"; got != want {
		t.Errorf("Endpoints.Token = %q, want %q", got, want)
	}
	if got, want := md.JWKSURI.String(), entityID+"/jwks"; got != want {
		t.Errorf("JWKSURI = %q, want %q", got, want)
	}
	if len(md.IDTokenAlgorithms) != 1 || md.IDTokenAlgorithms[0] != fapi.ES256 {
		t.Errorf("IDTokenAlgorithms = %v, want [ES256]", md.IDTokenAlgorithms)
	}
	if !md.AuthorizationResponseIssSupported {
		t.Errorf("AuthorizationResponseIssSupported = false, want true")
	}
	// The Trust Chain it resolved is kept, so a caller checking Trust
	// Marks needn't resolve it again.
	resolved, ok := md.ResolvedEntity()
	if !ok {
		t.Fatal("ResolvedEntity() ok = false for DiscoverViaFederation metadata")
	}
	if resolved.EntityID() != entityID || len(resolved.Chain()) == 0 {
		t.Errorf("ResolvedEntity() = %+v, want %s's resolved chain", resolved, entityID)
	}
	if _, ok := resolved.Metadata()["openid_provider"]; !ok {
		t.Error("ResolvedEntity().Metadata has no openid_provider")
	}
}

// TestDiscoverViaFederationRejectsIssuerMismatch confirms the same
// anti-spoofing check client.Discover itself enforces (OIDC Discovery
// 1.0 §4.3) still applies here: an "openid_provider" object whose own
// "issuer" field doesn't match the resolved entity ID is rejected, even
// though the object arrived inside an already Trust-Chain-verified
// Entity Configuration.
func TestDiscoverViaFederationRejectsIssuerMismatch(t *testing.T) {
	entityID, resolver := selfAnchoredOpenIDProvider(t, func(entityID string) map[string]json.RawMessage {
		openIDProvider := map[string]json.RawMessage{
			"issuer":         mustMarshal(t, "https://wrong-issuer.example.org"),
			"token_endpoint": mustMarshal(t, entityID+"/token"),
			"jwks_uri":       mustMarshal(t, entityID+"/jwks"),
		}
		return map[string]json.RawMessage{"openid_provider": mustMarshal(t, openIDProvider)}
	})
	if _, err := client.DiscoverViaFederation(context.Background(), resolver, entityID); err == nil {
		t.Fatalf("DiscoverViaFederation(issuer mismatch) = nil error, want error")
	}
}

// TestDiscoverViaFederationClientRegistrationTypes covers OpenID
// Federation 1.0 §12.1: an OP supporting Automatic Registration MUST
// list "automatic" in client_registration_types_supported, and this
// package only does Automatic Registration — so an OP that omits it
// (or lists only "explicit") must be refused before any authorization
// request is attempted. Unrecognized extra values are tolerated.
func TestDiscoverViaFederationClientRegistrationTypes(t *testing.T) {
	cases := map[string]struct {
		types   any
		variant any
		wantErr bool
	}{
		"missing":                {types: nil, wantErr: true},
		"empty":                  {types: []string{}, wantErr: true},
		"explicit only":          {types: []string{"explicit"}, wantErr: true},
		"automatic":              {types: []string{"automatic"}},
		"automatic plus unknown": {types: []string{"automatic", "some-future-type"}},
		// Member names are case-sensitive: this is not client_registration_types_supported.
		"automatic in a case-variant member": {types: nil, variant: []string{"automatic"}, wantErr: true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			entityID, resolver := selfAnchoredOpenIDProvider(t, registrationTypesMetadata(t, tc.types, tc.variant))
			_, err := client.DiscoverViaFederation(context.Background(), resolver, entityID)
			if tc.wantErr && err == nil {
				t.Fatalf("DiscoverViaFederation(%s) = nil error, want error", name)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("DiscoverViaFederation(%s): %v", name, err)
			}
		})
	}
}

// registrationTypesMetadata is an openid_provider's metadata listing
// types as client_registration_types_supported and variant under a
// case-variant of that member name, each only when non-nil.
func registrationTypesMetadata(t *testing.T, types, variant any) func(entityID string) map[string]json.RawMessage {
	return func(entityID string) map[string]json.RawMessage {
		openIDProvider := map[string]json.RawMessage{
			"issuer":                                mustMarshal(t, entityID),
			"token_endpoint":                        mustMarshal(t, entityID+"/token"),
			"jwks_uri":                              mustMarshal(t, entityID+"/jwks"),
			"id_token_signing_alg_values_supported": mustMarshal(t, []string{"ES256"}),
		}
		if types != nil {
			openIDProvider["client_registration_types_supported"] = mustMarshal(t, types)
		}
		if variant != nil {
			openIDProvider["Client_Registration_Types_Supported"] = mustMarshal(t, variant)
		}
		return map[string]json.RawMessage{"openid_provider": mustMarshal(t, openIDProvider)}
	}
}

// TestDiscoverViaFederationRejectsUnusableEndpoint covers resolved
// openid_provider metadata that validates as a document but names an
// endpoint this package can't use (plain http).
func TestDiscoverViaFederationRejectsUnusableEndpoint(t *testing.T) {
	entityID, resolver := selfAnchoredOpenIDProvider(t, func(entityID string) map[string]json.RawMessage {
		openIDProvider := map[string]json.RawMessage{
			"issuer":                              mustMarshal(t, entityID),
			"token_endpoint":                      mustMarshal(t, "http://op.example/token"),
			"jwks_uri":                            mustMarshal(t, entityID+"/jwks"),
			"client_registration_types_supported": mustMarshal(t, []string{"automatic"}),
		}
		return map[string]json.RawMessage{"openid_provider": mustMarshal(t, openIDProvider)}
	})
	if _, err := client.DiscoverViaFederation(context.Background(), resolver, entityID); err == nil {
		t.Fatal("DiscoverViaFederation(http token_endpoint) = nil error, want error")
	}
}

// TestNewRejectsFederationEntityIDNotClientID covers OpenID Federation
// 1.0 §12.1, "the RP employs its Entity Identifier as the Client ID": a
// configuration where they differ is refused, since the OP would
// resolve a different entity from the client_id.
func TestNewRejectsFederationEntityIDNotClientID(t *testing.T) {
	cfg := federationConfiguredConfig(t)
	cfg.ClientID = "https://rp.example.org/"
	if _, err := client.New(cfg, federationConfiguredDependencies(t)); err == nil || !strings.Contains(err.Error(), "must equal Config.ClientID") {
		t.Fatalf("New(entity ID %q, client_id %q) = %v, want it refused", cfg.Federation.EntityID, cfg.ClientID, err)
	}
}

package server_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/federation"
	intfed "go.idfoundry.dev/fapigo/internal/federation"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/server"
)

func federationConfiguredConfig(t *testing.T) server.Config {
	t.Helper()
	cfg := validConfig(t)
	cfg.Federation = server.FederationConfig{
		EntityID: testIssuer, Lifetime: time.Hour, Algorithm: fapi.ES256,
	}
	return cfg
}

func TestNewAcceptsZeroValueFederationConfig(t *testing.T) {
	cfg := validConfig(t)
	if cfg.Federation.EntityID != "" {
		t.Fatalf("validConfig's zero-value Federation.EntityID = %q, want empty", cfg.Federation.EntityID)
	}
	srv, err := server.New(cfg, validDependencies())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := srv.EntityConfiguration(context.Background(), federation.EntityConfigurationParams{}); err == nil {
		t.Fatalf("EntityConfiguration(federation not configured) = nil error, want error")
	}
}

func TestNewRejectsInvalidFederationConfig(t *testing.T) {
	validCfg := federationConfiguredConfig(t)

	cases := map[string]func(*server.Config){
		"non-https entity ID": func(c *server.Config) { c.Federation.EntityID = "http://as.example.org" },
		"zero lifetime":       func(c *server.Config) { c.Federation.Lifetime = 0 },
		"zero algorithm":      func(c *server.Config) { c.Federation.Algorithm = 0 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := validCfg
			mutate(&cfg)
			if _, err := server.New(cfg, validDependencies()); err == nil {
				t.Fatalf("New(%s) = nil error, want error", name)
			}
		})
	}
}

func TestServerEntityConfiguration(t *testing.T) {
	cfg := federationConfiguredConfig(t)
	cfg.Federation.AuthorityHints = []string{"https://ta.example.org"}
	deps := validDependencies()
	deps.Keys = &fakeKeyManager{key: generateKey(t), keyID: "as-fed-kid", federationKey: generateKey(t)}

	srv, err := server.New(cfg, deps)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	metadata := map[string]json.RawMessage{
		"openid_provider": json.RawMessage(`{"issuer":"` + testIssuer + `"}`),
	}
	token, err := srv.EntityConfiguration(context.Background(), federation.EntityConfigurationParams{Metadata: metadata})
	if err != nil {
		t.Fatalf("EntityConfiguration: %v", err)
	}

	stmt, err := intfed.Parse(token)
	if err != nil {
		t.Fatalf("intfed.Parse: %v", err)
	}
	if stmt.ClaimedIssuer() != testIssuer || stmt.ClaimedSubject() != testIssuer {
		t.Errorf("iss/sub = %q/%q, want both equal to the configured entity ID", stmt.ClaimedIssuer(), stmt.ClaimedSubject())
	}
	if got := stmt.ClaimedAuthorityHints(); len(got) != 1 || got[0] != "https://ta.example.org" {
		t.Errorf("ClaimedAuthorityHints = %v, want [https://ta.example.org]", got)
	}

	candidates, err := jose.ParseJWKSet(stmt.ClaimedJWKS())
	if err != nil {
		t.Fatalf("jose.ParseJWKSet(ClaimedJWKS): %v", err)
	}
	if len(candidates) != 1 {
		t.Fatalf("ParseJWKSet returned %d keys, want 1", len(candidates))
	}
	claims, err := stmt.Verify(candidates[0].PublicKey, intfed.VerifyPolicy{
		ExpectedIssuer: testIssuer, ExpectedSubject: testIssuer,
		Algorithm: fapi.ES256, Now: time.Now(), MaxLifetime: 2 * time.Hour,
	})
	if err != nil {
		t.Fatalf("Verify(self-issued statement against its own claimed key): %v", err)
	}
	op, ok := claims.Metadata["openid_provider"]
	if !ok {
		t.Fatalf("Metadata missing openid_provider: %v", claims.Metadata)
	}
	var opMeta struct {
		Issuer string `json:"issuer"`
	}
	if err := json.Unmarshal(op, &opMeta); err != nil || opMeta.Issuer != testIssuer {
		t.Errorf("openid_provider = %s, want issuer to pass through", op)
	}
}

func TestServerEntityConfigurationRejectsMissingSigningKey(t *testing.T) {
	cfg := federationConfiguredConfig(t)
	deps := validDependencies()
	deps.Keys = brokenKeyManager{}

	// New resolves every signing key the server will use, the federation
	// key included, so a key manager that can't produce it is refused at
	// startup rather than at the first EntityConfiguration.
	if _, err := server.New(cfg, deps); err == nil {
		t.Fatalf("New(key manager fails) = nil error, want error")
	}
}

// brokenKeyManager always fails to resolve a public key, for exercising
// EntityConfiguration's own signing-key-resolution error path.
type brokenKeyManager struct{}

func (brokenKeyManager) Sign(context.Context, keys.SigningRequest) (keys.Signature, error) {
	return keys.Signature{}, fmt.Errorf("brokenKeyManager: sign always fails")
}

func (brokenKeyManager) PublicKey(context.Context, keys.SigningPurpose, fapi.SignatureAlgorithm) (keys.PublicKeyInfo, error) {
	return keys.PublicKeyInfo{}, fmt.Errorf("brokenKeyManager: no key available")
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

func TestServerEntityConfigurationRejectsEmptyKeyID(t *testing.T) {
	cfg := federationConfiguredConfig(t)
	deps := validDependencies()
	deps.Keys = emptyKidKeyManager{&fakeKeyManager{key: generateKey(t), keyID: "as-fed-kid"}}

	if _, err := server.New(cfg, deps); err == nil || !strings.Contains(err.Error(), "empty kid") {
		t.Fatalf("New(key manager returns empty kid) = %v, want it refused", err)
	}
}

func TestServerEntityConfigurationPublishesTrustMarks(t *testing.T) {
	key := generateKey(t)
	deps := validDependencies()
	deps.Keys = &fakeKeyManager{key: generateKey(t), keyID: "as-fed-kid", federationKey: key}
	srv, err := server.New(federationConfiguredConfig(t), deps)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	markJWT, err := intfed.CreateTrustMark(intfed.CreateTrustMarkParams{
		Signer: generateKey(t), Algorithm: fapi.ES256, KeyID: "tmi",
		Issuer: "https://tmi.example.org", Subject: testIssuer,
		TrustMarkType: "https://federation.example.org/marks/loa-high", Now: time.Now(),
	})
	if err != nil {
		t.Fatalf("CreateTrustMark: %v", err)
	}
	mark := federation.RawTrustMark{TrustMarkType: "https://federation.example.org/marks/loa-high", TrustMark: markJWT}
	token, err := srv.EntityConfiguration(context.Background(), federation.EntityConfigurationParams{
		Metadata:   map[string]json.RawMessage{"openid_provider": json.RawMessage(`{"issuer":"` + testIssuer + `"}`)},
		TrustMarks: []federation.RawTrustMark{mark},
	})
	if err != nil {
		t.Fatalf("EntityConfiguration: %v", err)
	}
	stmt, err := intfed.Parse(token)
	if err != nil {
		t.Fatalf("intfed.Parse: %v", err)
	}
	claims, err := stmt.Verify(&key.PublicKey, intfed.VerifyPolicy{
		ExpectedIssuer: testIssuer, ExpectedSubject: testIssuer,
		Algorithm: fapi.ES256, Now: time.Now(), MaxLifetime: 2 * time.Hour,
	})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if len(claims.TrustMarks) != 1 || claims.TrustMarks[0] != mark {
		t.Fatalf("TrustMarks = %v, want [%v]", claims.TrustMarks, mark)
	}
}

// TestNewRejectsMissingFederationSigningKey: a key manager serving every
// other purpose but not federation signing is refused at New, naming the
// purpose, when federation self-issuance is configured.
func TestNewRejectsMissingFederationSigningKey(t *testing.T) {
	cfg := federationConfiguredConfig(t)
	deps := validDependencies()
	km, err := keys.NewKeyManagerFromSigners([]keys.SignerSpec{
		{Purpose: keys.IDTokenSigning, Algorithm: fapi.ES256, Signer: keys.HoldSigner(sharedTestKey), KeyID: "as-key-1"},
	})
	if err != nil {
		t.Fatalf("NewKeyManagerFromSigners: %v", err)
	}
	deps.Keys = km
	if _, err := server.New(cfg, deps); err == nil || !strings.Contains(err.Error(), "federation_entity_signing") {
		t.Fatalf("New(no federation signing key) = %v, want it refused naming federation_entity_signing", err)
	}
}

// TestNewRefusesFederationKeyReusedAsProtocolKey: the federation entity
// key vouches for the whole Entity Configuration, so it is never also a
// protocol signing key; New refuses one that is.
func TestNewRefusesFederationKeyReusedAsProtocolKey(t *testing.T) {
	deps := validDependencies()
	deps.Keys = &fakeKeyManager{key: generateKey(t), keyID: "as-kid"}
	if _, err := server.New(federationConfiguredConfig(t), deps); err == nil || !strings.Contains(err.Error(), "never reused as a protocol key") {
		t.Fatalf("New(federation key = protocol key) = %v, want refused", err)
	}
	deps.Keys = &fakeKeyManager{key: generateKey(t), keyID: "as-kid", federationKey: generateKey(t)}
	if _, err := server.New(federationConfiguredConfig(t), deps); err != nil {
		t.Fatalf("New(distinct federation key) = %v", err)
	}
}

// TestNewRefusesFederationKeyReusedDuringARotation: with a rotating key
// manager, every key it still publishes for a protocol purpose counts,
// the outgoing one included.
func TestNewRefusesFederationKeyReusedDuringARotation(t *testing.T) {
	entityKey := generateKey(t)
	deps := validDependencies()
	deps.Keys = &rotatingKeyManager{
		outgoing: &fakeKeyManager{key: entityKey, keyID: "old"},
		newest:   &fakeKeyManager{key: generateKey(t), keyID: "new", federationKey: entityKey},
	}
	if _, err := server.New(federationConfiguredConfig(t), deps); err == nil || !strings.Contains(err.Error(), "never reused as a protocol key") {
		t.Fatalf("New(outgoing protocol key = federation key) = %v, want refused", err)
	}
}

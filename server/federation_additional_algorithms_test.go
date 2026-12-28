package server_test

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"slices"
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

// edFederationKey is a key manager holding a fresh EdDSA federation
// signing key under kid, and that key's public half.
func edFederationKey(t *testing.T, kid string) (keys.KeyManager, ed25519.PublicKey) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	manager, err := keys.NewKeyManagerFromSigners([]keys.SignerSpec{
		{Purpose: keys.FederationEntitySigning, Algorithm: fapi.EdDSA, Signer: keys.HoldSigner(private), KeyID: kid},
	})
	if err != nil {
		t.Fatalf("NewKeyManagerFromSigners: %v", err)
	}
	return manager, public
}

// twoFederationAlgorithms is a server's config and dependencies for an
// entity whose key manager holds an ES256 federation key ("fed-as-kid")
// and an EdDSA one ("ed-kid"), with the EdDSA key's public half. The
// config signs with ES256 and lists nothing further: a test sets
// Federation.Algorithm and AdditionalPublishedAlgorithms.
func twoFederationAlgorithms(t *testing.T) (server.Config, server.Dependencies, ed25519.PublicKey) {
	t.Helper()
	edKeys, edPublic := edFederationKey(t, "ed-kid")
	deps := validDependencies()
	deps.Keys = &fakeKeyManager{
		key: generateKey(t), keyID: "as-kid", federationKey: generateKey(t),
		furtherFederationKeys: map[fapi.SignatureAlgorithm]keys.KeyManager{fapi.EdDSA: edKeys},
	}
	return federationConfiguredConfig(t), deps, edPublic
}

// TestNewRefusesInvalidAdditionalPublishedAlgorithms: New refuses a
// Federation.AdditionalPublishedAlgorithms holding an entry that is no
// algorithm, Federation.Algorithm itself, or one listed twice, naming
// the entry. Like Federation's other fields, it isn't read when
// federation self-issuance isn't configured.
func TestNewRefusesInvalidAdditionalPublishedAlgorithms(t *testing.T) {
	const field = "server: Config.Federation.AdditionalPublishedAlgorithms"
	for name, tc := range map[string]struct {
		additional []fapi.SignatureAlgorithm
		want       string
	}{
		"an undefined algorithm": {[]fapi.SignatureAlgorithm{fapi.EdDSA, 255}, field + "[1] is not a signature algorithm"},
		"the signing algorithm":  {[]fapi.SignatureAlgorithm{fapi.ES256}, field + "[0] is ES256, the algorithm signed with: list only further algorithms"},
		"an algorithm twice":     {[]fapi.SignatureAlgorithm{fapi.EdDSA, fapi.EdDSA}, field + "[1] repeats EdDSA"},
	} {
		cfg, deps, _ := twoFederationAlgorithms(t)
		cfg.Federation.AdditionalPublishedAlgorithms = tc.additional
		if _, err := server.New(cfg, deps); err == nil || err.Error() != tc.want {
			t.Errorf("New(listing %s) = %v, want %q", name, err, tc.want)
		}
	}
	cfg := validConfig(t)
	cfg.Federation.AdditionalPublishedAlgorithms = []fapi.SignatureAlgorithm{255}
	if _, err := server.New(cfg, validDependencies()); err != nil {
		t.Errorf("New(a list, with no Federation.EntityID) = %v, want the list ignored", err)
	}
}

// TestNewRequiresAKeyForEachAdditionalPublishedAlgorithm: New resolves
// a federation key for every algorithm
// Federation.AdditionalPublishedAlgorithms lists, as it does for the
// signing key, so a key manager without one is refused at startup,
// naming the purpose and the algorithm, and not at the first Entity
// Configuration.
func TestNewRequiresAKeyForEachAdditionalPublishedAlgorithm(t *testing.T) {
	cfg, deps, _ := twoFederationAlgorithms(t)
	cfg.Federation.AdditionalPublishedAlgorithms = []fapi.SignatureAlgorithm{fapi.EdDSA}
	if _, err := server.New(cfg, deps); err != nil {
		t.Fatalf("New(a key for each listed algorithm) = %v", err)
	}
	deps.Keys.(*fakeKeyManager).furtherFederationKeys = nil
	_, err := server.New(cfg, deps)
	if err == nil || !strings.Contains(err.Error(), "server: Dependencies.Keys has no usable federation_entity_signing key for EdDSA") {
		t.Fatalf("New(no key for the listed EdDSA) = %v, want it refused naming the purpose and the algorithm", err)
	}
}

// publishOnlyKeys is a key manager that reports its keys and can't sign
// with them: the key of an algorithm an entity has moved from, whose
// private half is gone.
type publishOnlyKeys struct{ keys.KeyManager }

func (publishOnlyKeys) Sign(context.Context, keys.SigningRequest) (keys.Signature, error) {
	return keys.Signature{}, errors.New("this key no longer signs")
}

// TestNewPublishesAFurtherFederationKeyItCannotSignWith: New signs a
// throwaway payload with every key the server signs with, and only
// resolves a further federation algorithm's key, which the server just
// publishes. So the key of an algorithm moved from stays published once
// it can no longer sign, and the same key as the signing one is refused.
func TestNewPublishesAFurtherFederationKeyItCannotSignWith(t *testing.T) {
	cfg, deps, edPublic := twoFederationAlgorithms(t)
	manager := deps.Keys.(*fakeKeyManager)
	manager.furtherFederationKeys[fapi.EdDSA] = publishOnlyKeys{manager.furtherFederationKeys[fapi.EdDSA]}

	cfg.Federation.AdditionalPublishedAlgorithms = []fapi.SignatureAlgorithm{fapi.EdDSA}
	srv, err := server.New(cfg, deps)
	if err != nil {
		t.Fatalf("New(a further federation key that can't sign) = %v, want it published", err)
	}
	_, published, _, _ := entityConfigurationKeys(t, srv)
	if key, ok := published["ed-kid"].(ed25519.PublicKey); !ok || !key.Equal(edPublic) {
		t.Errorf("the Entity Configuration publishes %v under ed-kid, want the EdDSA key", published["ed-kid"])
	}

	cfg.Federation.Algorithm, cfg.Federation.AdditionalPublishedAlgorithms = fapi.EdDSA, []fapi.SignatureAlgorithm{fapi.ES256}
	if _, err := server.New(cfg, deps); err == nil || !strings.Contains(err.Error(), "server: Dependencies.Keys can't sign with its federation_entity_signing key for EdDSA") {
		t.Fatalf("New(signing with the key that can't sign) = %v, want it refused", err)
	}
}

// TestNewRefusesAnAdditionalFederationKeyReusedAsProtocolKey: a key
// published as a further algorithm's federation key is an entity key
// like the signing one, so New refuses one that is also a protocol key.
func TestNewRefusesAnAdditionalFederationKeyReusedAsProtocolKey(t *testing.T) {
	cfg, deps, _ := twoFederationAlgorithms(t)
	// The entity signs with EdDSA and also publishes its ES256 key.
	cfg.Federation.Algorithm, cfg.Federation.AdditionalPublishedAlgorithms = fapi.EdDSA, []fapi.SignatureAlgorithm{fapi.ES256}
	if _, err := server.New(cfg, deps); err != nil {
		t.Fatalf("New(a further federation key of its own) = %v", err)
	}
	// Without a federation key of its own, the manager answers for
	// ES256 federation signing with its protocol key.
	deps.Keys.(*fakeKeyManager).federationKey = nil
	if _, err := server.New(cfg, deps); err == nil || !strings.Contains(err.Error(), "never reused as a protocol key") {
		t.Fatalf("New(the further federation key = a protocol key) = %v, want refused", err)
	}
}

// TestNewRefusesFederationKeysSharingAKeyID: two federation keys of
// different algorithms under one kid can't both be published, so New
// refuses them at startup rather than at each Entity Configuration.
func TestNewRefusesFederationKeysSharingAKeyID(t *testing.T) {
	cfg, deps, _ := twoFederationAlgorithms(t)
	cfg.Federation.AdditionalPublishedAlgorithms = []fapi.SignatureAlgorithm{fapi.EdDSA}
	sameKid, _ := edFederationKey(t, "fed-as-kid")
	deps.Keys.(*fakeKeyManager).furtherFederationKeys[fapi.EdDSA] = sameKid
	if _, err := server.New(cfg, deps); err == nil || !strings.Contains(err.Error(), "server: the Entity Configuration's jwks can't be built") {
		t.Fatalf("New(two federation keys under one kid) = %v, want refused", err)
	}
}

// entityConfigurationKeys is the kids srv's Entity Configuration
// publishes, in order, each key by kid, and the kid and algorithm it
// is signed with.
func entityConfigurationKeys(t *testing.T, srv *server.Server) (kids []string, byKid map[string]crypto.PublicKey, signedWith string, alg fapi.SignatureAlgorithm) {
	t.Helper()
	token, err := srv.EntityConfiguration(context.Background(), federation.EntityConfigurationParams{})
	if err != nil {
		t.Fatalf("EntityConfiguration: %v", err)
	}
	stmt, err := intfed.Parse(token)
	if err != nil {
		t.Fatalf("intfed.Parse: %v", err)
	}
	var set struct {
		Keys []struct {
			KeyID string `json:"kid"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(stmt.ClaimedJWKS(), &set); err != nil {
		t.Fatalf("the statement's jwks: %v", err)
	}
	for _, k := range set.Keys {
		kids = append(kids, k.KeyID)
	}
	parsed, err := jose.ParseJWKSet(stmt.ClaimedJWKS())
	if err != nil {
		t.Fatalf("jose.ParseJWKSet(the statement's jwks): %v", err)
	}
	byKid = map[string]crypto.PublicKey{}
	for _, k := range parsed {
		byKid[k.KeyID] = k.PublicKey
	}
	compact, err := jose.ParseCompact(token)
	if err != nil {
		t.Fatalf("ParseCompact: %v", err)
	}
	if err := compact.Verify(byKid[compact.Header.KeyID], compact.Header.Algorithm); err != nil {
		t.Fatalf("the statement doesn't verify against the key its kid %q names: %v", compact.Header.KeyID, err)
	}
	return kids, byKid, compact.Header.KeyID, compact.Header.Algorithm
}

// TestServerEntityConfigurationPublishesAdditionalAlgorithms: the
// server's Entity Configuration publishes its federation key of
// Federation.Algorithm, which signs it, then its key of each algorithm
// Federation.AdditionalPublishedAlgorithms lists, and only those.
func TestServerEntityConfigurationPublishesAdditionalAlgorithms(t *testing.T) {
	for name, tc := range map[string]struct {
		algorithm  fapi.SignatureAlgorithm
		additional []fapi.SignatureAlgorithm
		want       []string
	}{
		"ES256 alone":           {fapi.ES256, nil, []string{"fed-as-kid"}},
		"ES256, then EdDSA too": {fapi.ES256, []fapi.SignatureAlgorithm{fapi.EdDSA}, []string{"fed-as-kid", "ed-kid"}},
		"EdDSA, then ES256 too": {fapi.EdDSA, []fapi.SignatureAlgorithm{fapi.ES256}, []string{"ed-kid", "fed-as-kid"}},
	} {
		cfg, deps, edPublic := twoFederationAlgorithms(t)
		cfg.Federation.Algorithm, cfg.Federation.AdditionalPublishedAlgorithms = tc.algorithm, tc.additional
		srv, err := server.New(cfg, deps)
		if err != nil {
			t.Fatalf("New(%s): %v", name, err)
		}
		kids, byKid, signedWith, alg := entityConfigurationKeys(t, srv)
		if !slices.Equal(kids, tc.want) {
			t.Errorf("%s: the jwks holds %q, want %q", name, kids, tc.want)
		}
		if signedWith != tc.want[0] || alg != tc.algorithm {
			t.Errorf("%s: signed with %q at %v, want %q at %v", name, signedWith, alg, tc.want[0], tc.algorithm)
		}
		if key, published := byKid["ed-kid"]; published && !edPublic.Equal(key) {
			t.Errorf("%s: the jwks' ed-kid isn't the key manager's EdDSA key", name)
		}
	}
}

// TestServerHistoricalKeysRefusesAKeyOfAnAdditionalAlgorithm: a key the
// Entity Configuration publishes for a further algorithm isn't
// historical yet, so HistoricalKeys refuses it. A server that doesn't
// list the algorithm doesn't publish the key, and accepts it.
func TestServerHistoricalKeysRefusesAKeyOfAnAdditionalAlgorithm(t *testing.T) {
	cfg, deps, edPublic := twoFederationAlgorithms(t)
	retired := []federation.HistoricalKeyParams{{KeyID: "renamed", Algorithm: fapi.EdDSA, PublicKey: edPublic, ExpiresAt: time.Now()}}

	notListing, err := server.New(cfg, deps)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := notListing.HistoricalKeys(context.Background(), retired); err != nil {
		t.Errorf("HistoricalKeys(the EdDSA key), EdDSA not listed = %v, want it accepted", err)
	}

	cfg.Federation.AdditionalPublishedAlgorithms = []fapi.SignatureAlgorithm{fapi.EdDSA}
	listing, err := server.New(cfg, deps)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, err := listing.HistoricalKeys(context.Background(), retired); err == nil || !strings.Contains(err.Error(), "is still published in the entity's jwks") {
		t.Errorf("HistoricalKeys(the EdDSA key), EdDSA listed = %v, want it refused as still published", err)
	}
}

// TestNewHoldsAdditionalPublishedAlgorithmsToTheAlgorithmSwitches: the
// list is held to Config.ExtensionAlgorithms like every algorithm the
// config names, and never takes ML-DSA, which federation statements
// don't use.
func TestNewHoldsAdditionalPublishedAlgorithmsToTheAlgorithmSwitches(t *testing.T) {
	cfg, deps, _ := twoFederationAlgorithms(t)
	cfg.Federation.AdditionalPublishedAlgorithms = []fapi.SignatureAlgorithm{fapi.EdDSA, fapi.ES384}
	if _, err := server.New(cfg, deps); err == nil || !strings.Contains(err.Error(), "Config.Federation.AdditionalPublishedAlgorithms[1]") || !strings.Contains(err.Error(), "Config.ExtensionAlgorithms") {
		t.Errorf("New(ES384 listed, ExtensionAlgorithms off) = %v, want it refused naming the entry and the switch", err)
	}
	cfg.ExtensionAlgorithms = true
	cfg.Federation.AdditionalPublishedAlgorithms = []fapi.SignatureAlgorithm{fapi.MLDSA65}
	if _, err := server.New(cfg, deps); err == nil || !strings.Contains(err.Error(), "Config.Federation.AdditionalPublishedAlgorithms[0]") {
		t.Errorf("New(ML-DSA-65 listed) = %v, want it refused naming the entry", err)
	}
}

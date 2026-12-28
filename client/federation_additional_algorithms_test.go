package client_test

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/federation"
	intfed "go.idfoundry.dev/fapigo/internal/federation"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/keys"
)

// furtherFederationKeys is a key manager answering for the federation
// signing key of each algorithm in further from the manager there, and
// for everything else from the manager it wraps.
type furtherFederationKeys struct {
	keys.KeyManager
	further map[fapi.SignatureAlgorithm]keys.KeyManager
}

func (m furtherFederationKeys) of(purpose keys.SigningPurpose, algorithm fapi.SignatureAlgorithm) keys.KeyManager {
	if further, ok := m.further[algorithm]; ok && purpose == keys.FederationEntitySigning {
		return further
	}
	return m.KeyManager
}

func (m furtherFederationKeys) PublicKey(ctx context.Context, purpose keys.SigningPurpose, algorithm fapi.SignatureAlgorithm) (keys.PublicKeyInfo, error) {
	return m.of(purpose, algorithm).PublicKey(ctx, purpose, algorithm)
}

func (m furtherFederationKeys) Sign(ctx context.Context, req keys.SigningRequest) (keys.Signature, error) {
	return m.of(req.Purpose, req.Algorithm).Sign(ctx, req)
}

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

// twoFederationAlgorithms is a federation Relying Party's config and
// dependencies whose key manager holds an ES256 federation key and an
// EdDSA one ("ed-kid"), with the EdDSA key's public half. The config
// signs with ES256 and lists nothing further: a test sets
// Federation.Algorithm and AdditionalPublishedAlgorithms.
func twoFederationAlgorithms(t *testing.T) (client.Config, client.Dependencies, ed25519.PublicKey) {
	t.Helper()
	edKeys, edPublic := edFederationKey(t, "ed-kid")
	deps := federationConfiguredDependencies(t)
	deps.Keys = furtherFederationKeys{KeyManager: deps.Keys, further: map[fapi.SignatureAlgorithm]keys.KeyManager{fapi.EdDSA: edKeys}}
	return federationConfiguredConfig(t), deps, edPublic
}

// TestNewRefusesInvalidAdditionalPublishedAlgorithms: New refuses a
// Federation.AdditionalPublishedAlgorithms holding an entry that is no
// algorithm, Federation.Algorithm itself, or one listed twice, naming
// the entry. Like Federation's other fields, it isn't read when
// federation self-issuance isn't configured.
func TestNewRefusesInvalidAdditionalPublishedAlgorithms(t *testing.T) {
	const field = "client: Config.Federation.AdditionalPublishedAlgorithms"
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
		if _, err := client.New(cfg, deps); err == nil || err.Error() != tc.want {
			t.Errorf("New(listing %s) = %v, want %q", name, err, tc.want)
		}
	}
	cfg := validConfig(t)
	cfg.Federation.AdditionalPublishedAlgorithms = []fapi.SignatureAlgorithm{255}
	if _, err := client.New(cfg, validDependencies(t)); err != nil {
		t.Errorf("New(a list, with no Federation.EntityID) = %v, want the list ignored", err)
	}
}

// TestNewRequiresAKeyForEachAdditionalPublishedAlgorithm: New resolves
// a federation key for every algorithm
// Federation.AdditionalPublishedAlgorithms lists, as it does for the
// signing key, so a key manager without one is refused at startup,
// naming the purpose and the algorithm.
func TestNewRequiresAKeyForEachAdditionalPublishedAlgorithm(t *testing.T) {
	cfg, deps, _ := twoFederationAlgorithms(t)
	cfg.Federation.AdditionalPublishedAlgorithms = []fapi.SignatureAlgorithm{fapi.EdDSA}
	if _, err := client.New(cfg, deps); err != nil {
		t.Fatalf("New(a key for each listed algorithm) = %v", err)
	}
	_, err := client.New(cfg, federationConfiguredDependencies(t))
	if err == nil || !strings.Contains(err.Error(), "client: Dependencies.Keys has no usable federation_entity_signing key for EdDSA") {
		t.Fatalf("New(no key for the listed EdDSA) = %v, want it refused naming the purpose and the algorithm", err)
	}
}

// TestClientEntityConfigurationPublishesAdditionalAlgorithms: the
// client's Entity Configuration publishes its federation key of
// Federation.Algorithm, which signs it, then its key of each algorithm
// Federation.AdditionalPublishedAlgorithms lists, and only those.
func TestClientEntityConfigurationPublishesAdditionalAlgorithms(t *testing.T) {
	const esKid = "client-kid-10" // fakeKeyManager's kid for keys.FederationEntitySigning
	for name, tc := range map[string]struct {
		algorithm  fapi.SignatureAlgorithm
		additional []fapi.SignatureAlgorithm
		want       []string
	}{
		"ES256 alone":           {fapi.ES256, nil, []string{esKid}},
		"ES256, then EdDSA too": {fapi.ES256, []fapi.SignatureAlgorithm{fapi.EdDSA}, []string{esKid, "ed-kid"}},
		"EdDSA, then ES256 too": {fapi.EdDSA, []fapi.SignatureAlgorithm{fapi.ES256}, []string{"ed-kid", esKid}},
	} {
		cfg, deps, edPublic := twoFederationAlgorithms(t)
		cfg.Federation.Algorithm, cfg.Federation.AdditionalPublishedAlgorithms = tc.algorithm, tc.additional
		c, err := client.New(cfg, deps)
		if err != nil {
			t.Fatalf("New(%s): %v", name, err)
		}
		token, err := c.EntityConfiguration(context.Background(), federation.EntityConfigurationParams{})
		if err != nil {
			t.Fatalf("EntityConfiguration(%s): %v", name, err)
		}
		kids, byKid := statementKeys(t, token)
		if !slices.Equal(kids, tc.want) {
			t.Errorf("%s: the jwks holds %q, want %q", name, kids, tc.want)
		}
		if key, published := byKid["ed-kid"]; published && !edPublic.Equal(key) {
			t.Errorf("%s: the jwks' ed-kid isn't the key manager's EdDSA key", name)
		}
		checkSignedWith(t, name, token, byKid, tc.want[0], tc.algorithm)
	}
}

// checkSignedWith fails t unless token's header names kid and
// algorithm, and it verifies against the key byKid holds for kid.
func checkSignedWith(t *testing.T, name, token string, byKid map[string]crypto.PublicKey, kid string, algorithm fapi.SignatureAlgorithm) {
	t.Helper()
	compact, err := jose.ParseCompact(token)
	if err != nil {
		t.Fatalf("ParseCompact: %v", err)
	}
	if compact.Header.KeyID != kid || compact.Header.Algorithm != algorithm {
		t.Errorf("%s: signed with %q at %v, want %q at %v", name, compact.Header.KeyID, compact.Header.Algorithm, kid, algorithm)
	}
	if err := compact.Verify(byKid[compact.Header.KeyID], compact.Header.Algorithm); err != nil {
		t.Errorf("%s: the statement doesn't verify against the key its kid names: %v", name, err)
	}
}

// statementKeys is the kids an Entity Configuration's jwks lists, in
// order, and each key by kid.
func statementKeys(t *testing.T, token string) ([]string, map[string]crypto.PublicKey) {
	t.Helper()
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
	kids := make([]string, len(set.Keys))
	for i, k := range set.Keys {
		kids[i] = k.KeyID
	}
	parsed, err := jose.ParseJWKSet(stmt.ClaimedJWKS())
	if err != nil {
		t.Fatalf("jose.ParseJWKSet(the statement's jwks): %v", err)
	}
	byKid := map[string]crypto.PublicKey{}
	for _, k := range parsed {
		byKid[k.KeyID] = k.PublicKey
	}
	return kids, byKid
}

// TestNewHoldsAdditionalPublishedAlgorithmsToTheAlgorithmSwitches: the
// list is held to Config.ExtensionAlgorithms like every algorithm the
// config names, and never takes ML-DSA, which federation statements
// don't use.
func TestNewHoldsAdditionalPublishedAlgorithmsToTheAlgorithmSwitches(t *testing.T) {
	cfg, deps, _ := twoFederationAlgorithms(t)
	cfg.Federation.AdditionalPublishedAlgorithms = []fapi.SignatureAlgorithm{fapi.EdDSA, fapi.ES384}
	if _, err := client.New(cfg, deps); err == nil || !strings.Contains(err.Error(), "Config.Federation.AdditionalPublishedAlgorithms[1]") || !strings.Contains(err.Error(), "Config.ExtensionAlgorithms") {
		t.Errorf("New(ES384 listed, ExtensionAlgorithms off) = %v, want it refused naming the entry and the switch", err)
	}
	cfg.ExtensionAlgorithms = true
	cfg.Federation.AdditionalPublishedAlgorithms = []fapi.SignatureAlgorithm{fapi.MLDSA65}
	if _, err := client.New(cfg, deps); err == nil || !strings.Contains(err.Error(), "Config.Federation.AdditionalPublishedAlgorithms[0]") {
		t.Errorf("New(ML-DSA-65 listed) = %v, want it refused naming the entry", err)
	}
}

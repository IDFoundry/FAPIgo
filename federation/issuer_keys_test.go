package federation_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/federation"
	intfed "go.idfoundry.dev/fapigo/internal/federation"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/keys"
)

// issuerKeys is a key manager holding signer as the federation signing
// key of alg, under kid: what an issuer's Dependencies.Keys takes. It
// still publishes previous, the keys of a rotation's overlap.
func issuerKeys(t testing.TB, signer crypto.Signer, alg fapi.SignatureAlgorithm, kid string, previous ...keys.PublicKeyInfo) keys.KeyManager {
	t.Helper()
	manager, err := keys.NewKeyManagerFromSigners([]keys.SignerSpec{
		{Purpose: keys.FederationEntitySigning, Algorithm: alg, Signer: keys.HoldSigner(signer), KeyID: kid, Previous: previous},
	})
	if err != nil {
		t.Fatalf("NewKeyManagerFromSigners: %v", err)
	}
	return manager
}

// scriptedKeys is a key manager answering from the one it wraps, with
// the answers a test changes: the kid PublicKey reports, the kid Sign
// reports, and an error from either. It records what each call was
// asked, and the context it was given.
type scriptedKeys struct {
	keys.KeyManager

	// reportedKeyID, when set, is the kid PublicKey reports.
	reportedKeyID *string
	// signedKeyID, when set, is the kid Sign reports.
	signedKeyID *string

	publicKeyErr, signErr error

	publicKeyContexts, signContexts []context.Context
	purposes                        []keys.SigningPurpose
	algorithms                      []fapi.SignatureAlgorithm
}

func (k *scriptedKeys) PublicKey(ctx context.Context, purpose keys.SigningPurpose, algorithm fapi.SignatureAlgorithm) (keys.PublicKeyInfo, error) {
	k.publicKeyContexts = append(k.publicKeyContexts, ctx)
	k.purposes, k.algorithms = append(k.purposes, purpose), append(k.algorithms, algorithm)
	if k.publicKeyErr != nil {
		return keys.PublicKeyInfo{}, k.publicKeyErr
	}
	info, err := k.KeyManager.PublicKey(ctx, purpose, algorithm)
	if k.reportedKeyID != nil {
		info.KeyID = *k.reportedKeyID
	}
	return info, err
}

func (k *scriptedKeys) Sign(ctx context.Context, req keys.SigningRequest) (keys.Signature, error) {
	k.signContexts = append(k.signContexts, ctx)
	k.purposes, k.algorithms = append(k.purposes, req.Purpose), append(k.algorithms, req.Algorithm)
	if k.signErr != nil {
		return keys.Signature{}, k.signErr
	}
	sig, err := k.KeyManager.Sign(ctx, req)
	if k.signedKeyID != nil {
		sig.KeyID = *k.signedKeyID
	}
	return sig, err
}

// rotatingKeys is a scriptedKeys that also publishes published, as a
// keys.RotatingKeyManager does during a rotation's overlap.
type rotatingKeys struct {
	*scriptedKeys
	published []keys.PublicKeyInfo
}

func (k rotatingKeys) PublicKeys(context.Context, keys.SigningPurpose, fapi.SignatureAlgorithm) (keys.SigningKeySet, error) {
	return keys.SigningKeySet{Keys: k.published}, nil
}

// TestIssuersRequireAnAlgorithmAndAKeyManager: each issuer's constructor
// refuses a config with no algorithm, or one outside the defined set,
// and dependencies with no key manager, naming the field, instead of
// building an issuer that fails when it first signs.
func TestIssuersRequireAnAlgorithmAndAKeyManager(t *testing.T) {
	const id = "https://entity.example"
	clock := federation.SystemClock{}
	construct := map[string]func(fapi.SignatureAlgorithm, keys.KeyManager) error{
		"HistoricalKeys": func(alg fapi.SignatureAlgorithm, manager keys.KeyManager) error {
			_, err := federation.NewHistoricalKeysIssuer(federation.HistoricalKeysIssueConfig{EntityID: id, Algorithm: alg},
				federation.HistoricalKeysIssueDependencies{Keys: manager, Clock: clock})
			return err
		},
		"Resolve": func(alg fapi.SignatureAlgorithm, manager keys.KeyManager) error {
			_, err := federation.NewResolveIssuer(federation.ResolveIssueConfig{EntityID: id, Algorithm: alg},
				federation.ResolveIssueDependencies{Keys: manager, Clock: clock})
			return err
		},
		"Self": func(alg fapi.SignatureAlgorithm, manager keys.KeyManager) error {
			_, err := federation.NewSelfIssuer(federation.SelfIssueConfig{EntityID: id, Lifetime: time.Hour, Algorithm: alg},
				federation.SelfIssueDependencies{Keys: manager, Clock: clock})
			return err
		},
		"Subordinate": func(alg fapi.SignatureAlgorithm, manager keys.KeyManager) error {
			_, err := federation.NewSubordinateIssuer(federation.SubordinateIssueConfig{EntityID: id, Lifetime: time.Hour, Algorithm: alg},
				federation.SubordinateIssueDependencies{Keys: manager, Clock: clock})
			return err
		},
		"TrustMark": func(alg fapi.SignatureAlgorithm, manager keys.KeyManager) error {
			_, err := federation.NewTrustMarkIssuer(federation.TrustMarkIssueConfig{EntityID: id, Algorithm: alg},
				federation.TrustMarkIssueDependencies{Keys: manager, Clock: clock})
			return err
		},
	}
	manager := issuerKeys(t, generateKey(t), fapi.ES256, "k")
	for name, newIssuer := range construct {
		if err := newIssuer(fapi.ES256, manager); err != nil {
			t.Errorf("%s with an algorithm and a key manager: %v", name, err)
		}
		for what, alg := range map[string]fapi.SignatureAlgorithm{"no algorithm": 0, "an undefined algorithm": 255} {
			if err := newIssuer(alg, manager); err == nil || !strings.Contains(err.Error(), "federation: "+name+"IssueConfig.Algorithm is required") {
				t.Errorf("%s with %s = %v, want an error naming its Algorithm", name, what, err)
			}
		}
		if err := newIssuer(fapi.ES256, nil); err == nil || !strings.Contains(err.Error(), "federation: "+name+"IssueDependencies.Keys is required") {
			t.Errorf("%s with no key manager = %v, want an error naming its Keys", name, err)
		}
	}
}

// TestIssuersSignWithTheKeyManagersCurrentKey: every issuing method asks
// the key manager for its key each time, so a rotation takes effect on
// the next statement of an issuer built before it: the statement names
// the new key's kid and verifies against the new key, with no new
// issuer.
func TestIssuersSignWithTheKeyManagersCurrentKey(t *testing.T) {
	first, second := generateKey(t), generateKey(t)
	manager := &scriptedKeys{KeyManager: issuerKeys(t, first, fapi.ES256, "first-key")}
	for name, issue := range issuingCalls(t, manager, first) {
		manager.KeyManager = issuerKeys(t, first, fapi.ES256, "first-key")
		checkSignedBy(t, name+" before the rotation", issue, "first-key", first)
		manager.KeyManager = issuerKeys(t, second, fapi.ES256, "second-key")
		checkSignedBy(t, name+" after the rotation", issue, "second-key", second)
	}
}

// checkSignedBy fails t unless issue's token names kid in its header and
// verifies against key.
func checkSignedBy(t *testing.T, name string, issue func(context.Context) (string, error), kid string, key *ecdsa.PrivateKey) {
	t.Helper()
	token, err := issue(context.Background())
	if err != nil {
		t.Errorf("%s: %v", name, err)
		return
	}
	compact, err := jose.ParseCompact(token)
	if err != nil {
		t.Errorf("%s: ParseCompact: %v", name, err)
		return
	}
	if compact.Header.KeyID != kid {
		t.Errorf("%s: the header's kid = %q, want %q", name, compact.Header.KeyID, kid)
	}
	if err := compact.Verify(&key.PublicKey, fapi.ES256); err != nil {
		t.Errorf("%s: the signature doesn't verify against the key manager's key: %v", name, err)
	}
}

// TestIssuersRefuseAKeyWithoutAKeyID: a key manager that reports its
// key with no kid is refused by every issuing method, since the
// statement's header must name the key.
func TestIssuersRefuseAKeyWithoutAKeyID(t *testing.T) {
	key, none := generateKey(t), ""
	manager := &scriptedKeys{KeyManager: issuerKeys(t, key, fapi.ES256, "k1"), reportedKeyID: &none}
	for name, issue := range issuingCalls(t, manager, key) {
		manager.signContexts = nil
		token, err := issue(context.Background())
		if err == nil || !strings.Contains(err.Error(), "federation: the key manager reported no kid for its federation_entity_signing key") {
			t.Errorf("%s with a key that has no kid = %q, %v, want it refused for the missing kid", name, token, err)
		}
		if len(manager.signContexts) != 0 {
			t.Errorf("%s signed with a key that has no kid", name)
		}
	}
}

// TestIssuersRefuseASignatureFromAnotherKey: a key manager that signs
// with a key other than the one it just reported (a rotation between
// the two calls) is refused by every issuing method, rather than
// issuing a statement whose header names the wrong key. A manager that
// reports no kid with its signature, or the same one, is accepted.
func TestIssuersRefuseASignatureFromAnotherKey(t *testing.T) {
	key := generateKey(t)
	manager := &scriptedKeys{KeyManager: issuerKeys(t, key, fapi.ES256, "k1")}
	other, same, none := "k2", "k1", ""
	for name, issue := range issuingCalls(t, manager, key) {
		manager.signedKeyID = &other
		token, err := issue(context.Background())
		if err == nil || !strings.Contains(err.Error(), `federation: key manager signed with key "k2", not the current key "k1" it reported for federation_entity_signing`) {
			t.Errorf("%s with a signature from another key = %q, %v, want it refused, naming both keys", name, token, err)
		}
		for what, kid := range map[string]*string{"the reported kid": &same, "no kid": &none} {
			manager.signedKeyID = kid
			if _, err := issue(context.Background()); err != nil {
				t.Errorf("%s with a signature naming %s: %v", name, what, err)
			}
		}
	}
}

// TestIssuersReportAKeyManagerFailure: a key manager's error, from
// PublicKey or from Sign, comes back from every issuing method, wrapped,
// and nothing is signed after a PublicKey that failed.
func TestIssuersReportAKeyManagerFailure(t *testing.T) {
	key := generateKey(t)
	manager := &scriptedKeys{KeyManager: issuerKeys(t, key, fapi.ES256, "k1")}
	noKey, noSignature := errors.New("no such key"), errors.New("the HSM is unreachable")
	for name, issue := range issuingCalls(t, manager, key) {
		manager.publicKeyErr, manager.signErr, manager.signContexts = noKey, nil, nil
		if token, err := issue(context.Background()); !errors.Is(err, noKey) || !strings.Contains(err.Error(), "federation: resolve the federation signing key: ") {
			t.Errorf("%s with a key manager that has no key = %q, %v, want its error, wrapped", name, token, err)
		}
		if len(manager.signContexts) != 0 {
			t.Errorf("%s signed after the key manager reported no key", name)
		}
		manager.publicKeyErr, manager.signErr = nil, noSignature
		if token, err := issue(context.Background()); !errors.Is(err, noSignature) {
			t.Errorf("%s with a key manager that can't sign = %q, %v, want its error", name, token, err)
		}
	}
}

// selfIssuerOver is a SelfIssuer signing ES256 with manager.
func selfIssuerOver(t *testing.T, manager keys.KeyManager) *federation.SelfIssuer {
	t.Helper()
	issuer, err := federation.NewSelfIssuer(federation.SelfIssueConfig{EntityID: "https://rp.example.org", Lifetime: time.Hour, Algorithm: fapi.ES256},
		federation.SelfIssueDependencies{Keys: manager, Clock: federation.SystemClock{}})
	if err != nil {
		t.Fatalf("NewSelfIssuer: %v", err)
	}
	return issuer
}

// TestSelfIssuerPublishesTheKeyManagersKeys: an Entity Configuration's
// "jwks" is what the key manager publishes when it is signed: the
// signing key, which the statement verifies against by its header's
// kid, and during a rotation's overlap the outgoing key too. A manager
// that has dropped the outgoing key publishes it no longer, from the
// same issuer.
func TestSelfIssuerPublishesTheKeyManagersKeys(t *testing.T) {
	current, outgoing := generateKey(t), generateKey(t)
	manager := &scriptedKeys{KeyManager: issuerKeys(t, current, fapi.ES256, "current-key",
		keys.PublicKeyInfo{KeyID: "outgoing-key", PublicKey: &outgoing.PublicKey})}
	issuer := selfIssuerOver(t, rotatingManager{manager})

	set := publishedBy(t, issuer)
	if len(set) != 2 || !samePublic(set["current-key"], &current.PublicKey) || !samePublic(set["outgoing-key"], &outgoing.PublicKey) {
		t.Errorf("during the overlap the jwks holds %d keys (%v), want the current and the outgoing key", len(set), slices.Sorted(maps.Keys(set)))
	}
	manager.KeyManager = issuerKeys(t, current, fapi.ES256, "current-key")
	if set := publishedBy(t, issuer); len(set) != 1 || !samePublic(set["current-key"], &current.PublicKey) {
		t.Errorf("after the overlap the jwks holds %d keys (%v), want only the current key", len(set), slices.Sorted(maps.Keys(set)))
	}
}

// publishedBy issues an Entity Configuration with issuer and returns the
// keys of its "jwks", by kid, after checking that the statement
// verifies against the one its header's kid names.
func publishedBy(t *testing.T, issuer *federation.SelfIssuer) map[string]crypto.PublicKey {
	t.Helper()
	token, err := issuer.EntityConfiguration(context.Background(), federation.EntityConfigurationParams{})
	if err != nil {
		t.Fatalf("EntityConfiguration: %v", err)
	}
	stmt, err := intfed.Parse(token)
	if err != nil {
		t.Fatalf("intfed.Parse: %v", err)
	}
	parsed, err := jose.ParseJWKSet(stmt.ClaimedJWKS())
	if err != nil {
		t.Fatalf("jose.ParseJWKSet(the statement's jwks): %v", err)
	}
	set := map[string]crypto.PublicKey{}
	for _, k := range parsed {
		set[k.KeyID] = k.PublicKey
	}
	compact, err := jose.ParseCompact(token)
	if err != nil {
		t.Fatalf("ParseCompact: %v", err)
	}
	if err := compact.Verify(set[compact.Header.KeyID], fapi.ES256); err != nil {
		t.Fatalf("the statement doesn't verify against the key its jwks holds for its kid %q: %v", compact.Header.KeyID, err)
	}
	return set
}

// rotatingManager is a scriptedKeys whose wrapped manager is a
// keys.RotatingKeyManager, publishing what it publishes.
type rotatingManager struct{ *scriptedKeys }

func (m rotatingManager) PublicKeys(ctx context.Context, purpose keys.SigningPurpose, algorithm fapi.SignatureAlgorithm) (keys.SigningKeySet, error) {
	return m.KeyManager.(keys.RotatingKeyManager).PublicKeys(ctx, purpose, algorithm)
}

// TestSelfIssuerRefusesAPublishedSetWithoutItsSigningKey: a key manager
// whose published keys leave out the key it signs with, or hold another
// key under that key's kid, gets no Entity Configuration: its signature
// wouldn't verify against its own "jwks". Nothing is signed.
func TestSelfIssuerRefusesAPublishedSetWithoutItsSigningKey(t *testing.T) {
	current, other := generateKey(t), generateKey(t)
	for name, published := range map[string][]keys.PublicKeyInfo{
		"another key only":                  {{KeyID: "other-key", PublicKey: &other.PublicKey}},
		"another key under the signing kid": {{KeyID: "current-key", PublicKey: &other.PublicKey}},
	} {
		manager := rotatingKeys{scriptedKeys: &scriptedKeys{KeyManager: issuerKeys(t, current, fapi.ES256, "current-key")}, published: published}
		token, err := selfIssuerOver(t, manager).EntityConfiguration(context.Background(), federation.EntityConfigurationParams{})
		if err == nil || !strings.Contains(err.Error(), `federation: the key manager's published federation_entity_signing keys don't include its signing key "current-key"`) {
			t.Errorf("EntityConfiguration(a manager publishing %s) = %q, %v, want it refused", name, token, err)
		}
		if len(manager.signContexts) != 0 {
			t.Errorf("EntityConfiguration(a manager publishing %s) signed a statement", name)
		}
	}
	// The same manager publishing its signing key is accepted.
	manager := rotatingKeys{
		scriptedKeys: &scriptedKeys{KeyManager: issuerKeys(t, current, fapi.ES256, "current-key")},
		published:    []keys.PublicKeyInfo{{KeyID: "other-key", PublicKey: &other.PublicKey}, {KeyID: "current-key", PublicKey: &current.PublicKey}},
	}
	if _, err := selfIssuerOver(t, manager).EntityConfiguration(context.Background(), federation.EntityConfigurationParams{}); err != nil {
		t.Errorf("EntityConfiguration(a manager publishing its signing key and another) = %v", err)
	}
}

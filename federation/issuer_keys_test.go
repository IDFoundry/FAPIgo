package federation_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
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
// keys.RotatingKeyManager does during a rotation's overlap: the same
// keys for every algorithm, or, when byAlgorithm is set, what it holds
// for the algorithm asked for, which may be nothing.
type rotatingKeys struct {
	*scriptedKeys
	published   []keys.PublicKeyInfo
	byAlgorithm map[fapi.SignatureAlgorithm][]keys.PublicKeyInfo
}

func (k rotatingKeys) PublicKeys(_ context.Context, _ keys.SigningPurpose, algorithm fapi.SignatureAlgorithm) (keys.SigningKeySet, error) {
	if k.byAlgorithm != nil {
		return keys.SigningKeySet{Keys: k.byAlgorithm[algorithm]}, nil
	}
	return keys.SigningKeySet{Keys: k.published}, nil
}

// federationKeys is a key manager holding each of specs as a federation
// signing key.
func federationKeys(t testing.TB, specs ...keys.SignerSpec) keys.KeyManager {
	t.Helper()
	for i := range specs {
		specs[i].Purpose = keys.FederationEntitySigning
	}
	manager, err := keys.NewKeyManagerFromSigners(specs)
	if err != nil {
		t.Fatalf("NewKeyManagerFromSigners: %v", err)
	}
	return manager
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

// threeAlgorithmKeys is a key manager holding federation signing keys of
// three algorithms: ES256 ("es-key", with "es-outgoing" still published
// from a rotation), EdDSA ("ed-key") and ES384 ("p384-key"). It returns
// the public half of each, by kid.
func threeAlgorithmKeys(t *testing.T) (keys.KeyManager, map[string]crypto.PublicKey) {
	t.Helper()
	es, outgoing := generateKey(t), generateKey(t)
	edPublic, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	manager := federationKeys(t,
		keys.SignerSpec{Algorithm: fapi.ES256, Signer: keys.HoldSigner(es), KeyID: "es-key",
			Previous: []keys.PublicKeyInfo{{KeyID: "es-outgoing", PublicKey: &outgoing.PublicKey}}},
		keys.SignerSpec{Algorithm: fapi.EdDSA, Signer: keys.HoldSigner(ed), KeyID: "ed-key"},
		keys.SignerSpec{Algorithm: fapi.ES384, Signer: keys.HoldSigner(p384), KeyID: "p384-key"},
	)
	return manager, map[string]crypto.PublicKey{
		"es-key": &es.PublicKey, "es-outgoing": &outgoing.PublicKey, "ed-key": edPublic, "p384-key": &p384.PublicKey,
	}
}

// TestIssuersRefuseInvalidAdditionalPublishedAlgorithms: the two issuers
// that take further algorithms to publish refuse a list holding an entry
// that is no algorithm, the config's own Algorithm, or one listed twice,
// naming the entry, and accept a list of other algorithms.
func TestIssuersRefuseInvalidAdditionalPublishedAlgorithms(t *testing.T) {
	const id = "https://entity.example"
	manager, clock := issuerKeys(t, generateKey(t), fapi.ES256, "k"), federation.SystemClock{}
	construct := map[string]func([]fapi.SignatureAlgorithm) error{
		"Self": func(additional []fapi.SignatureAlgorithm) error {
			_, err := federation.NewSelfIssuer(federation.SelfIssueConfig{EntityID: id, Lifetime: time.Hour, Algorithm: fapi.ES256, AdditionalPublishedAlgorithms: additional},
				federation.SelfIssueDependencies{Keys: manager, Clock: clock})
			return err
		},
		"HistoricalKeys": func(additional []fapi.SignatureAlgorithm) error {
			_, err := federation.NewHistoricalKeysIssuer(federation.HistoricalKeysIssueConfig{EntityID: id, Algorithm: fapi.ES256, AdditionalPublishedAlgorithms: additional},
				federation.HistoricalKeysIssueDependencies{Keys: manager, Clock: clock})
			return err
		},
	}
	for name, newIssuer := range construct {
		field := "federation: " + name + "IssueConfig.AdditionalPublishedAlgorithms"
		for what, tc := range map[string]struct {
			additional []fapi.SignatureAlgorithm
			want       string
		}{
			"an undefined algorithm": {[]fapi.SignatureAlgorithm{fapi.EdDSA, 255}, field + "[1] is not a signature algorithm"},
			"the signing algorithm":  {[]fapi.SignatureAlgorithm{fapi.ES256}, field + "[0] is ES256, the algorithm signed with: list only further algorithms"},
			"an algorithm twice":     {[]fapi.SignatureAlgorithm{fapi.EdDSA, fapi.ES384, fapi.EdDSA}, field + "[2] repeats EdDSA"},
		} {
			if err := newIssuer(tc.additional); err == nil || err.Error() != tc.want {
				t.Errorf("%s listing %s = %v, want %q", name, what, err, tc.want)
			}
		}
		if err := newIssuer([]fapi.SignatureAlgorithm{fapi.EdDSA, fapi.ES384}); err != nil {
			t.Errorf("%s listing two further algorithms: %v", name, err)
		}
	}
}

// publishedKeyIDs issues an Entity Configuration with issuer and returns
// the kids of its "jwks" in the order it lists them, after checking each
// key against want and the statement against the key its header names.
func publishedKeyIDs(t *testing.T, issuer *federation.SelfIssuer, want map[string]crypto.PublicKey) []string {
	t.Helper()
	token, err := issuer.EntityConfiguration(context.Background(), federation.EntityConfigurationParams{})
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
	parsed, err := jose.ParseJWKSet(stmt.ClaimedJWKS())
	if err != nil || len(parsed) != len(set.Keys) {
		t.Fatalf("jose.ParseJWKSet(the statement's jwks) = %d of %d keys, %v", len(parsed), len(set.Keys), err)
	}
	var kids []string
	for _, k := range parsed {
		if !samePublic(k.PublicKey, want[k.KeyID]) {
			t.Errorf("the jwks' key %q isn't the key manager's", k.KeyID)
		}
	}
	for _, k := range set.Keys {
		kids = append(kids, k.KeyID)
	}
	compact, err := jose.ParseCompact(token)
	if err != nil {
		t.Fatalf("ParseCompact: %v", err)
	}
	if err := compact.Verify(want[compact.Header.KeyID], compact.Header.Algorithm); err != nil {
		t.Errorf("the statement doesn't verify against the key its kid %q names: %v", compact.Header.KeyID, err)
	}
	if compact.Header.KeyID != "es-key" || compact.Header.Algorithm != fapi.ES256 {
		t.Errorf("the statement is signed with %q at %v, want the ES256 signing key", compact.Header.KeyID, compact.Header.Algorithm)
	}
	return kids
}

// TestSelfIssuerPublishesAdditionalAlgorithmsKeys: an Entity
// Configuration's "jwks" holds the key manager's keys of the signing
// algorithm, a rotation's outgoing key included, then those of each
// further algorithm the config lists, in the config's order, and none of
// an algorithm it doesn't list. It is still signed with the signing
// algorithm's key.
func TestSelfIssuerPublishesAdditionalAlgorithmsKeys(t *testing.T) {
	manager, public := threeAlgorithmKeys(t)
	for name, tc := range map[string]struct {
		additional []fapi.SignatureAlgorithm
		want       []string
	}{
		"none":            {nil, []string{"es-key", "es-outgoing"}},
		"EdDSA":           {[]fapi.SignatureAlgorithm{fapi.EdDSA}, []string{"es-key", "es-outgoing", "ed-key"}},
		"EdDSA and ES384": {[]fapi.SignatureAlgorithm{fapi.EdDSA, fapi.ES384}, []string{"es-key", "es-outgoing", "ed-key", "p384-key"}},
		"ES384 and EdDSA": {[]fapi.SignatureAlgorithm{fapi.ES384, fapi.EdDSA}, []string{"es-key", "es-outgoing", "p384-key", "ed-key"}},
	} {
		issuer, err := federation.NewSelfIssuer(
			federation.SelfIssueConfig{EntityID: "https://rp.example.org", Lifetime: time.Hour, Algorithm: fapi.ES256, AdditionalPublishedAlgorithms: tc.additional},
			federation.SelfIssueDependencies{Keys: manager, Clock: federation.SystemClock{}})
		if err != nil {
			t.Fatalf("NewSelfIssuer(%s): %v", name, err)
		}
		if got := publishedKeyIDs(t, issuer, public); !slices.Equal(got, tc.want) {
			t.Errorf("listing %s, the jwks holds %q, want %q", name, got, tc.want)
		}
	}
}

// TestIssuersFailWithoutAKeyOfAListedAlgorithm: when the key manager
// has no federation key of a further algorithm the config lists, the
// Entity Configuration and the Historical Keys response fail, without
// signing, rather than publish or count a shorter set: whether the
// manager answers with an error or with an empty set.
func TestIssuersFailWithoutAKeyOfAListedAlgorithm(t *testing.T) {
	key := generateKey(t)
	additional := []fapi.SignatureAlgorithm{fapi.EdDSA}
	for name, tc := range map[string]struct {
		manager func(*scriptedKeys) keys.KeyManager
		want    string
	}{
		"an error": {func(m *scriptedKeys) keys.KeyManager { return rotatingManager{m} }, "federation: build the federation jwks: "},
		"an empty set": {func(m *scriptedKeys) keys.KeyManager {
			return rotatingKeys{scriptedKeys: m, byAlgorithm: map[fapi.SignatureAlgorithm][]keys.PublicKeyInfo{
				fapi.ES256: {{KeyID: "es-key", PublicKey: &key.PublicKey}},
			}}
		}, "federation: the key manager publishes no federation_entity_signing key for EdDSA"},
	} {
		scripted := &scriptedKeys{KeyManager: issuerKeys(t, key, fapi.ES256, "es-key")}
		manager := tc.manager(scripted)
		self, err := federation.NewSelfIssuer(
			federation.SelfIssueConfig{EntityID: "https://rp.example.org", Lifetime: time.Hour, Algorithm: fapi.ES256, AdditionalPublishedAlgorithms: additional},
			federation.SelfIssueDependencies{Keys: manager, Clock: federation.SystemClock{}})
		if err != nil {
			t.Fatalf("NewSelfIssuer: %v", err)
		}
		historical, err := federation.NewHistoricalKeysIssuer(
			federation.HistoricalKeysIssueConfig{EntityID: "https://rp.example.org", Algorithm: fapi.ES256, AdditionalPublishedAlgorithms: additional},
			federation.HistoricalKeysIssueDependencies{Keys: manager, Clock: federation.SystemClock{}})
		if err != nil {
			t.Fatalf("NewHistoricalKeysIssuer: %v", err)
		}
		if token, err := self.EntityConfiguration(context.Background(), federation.EntityConfigurationParams{}); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("EntityConfiguration(a manager answering %s for EdDSA) = %q, %v, want an error holding %q", name, token, err, tc.want)
		}
		if token, err := historical.Response(context.Background(), nil); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("Response(a manager answering %s for EdDSA) = %q, %v, want an error holding %q", name, token, err, tc.want)
		}
		if len(scripted.signContexts) != 0 {
			t.Errorf("with a manager answering %s for EdDSA, %d statements were signed", name, len(scripted.signContexts))
		}
	}
}

// TestHistoricalKeysIssuerRefusesAKeyPublishedUnderAnAdditionalAlgorithm:
// a key the key manager holds for a further algorithm the config lists
// is still in the Entity Configuration, so it is refused as a retired
// key, by kid and by key. The same key is accepted by an issuer whose
// config doesn't list its algorithm, since its Entity Configuration
// doesn't publish it.
func TestHistoricalKeysIssuerRefusesAKeyPublishedUnderAnAdditionalAlgorithm(t *testing.T) {
	manager, public := threeAlgorithmKeys(t)
	issuerListing := func(additional ...fapi.SignatureAlgorithm) *federation.HistoricalKeysIssuer {
		issuer, err := federation.NewHistoricalKeysIssuer(
			federation.HistoricalKeysIssueConfig{EntityID: "https://entity.example.org", Algorithm: fapi.ES256, AdditionalPublishedAlgorithms: additional},
			federation.HistoricalKeysIssueDependencies{Keys: manager, Clock: federation.SystemClock{}})
		if err != nil {
			t.Fatalf("NewHistoricalKeysIssuer: %v", err)
		}
		return issuer
	}
	retired := map[string]federation.HistoricalKeyParams{
		"its kid":              {KeyID: "ed-key", Algorithm: fapi.ES256, PublicKey: &generateKey(t).PublicKey, ExpiresAt: time.Now()},
		"it under another kid": {KeyID: "renamed", Algorithm: fapi.EdDSA, PublicKey: public["ed-key"], ExpiresAt: time.Now()},
	}
	for name, k := range retired {
		_, err := issuerListing(fapi.ES384, fapi.EdDSA).Response(context.Background(), []federation.HistoricalKeyParams{k})
		if err == nil || !strings.Contains(err.Error(), "is still published in the entity's jwks") {
			t.Errorf("Response(the EdDSA key, by %s), EdDSA listed = %v, want it refused as still published", name, err)
		}
		if _, err := issuerListing(fapi.ES384).Response(context.Background(), []federation.HistoricalKeyParams{k}); err != nil {
			t.Errorf("Response(the EdDSA key, by %s), EdDSA not listed = %v, want it accepted", name, err)
		}
	}
}

// TestNewHistoricalKeysIssuerCopiesItsConfig: editing the caller's
// AdditionalRevocationReasons or AdditionalPublishedAlgorithms in place
// after NewHistoricalKeysIssuer changes nothing the issuer accepts or
// refuses.
func TestNewHistoricalKeysIssuerCopiesItsConfig(t *testing.T) {
	manager, public := threeAlgorithmKeys(t)
	cfg := federation.HistoricalKeysIssueConfig{
		EntityID: "https://entity.example.org", Algorithm: fapi.ES256,
		AdditionalRevocationReasons:   []federation.KeyRevocationReason{"ceremony-aborted"},
		AdditionalPublishedAlgorithms: []fapi.SignatureAlgorithm{fapi.EdDSA},
	}
	issuer, err := federation.NewHistoricalKeysIssuer(cfg, federation.HistoricalKeysIssueDependencies{Keys: manager, Clock: federation.SystemClock{}})
	if err != nil {
		t.Fatalf("NewHistoricalKeysIssuer: %v", err)
	}
	cfg.AdditionalRevocationReasons[0] = "other"
	cfg.AdditionalPublishedAlgorithms[0] = fapi.ES384

	now := time.Now()
	aborted := federation.HistoricalKeyParams{
		KeyID: "old-key", Algorithm: fapi.ES256, PublicKey: &generateKey(t).PublicKey, ExpiresAt: now,
		Revoked: &federation.KeyRevocation{RevokedAt: now, Reason: "ceremony-aborted"},
	}
	if _, err := issuer.Response(context.Background(), []federation.HistoricalKeyParams{aborted}); err != nil {
		t.Errorf("Response(the configured revocation reason) = %v, want it still accepted", err)
	}
	stillPublished := federation.HistoricalKeyParams{KeyID: "renamed", Algorithm: fapi.EdDSA, PublicKey: public["ed-key"], ExpiresAt: now}
	if _, err := issuer.Response(context.Background(), []federation.HistoricalKeyParams{stillPublished}); err == nil || !strings.Contains(err.Error(), "is still published in the entity's jwks") {
		t.Errorf("Response(a key of the configured further algorithm) = %v, want it still refused", err)
	}
	notListed := federation.HistoricalKeyParams{KeyID: "renamed", Algorithm: fapi.ES384, PublicKey: public["p384-key"], ExpiresAt: now}
	if _, err := issuer.Response(context.Background(), []federation.HistoricalKeyParams{notListed}); err != nil {
		t.Errorf("Response(a key of the algorithm written into the caller's list afterwards) = %v, want it accepted", err)
	}
}

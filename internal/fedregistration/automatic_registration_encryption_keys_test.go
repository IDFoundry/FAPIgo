package fedregistration_test

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/fedregistration"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/storage"
)

// rpEncryptionKeys are a Relying Party's keys to encrypt to, as its
// openid_relying_party metadata publishes them (rpEncryptionJWKS).
type rpEncryptionKeys struct {
	ec, ec2 *ecdh.PrivateKey
	rsa     *rsa.PrivateKey
}

func newRPEncryptionKeys(t *testing.T) rpEncryptionKeys {
	t.Helper()
	ec, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ecdh.GenerateKey: %v", err)
	}
	ec2, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ecdh.GenerateKey: %v", err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	return rpEncryptionKeys{ec: ec, ec2: ec2, rsa: rsaKey}
}

// encryptionJWK is pub's JWK for alg under kid, with edit applied to
// its members.
func encryptionJWK(t *testing.T, pub crypto.PublicKey, alg fapi.KeyManagementAlgorithm, kid string, edit func(map[string]any)) json.RawMessage {
	t.Helper()
	jwk, err := jose.NewEncryptionJWK(pub, alg)
	if err != nil {
		t.Fatalf("jose.NewEncryptionJWK: %v", err)
	}
	raw, err := jwk.WithKeyID(kid).MarshalJSON()
	if err != nil {
		t.Fatalf("marshal jwk: %v", err)
	}
	var members map[string]any
	if err := json.Unmarshal(raw, &members); err != nil {
		t.Fatalf("unmarshal jwk: %v", err)
	}
	if edit != nil {
		edit(members)
	}
	out, err := json.Marshal(members)
	if err != nil {
		t.Fatalf("marshal jwk: %v", err)
	}
	return out
}

// jwks is the Relying Party's JWK Set: its signing key rpOIDCKey
// ("rp-oidc"); "rp-enc-ec", an ECDH-ES+A256KW key published with
// "use":"enc" and no "alg"; "rp-enc-ec-2", another published with its
// "alg", as during a rotation; "rp-enc-rsa", an RSA-OAEP-256 key; and
// three entries that are no keys to encrypt to, each naming an
// encryption algorithm: one marked "use":"sig", one whose "key_ops"
// only verifies, and one carrying a private key member.
func (k rpEncryptionKeys) jwks(t *testing.T, rpOIDCKey *ecdsa.PrivateKey) json.RawMessage {
	t.Helper()
	var signing struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(jwksFor(t, "rp-oidc", rpOIDCKey), &signing); err != nil {
		t.Fatalf("unmarshal signing jwks: %v", err)
	}
	entries := append(signing.Keys,
		encryptionJWK(t, k.ec.PublicKey(), fapi.ECDHESA256KW, "rp-enc-ec", func(m map[string]any) { delete(m, "alg") }),
		encryptionJWK(t, k.ec2.PublicKey(), fapi.ECDHESA256KW, "rp-enc-ec-2", nil),
		encryptionJWK(t, &k.rsa.PublicKey, fapi.RSAOAEP256, "rp-enc-rsa", nil),
		encryptionJWK(t, &k.rsa.PublicKey, fapi.RSAOAEP256, "rp-sig-marked", func(m map[string]any) { m["use"] = "sig" }),
		encryptionJWK(t, k.ec.PublicKey(), fapi.ECDHESA256KW, "rp-verify-only", func(m map[string]any) {
			delete(m, "use")
			m["key_ops"] = []string{"verify"}
		}),
		encryptionJWK(t, k.ec.PublicKey(), fapi.ECDHESA256KW, "rp-private", func(m map[string]any) {
			m["d"] = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA"
		}),
	)
	set, err := json.Marshal(map[string][]json.RawMessage{"keys": entries})
	if err != nil {
		t.Fatalf("marshal jwks: %v", err)
	}
	return set
}

// publicKey is the key the Relying Party's JWK Set publishes under kid.
func (k rpEncryptionKeys) publicKey(kid string) crypto.PublicKey {
	switch kid {
	case "rp-enc-ec":
		return k.ec.PublicKey()
	case "rp-enc-ec-2":
		return k.ec2.PublicKey()
	case "rp-enc-rsa":
		return &k.rsa.PublicKey
	}
	return nil
}

// checkPublished fails the test unless every key in set is, for alg, the
// key the Relying Party's JWK Set publishes under its kid.
func (k rpEncryptionKeys) checkPublished(t *testing.T, set keys.ClientEncryptionKeySet, alg fapi.KeyManagementAlgorithm) {
	t.Helper()
	for _, got := range set.Keys {
		want, ok := k.publicKey(got.KeyID).(interface{ Equal(crypto.PublicKey) bool })
		if !ok || !want.Equal(got.PublicKey) || got.Algorithm != alg {
			t.Errorf("key %q = %v %T, want the Relying Party's published %v key", got.KeyID, got.Algorithm, got.PublicKey, alg)
		}
	}
}

// encryptingRPMetadata is rpMetadataBuilder's metadata publishing jwks
// inline, or, with jwksURI, at the fixture's "/jwks.json".
func encryptingRPMetadata(t *testing.T, jwks func(rpOIDCKey *ecdsa.PrivateKey) json.RawMessage, jwksURI bool) func(rpID string, rpOIDCKey *ecdsa.PrivateKey) json.RawMessage {
	return func(rpID string, rpOIDCKey *ecdsa.PrivateKey) json.RawMessage {
		t.Helper()
		metadata := map[string]any{
			"redirect_uris":                   []string{rpID + "/cb"},
			"token_endpoint_auth_method":      "private_key_jwt",
			"token_endpoint_auth_signing_alg": "ES256",
		}
		if jwksURI {
			metadata["jwks_uri"] = rpID + "/jwks.json"
		} else {
			metadata["jwks"] = json.RawMessage(jwks(rpOIDCKey))
		}
		raw, err := json.Marshal(metadata)
		if err != nil {
			t.Fatalf("marshal openid_relying_party metadata: %v", err)
		}
		return raw
	}
}

// setupEncryptingRP is the fixture with an RP publishing encKeys' JWK
// Set inline, or at its jwks_uri.
func setupEncryptingRP(t *testing.T, encKeys rpEncryptionKeys, jwksURI bool) *automaticRegistrationFixture {
	t.Helper()
	jwks := func(rpOIDCKey *ecdsa.PrivateKey) json.RawMessage { return encKeys.jwks(t, rpOIDCKey) }
	f := setupAutomaticRegistrationFixture(t, encryptingRPMetadata(t, jwks, jwksURI))
	if jwksURI {
		serveJWKS(f, jwks(f.rpOIDCKey))
	}
	return f
}

// serveJWKS serves body at f's Relying Party's jwks_uri.
func serveJWKS(f *automaticRegistrationFixture, body json.RawMessage) {
	f.rpMux.HandleFunc("/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write(body)
	})
}

// staticEncryptionKeySource resolves exactly one client ID to a fixed
// keys.ClientEncryptionKeySet, failing for every other ID: the
// encryption keys of statically registered clients.
type staticEncryptionKeySource struct {
	id     fapi.ClientID
	keySet keys.ClientEncryptionKeySet
}

func (s staticEncryptionKeySource) ResolveEncryptionKeys(_ context.Context, req keys.ClientEncryptionKeyRequest) (keys.ClientEncryptionKeySet, error) {
	if req.ClientID == s.id {
		return s.keySet, nil
	}
	return keys.ClientEncryptionKeySet{}, fmt.Errorf("staticEncryptionKeySource: no such client %q", req.ClientID)
}

// alwaysFailsEncryptionKeySource mirrors alwaysFailsKeySource for
// keys.ClientEncryptionKeySource.
type alwaysFailsEncryptionKeySource struct{}

func (alwaysFailsEncryptionKeySource) ResolveEncryptionKeys(context.Context, keys.ClientEncryptionKeyRequest) (keys.ClientEncryptionKeySet, error) {
	return keys.ClientEncryptionKeySet{}, fmt.Errorf("alwaysFailsEncryptionKeySource: no such client")
}

// newAutomaticEncryptionKeySource is an AutomaticClientEncryptionKeySource
// over underlying and a repository over clients and f's federation.
func newAutomaticEncryptionKeySource(t *testing.T, f *automaticRegistrationFixture, clients storage.ClientRepository, underlying keys.ClientEncryptionKeySource) *fedregistration.AutomaticClientEncryptionKeySource {
	t.Helper()
	repo, err := fedregistration.NewAutomaticClientRepository(validAutomaticRegistrationConfig(), fedregistration.AutomaticRegistrationDependencies{Clients: clients, Resolver: f.newResolver(t), HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}
	src, err := fedregistration.NewAutomaticClientEncryptionKeySource(underlying, repo)
	if err != nil {
		t.Fatalf("NewAutomaticClientEncryptionKeySource: %v", err)
	}
	return src
}

// keyIDs is set's keys' kids, in order.
func keyIDs(set keys.ClientEncryptionKeySet) []string {
	ids := []string{}
	for _, k := range set.Keys {
		ids = append(ids, k.KeyID)
	}
	return ids
}

// TestAutomaticClientEncryptionKeySourceResolvesFromRelyingPartyMetadata:
// an automatically registered Relying Party's keys to encrypt to come
// from the JWK Set of its openid_relying_party metadata, inline or at
// its jwks_uri. A key is one to encrypt to by its "alg", or by
// "use":"enc" and its type when it has none; one marked "use":"sig",
// whose "key_ops" rule out encryption or carrying a private member is
// not, nor is a signing key. Keys are narrowed to the requested
// algorithm, and to the requested kid when there is one, as
// keys.StaticClientKeys narrows a registered "jwks".
func TestAutomaticClientEncryptionKeySourceResolvesFromRelyingPartyMetadata(t *testing.T) {
	encKeys := newRPEncryptionKeys(t)
	for _, jwksURI := range []bool{false, true} {
		t.Run(fmt.Sprintf("jwks_uri=%v", jwksURI), func(t *testing.T) {
			f := setupEncryptingRP(t, encKeys, jwksURI)
			src := newAutomaticEncryptionKeySource(t, f, alwaysFailsRepository{}, alwaysFailsEncryptionKeySource{})
			for _, tc := range []struct {
				name string
				alg  fapi.KeyManagementAlgorithm
				kid  string
				want []string
			}{
				{"ECDH-ES+A256KW", fapi.ECDHESA256KW, "", []string{"rp-enc-ec", "rp-enc-ec-2"}},
				{"ECDH-ES+A256KW, kid", fapi.ECDHESA256KW, "rp-enc-ec-2", []string{"rp-enc-ec-2"}},
				{"RSA-OAEP-256", fapi.RSAOAEP256, "", []string{"rp-enc-rsa"}},
				{"RSA-OAEP-256, kid", fapi.RSAOAEP256, "rp-enc-rsa", []string{"rp-enc-rsa"}},
				{"kid of another algorithm's key", fapi.RSAOAEP256, "rp-enc-ec", []string{}},
				{"kid of the signing key", fapi.ECDHESA256KW, "rp-oidc", []string{}},
				{"kid of a key marked for signing", fapi.RSAOAEP256, "rp-sig-marked", []string{}},
				{"kid of a key only verifying", fapi.ECDHESA256KW, "rp-verify-only", []string{}},
				{"kid of a key with a private member", fapi.ECDHESA256KW, "rp-private", []string{}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					set, err := src.ResolveEncryptionKeys(context.Background(), keys.ClientEncryptionKeyRequest{
						ClientID: fapi.ClientID(f.rpID), Purpose: keys.IDTokenEncryption, Algorithm: tc.alg, KeyID: tc.kid,
					})
					if err != nil {
						t.Fatalf("ResolveEncryptionKeys: %v", err)
					}
					if got := keyIDs(set); !slices.Equal(got, tc.want) {
						t.Fatalf("ResolveEncryptionKeys kids = %q, want %q", got, tc.want)
					}
					encKeys.checkPublished(t, set, tc.alg)
				})
			}
		})
	}
}

// TestAutomaticClientEncryptionKeySourceStaticClientUsesUnderlyingOnly:
// a client the underlying repository registers statically is encrypted
// to the underlying key source's keys alone, even when its client_id is
// an Entity Identifier whose federation metadata publishes keys to
// encrypt to, which a superior in its Trust Chain can set. An empty set
// or an error from the underlying source is the answer, and federation
// isn't consulted at all.
func TestAutomaticClientEncryptionKeySourceStaticClientUsesUnderlyingOnly(t *testing.T) {
	encKeys := newRPEncryptionKeys(t)
	staticKey, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ecdh.GenerateKey: %v", err)
	}
	for _, tc := range []struct {
		name    string
		keySet  keys.ClientEncryptionKeySet
		failing bool
		want    []string
	}{
		{name: "static key", keySet: keys.ClientEncryptionKeySet{Keys: []keys.ClientEncryptionKey{
			{KeyID: "static-enc", Algorithm: fapi.ECDHESA256KW, PublicKey: staticKey.PublicKey()},
		}}, want: []string{"static-enc"}},
		{name: "no static key", want: []string{}},
		{name: "underlying error", failing: true, want: []string{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkStaticClientEncryptionKeys(t, encKeys, tc.keySet, tc.failing, tc.want)
		})
	}
}

// checkStaticClientEncryptionKeys registers an RP statically whose
// federation metadata publishes encKeys, with an underlying key source
// answering keySet (or failing), and checks the keys resolved for it are
// those with the key IDs want, the underlying source's alone, with
// nothing fetched from the federation.
func checkStaticClientEncryptionKeys(t *testing.T, encKeys rpEncryptionKeys, keySet keys.ClientEncryptionKeySet, failing bool, want []string) {
	t.Helper()
	f := setupEncryptingRP(t, encKeys, false)
	staticClient, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID: fapi.ClientID(f.rpID), RedirectURIs: []fapi.RegisteredRedirectURI{fapi.RegisteredRedirectURI(f.rpID + "/static-cb")},
		ClientAuthMethod: storage.ClientAuthMethodPrivateKeyJWT, ClientAssertionAlgorithm: fapi.ES256,
		SenderConstrain: storage.SenderConstrainDPoP, AllowedScopes: []string{"openid"},
	})
	if err != nil {
		t.Fatalf("storage.NewRegisteredClient: %v", err)
	}
	var underlying keys.ClientEncryptionKeySource = staticEncryptionKeySource{id: fapi.ClientID(f.rpID), keySet: keySet}
	if failing {
		underlying = alwaysFailsEncryptionKeySource{}
	}
	src := newAutomaticEncryptionKeySource(t, f, staticRepository{id: fapi.ClientID(f.rpID), client: staticClient}, underlying)

	set, err := src.ResolveEncryptionKeys(context.Background(), keys.ClientEncryptionKeyRequest{
		ClientID: fapi.ClientID(f.rpID), Purpose: keys.IDTokenEncryption, Algorithm: fapi.ECDHESA256KW,
	})
	if (err != nil) != failing {
		t.Fatalf("ResolveEncryptionKeys error = %v, want error %v", err, failing)
	}
	if got := keyIDs(set); !slices.Equal(got, want) {
		t.Errorf("ResolveEncryptionKeys kids = %q, want %q: only the static client's own keys", got, want)
	}
	if n := atomic.LoadInt32(f.rpConfigCalls); n != 0 {
		t.Errorf("RP's own well-known endpoint was fetched %d times, want 0 for a statically registered client", n)
	}
}

// TestAutomaticClientEncryptionKeySourceFederationClientUsesFederationKeysOnly:
// a client the underlying repository doesn't register is an
// automatically registered one, and its keys come from its federation
// metadata, not from the underlying key source, even one answering for
// its client_id.
func TestAutomaticClientEncryptionKeySourceFederationClientUsesFederationKeysOnly(t *testing.T) {
	encKeys := newRPEncryptionKeys(t)
	f := setupEncryptingRP(t, encKeys, false)
	otherKey, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ecdh.GenerateKey: %v", err)
	}
	underlying := staticEncryptionKeySource{id: fapi.ClientID(f.rpID), keySet: keys.ClientEncryptionKeySet{Keys: []keys.ClientEncryptionKey{
		{KeyID: "static-enc", Algorithm: fapi.ECDHESA256KW, PublicKey: otherKey.PublicKey()},
	}}}
	src := newAutomaticEncryptionKeySource(t, f, alwaysFailsRepository{}, underlying)
	set, err := src.ResolveEncryptionKeys(context.Background(), keys.ClientEncryptionKeyRequest{
		ClientID: fapi.ClientID(f.rpID), Purpose: keys.UserInfoEncryption, Algorithm: fapi.ECDHESA256KW, KeyID: "rp-enc-ec",
	})
	if err != nil {
		t.Fatalf("ResolveEncryptionKeys: %v", err)
	}
	if got := keyIDs(set); !slices.Equal(got, []string{"rp-enc-ec"}) {
		t.Errorf("ResolveEncryptionKeys kids = %q, want only the federation-published rp-enc-ec", got)
	}
}

// TestAutomaticClientEncryptionKeySourceDoesNotMaskAnUnavailableStore:
// when the client repository can't answer, whether the client is
// statically registered is unknown, so its error is returned rather than
// either source's keys.
func TestAutomaticClientEncryptionKeySourceDoesNotMaskAnUnavailableStore(t *testing.T) {
	f := setupEncryptingRP(t, newRPEncryptionKeys(t), false)
	src := newAutomaticEncryptionKeySource(t, f, unavailableRepository{}, alwaysFailsEncryptionKeySource{})
	_, err := src.ResolveEncryptionKeys(context.Background(), keys.ClientEncryptionKeyRequest{
		ClientID: fapi.ClientID(f.rpID), Purpose: keys.IDTokenEncryption, Algorithm: fapi.ECDHESA256KW,
	})
	if !errors.Is(err, storage.ErrStoreUnavailable) {
		t.Errorf("ResolveEncryptionKeys error = %v, want storage.ErrStoreUnavailable", err)
	}
	if n := atomic.LoadInt32(f.rpConfigCalls); n != 0 {
		t.Errorf("RP's own well-known endpoint was fetched %d times, want 0", n)
	}
}

// TestAutomaticClientEncryptionKeySourceUnresolvableClient: a client_id
// neither repository registers and that isn't an Entity Identifier gets
// the registration's own error, not an empty set.
func TestAutomaticClientEncryptionKeySourceUnresolvableClient(t *testing.T) {
	f := setupEncryptingRP(t, newRPEncryptionKeys(t), false)
	src := newAutomaticEncryptionKeySource(t, f, alwaysFailsRepository{}, alwaysFailsEncryptionKeySource{})
	_, err := src.ResolveEncryptionKeys(context.Background(), keys.ClientEncryptionKeyRequest{
		ClientID: "plain-client", Purpose: keys.IDTokenEncryption, Algorithm: fapi.ECDHESA256KW,
	})
	if err == nil || !strings.Contains(err.Error(), "not a valid federation entity ID") {
		t.Errorf("ResolveEncryptionKeys error = %v, want the registration's own error", err)
	}
}

// capEncryptionKeySource is staticEncryptionKeySource with an explicit
// keys.KeySourceAssurance declaration.
type capEncryptionKeySource struct {
	staticEncryptionKeySource
	caps keys.KeySourceCapabilities
}

func (s capEncryptionKeySource) KeySourceCapabilities() keys.KeySourceCapabilities { return s.caps }

// TestAutomaticClientEncryptionKeySourceCapabilitiesForwardsUnderlying:
// the source declares what Underlying declares, and nothing when
// Underlying doesn't, since Underlying answers for every statically
// registered client.
func TestAutomaticClientEncryptionKeySourceCapabilitiesForwardsUnderlying(t *testing.T) {
	f := setupEncryptingRP(t, newRPEncryptionKeys(t), false)
	declaring := capEncryptionKeySource{caps: keys.KeySourceCapabilities{LiveFetchHardened: true}}
	if got := newAutomaticEncryptionKeySource(t, f, alwaysFailsRepository{}, declaring).KeySourceCapabilities(); !got.LiveFetchHardened {
		t.Errorf("Capabilities() = %+v, want LiveFetchHardened forwarded from Underlying", got)
	}
	if got := newAutomaticEncryptionKeySource(t, f, alwaysFailsRepository{}, staticEncryptionKeySource{}).KeySourceCapabilities(); got.LiveFetchHardened {
		t.Errorf("Capabilities() = %+v, want the zero value when Underlying doesn't implement keys.KeySourceAssurance", got)
	}
}

func TestNewAutomaticClientEncryptionKeySourceRejectsMissingArguments(t *testing.T) {
	f := setupEncryptingRP(t, newRPEncryptionKeys(t), false)
	repo, err := fedregistration.NewAutomaticClientRepository(validAutomaticRegistrationConfig(), fedregistration.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: f.newResolver(t), HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}
	if _, err := fedregistration.NewAutomaticClientEncryptionKeySource(nil, repo); err == nil || err.Error() != "federation: NewAutomaticClientEncryptionKeySource: underlying is required" {
		t.Errorf("NewAutomaticClientEncryptionKeySource(nil underlying) = %v, want underlying named", err)
	}
	if _, err := fedregistration.NewAutomaticClientEncryptionKeySource(alwaysFailsEncryptionKeySource{}, nil); err == nil || err.Error() != "federation: NewAutomaticClientEncryptionKeySource: repo is required" {
		t.Errorf("NewAutomaticClientEncryptionKeySource(nil repository) = %v, want repo named", err)
	}
}

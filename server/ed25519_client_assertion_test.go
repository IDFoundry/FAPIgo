package server_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/clientassertion"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/keys/ephemeral"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
)

// okpJWKS is a JWK Set holding the Ed25519 key pub, with "kid" kid and
// "alg" alg, each left out when "".
func okpJWKS(t *testing.T, pub ed25519.PublicKey, kid, alg string) []byte {
	t.Helper()
	entry := map[string]string{"kty": "OKP", "crv": "Ed25519", "x": base64.RawURLEncoding.EncodeToString(pub), "use": "sig"}
	if kid != "" {
		entry["kid"] = kid
	}
	if alg != "" {
		entry["alg"] = alg
	}
	body, err := json.Marshal(map[string][]map[string]string{"keys": {entry}})
	if err != nil {
		t.Fatalf("marshal jwks: %v", err)
	}
	return body
}

// okpKeySource builds a ClientKeySource publishing pub as testClientID's
// key, with kid and labelled alg ("" for no "alg", which reads as
// EdDSA).
type okpKeySource func(t *testing.T, pub ed25519.PublicKey, kid, alg string) keys.ClientKeySource

// okpKeySources are the client key sources this module provides, and
// one returning every key of a client's whatever is asked, which leaves
// choosing among them to the server.
func okpKeySources() map[string]okpKeySource {
	label := func(t *testing.T, alg string) fapi.SignatureAlgorithm {
		t.Helper()
		if alg == "" {
			return fapi.EdDSA
		}
		parsed, err := fapi.ParseSignatureAlgorithm(alg)
		if err != nil {
			t.Fatal(err)
		}
		return parsed
	}
	return map[string]okpKeySource{
		"StaticClientKeys JWKS": func(t *testing.T, pub ed25519.PublicKey, kid, alg string) keys.ClientKeySource {
			src, err := keys.NewStaticClientKeys(map[fapi.ClientID]keys.ClientKeyMaterial{testClientID: {JWKS: okpJWKS(t, pub, kid, alg)}})
			if err != nil {
				t.Fatalf("NewStaticClientKeys: %v", err)
			}
			return src
		},
		"StaticClientKeys key": func(t *testing.T, pub ed25519.PublicKey, kid, alg string) keys.ClientKeySource {
			src, err := keys.NewStaticClientKeys(map[fapi.ClientID]keys.ClientKeyMaterial{testClientID: {
				VerificationKeys: []keys.VerificationKey{{KeyID: kid, Algorithm: label(t, alg), PublicKey: pub}},
			}})
			if err != nil {
				t.Fatalf("NewStaticClientKeys: %v", err)
			}
			return src
		},
		"ClientJWKSSource": func(t *testing.T, pub ed25519.PublicKey, kid, alg string) keys.ClientKeySource {
			doc := okpJWKS(t, pub, kid, alg)
			src, err := keys.NewClientJWKSSource(nil, func(_ context.Context, id fapi.ClientID) (fapi.URL, []byte, error) {
				if id != testClientID {
					return fapi.URL{}, nil, errors.New("unknown client")
				}
				return fapi.URL{}, doc, nil
			})
			if err != nil {
				t.Fatalf("NewClientJWKSSource: %v", err)
			}
			return src
		},
		"keys/ephemeral": func(t *testing.T, pub ed25519.PublicKey, kid, alg string) keys.ClientKeySource {
			src, err := ephemeral.NewClientKeySource(nil, []ephemeral.ClientKeySpec{{ClientID: testClientID, JWKS: okpJWKS(t, pub, kid, alg)}})
			if err != nil {
				t.Fatalf("ephemeral.NewClientKeySource: %v", err)
			}
			return src
		},
		"a source returning every key": func(t *testing.T, pub ed25519.PublicKey, kid, alg string) keys.ClientKeySource {
			return &fakeClientKeySource{keysByClient: map[fapi.ClientID][]keys.VerificationKey{
				testClientID: {{KeyID: kid, Algorithm: label(t, alg), PublicKey: pub}},
			}}
		},
	}
}

// newRegisteredAlgorithmServer is newHarness with testClientID
// registered for registered as its client assertion algorithm, its keys
// resolved through source, and the server accepting client assertions
// signed with any of allowed.
func newRegisteredAlgorithmServer(t *testing.T, registered fapi.SignatureAlgorithm, allowed server.AlgorithmSet, source keys.ClientKeySource) harness {
	t.Helper()
	h := newHarness(t, server.ProfileFAPISecurity, false)
	client, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID:                       testClientID,
		RedirectURIs:             []fapi.RegisteredRedirectURI{testRedirectURI},
		ClientAssertionAlgorithm: registered,
		AllowedScopes:            []string{"openid", "accounts", "offline_access"},
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	h.clients.clients[testClientID] = client
	cfg, deps := h.cfg, h.deps
	cfg.Algorithms.ClientAssertion = allowed
	deps.ClientKeys = source
	srv, err := server.New(cfg, deps)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	h.server = srv
	return h
}

// pushWithOKPAssertion pushes an authorization request authenticated
// by a client assertion signed with the Ed25519 key key under alg,
// naming kid.
func pushWithOKPAssertion(t *testing.T, h harness, key ed25519.PrivateKey, alg fapi.SignatureAlgorithm, kid string) error {
	t.Helper()
	assertion, err := clientassertion.CreateAssertion(clientassertion.AssertionRequest{
		Signer: key, Algorithm: alg, KeyID: kid,
		ClientID: testClientID.String(), Audience: testIssuer,
		Now: h.now, Lifetime: 30 * time.Second,
	})
	if err != nil {
		t.Fatalf("CreateAssertion(%v): %v", alg, err)
	}
	_, err = h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP: server.FormRequest{Parameters: plainFormParameters(t, assertion, nil)},
	})
	return err
}

// signerKeyID is the kid keys.NewKeyManagerFromSigners derives for key,
// given without one, as a client assertion signing key for alg.
func signerKeyID(t *testing.T, key ed25519.PrivateKey, alg fapi.SignatureAlgorithm) string {
	t.Helper()
	km, err := keys.NewKeyManagerFromSigners([]keys.SignerSpec{{Purpose: keys.ClientAuthentication, Algorithm: alg, Signer: keys.HoldSigner(key)}})
	if err != nil {
		t.Fatalf("NewKeyManagerFromSigners(%v): %v", alg, err)
	}
	info, err := km.PublicKey(context.Background(), keys.ClientAuthentication, alg)
	if err != nil || info.KeyID == "" {
		t.Fatalf("PublicKey = %+v, %v; want a derived kid", info, err)
	}
	return info.KeyID
}

// TestRegisteredEd25519ClientAssertion: a client registered for Ed25519
// (RFC 9864) authenticates at PAR with an Ed25519 client assertion,
// verified with its Ed25519 key however that key is published — as
// "EdDSA", the name RFC 8037 gave it, or with no "alg" at all, and
// with or without a kid — through every client key source. The same
// client's EdDSA-labelled assertion is refused, although the server
// accepts EdDSA from clients registered for it and the signature would
// verify: the header's alg selects only among what the client
// registered.
func TestRegisteredEd25519ClientAssertion(t *testing.T) {
	allowed := server.AlgorithmSet{fapi.ES256, fapi.EdDSA, fapi.Ed25519}
	for sourceName, source := range okpKeySources() {
		for _, published := range []struct{ name, kid, alg string }{
			{"published as EdDSA", "ed-key", "EdDSA"},
			{"published with no alg or kid", "", ""},
		} {
			t.Run(sourceName+"/"+published.name, func(t *testing.T) {
				pub, key, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				h := newRegisteredAlgorithmServer(t, fapi.Ed25519, allowed, source(t, pub, published.kid, published.alg))
				kid := published.kid
				if kid == "" {
					kid = signerKeyID(t, key, fapi.Ed25519)
				}
				if err := pushWithOKPAssertion(t, h, key, fapi.Ed25519, kid); err != nil {
					t.Fatalf("Ed25519 assertion naming kid %q: %v", kid, err)
				}
				if err := pushWithOKPAssertion(t, h, key, fapi.Ed25519, ""); err != nil {
					t.Fatalf("Ed25519 assertion naming no kid: %v", err)
				}
				// EdDSA from a client registered for Ed25519.
				wantInvalidClient(t, pushWithOKPAssertion(t, h, key, fapi.EdDSA, kid))
			})
		}
	}
}

// TestRegisteredEdDSAClientAssertionWithEd25519Key is the reverse: a
// client registered for EdDSA whose key is published as "Ed25519"
// authenticates with an EdDSA assertion, and its Ed25519-labelled one
// is refused.
func TestRegisteredEdDSAClientAssertionWithEd25519Key(t *testing.T) {
	allowed := server.AlgorithmSet{fapi.ES256, fapi.EdDSA, fapi.Ed25519}
	for sourceName, source := range okpKeySources() {
		t.Run(sourceName, func(t *testing.T) {
			pub, key, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			h := newRegisteredAlgorithmServer(t, fapi.EdDSA, allowed, source(t, pub, "ed-key", "Ed25519"))
			if err := pushWithOKPAssertion(t, h, key, fapi.EdDSA, "ed-key"); err != nil {
				t.Fatalf("EdDSA assertion: %v", err)
			}
			// Ed25519 from a client registered for EdDSA.
			wantInvalidClient(t, pushWithOKPAssertion(t, h, key, fapi.Ed25519, "ed-key"))
		})
	}
}

// TestEd25519ClientAssertionNeedsTheServersPolicy: a client registered
// for Ed25519 is refused while AlgorithmPolicy.ClientAssertion leaves
// Ed25519 out, EdDSA listed or not.
func TestEd25519ClientAssertionNeedsTheServersPolicy(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, allowed := range map[string]server.AlgorithmSet{
		"ES256, PS256 and EdDSA": {fapi.ES256, fapi.PS256, fapi.EdDSA},
		"EdDSA only":             {fapi.EdDSA},
	} {
		t.Run(name, func(t *testing.T) {
			h := newRegisteredAlgorithmServer(t, fapi.Ed25519, allowed, okpKeySources()["StaticClientKeys JWKS"](t, pub, "ed-key", "Ed25519"))
			wantInvalidClient(t, pushWithOKPAssertion(t, h, key, fapi.Ed25519, "ed-key"))
		})
	}
}

// TestRecommendedAlgorithmSetAcceptsBothEdDSANames: a server on
// RecommendedAlgorithmSet authenticates a client registered for Ed25519,
// the one name some client libraries sign an Ed25519 key's assertions
// under, and one registered for EdDSA, each under its own name and
// neither under the other's.
func TestRecommendedAlgorithmSetAcceptsBothEdDSANames(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ registered, other fapi.SignatureAlgorithm }{
		{fapi.Ed25519, fapi.EdDSA},
		{fapi.EdDSA, fapi.Ed25519},
	} {
		t.Run(tc.registered.String(), func(t *testing.T) {
			source := okpKeySources()["StaticClientKeys JWKS"](t, pub, "ed-key", tc.registered.String())
			h := newRegisteredAlgorithmServer(t, tc.registered, server.RecommendedAlgorithmSet(), source)
			if err := pushWithOKPAssertion(t, h, key, tc.registered, "ed-key"); err != nil {
				t.Fatalf("%v assertion from a client registered for it: %v", tc.registered, err)
			}
			wantInvalidClient(t, pushWithOKPAssertion(t, h, key, tc.other, "ed-key"))
		})
	}
}

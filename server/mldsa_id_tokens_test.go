package server_test

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

const rsClientMLDSA65 fapi.ClientID = "client-ml-dsa-65"

// hasATHash reports whether the ID token idToken carries at_hash.
func hasATHash(t *testing.T, idToken string) bool {
	t.Helper()
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(idToken, ".")[1])
	if err != nil {
		t.Fatalf("decode ID token payload: %v", err)
	}
	var claims map[string]json.RawMessage
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatalf("parse ID token payload: %v", err)
	}
	_, ok := claims["at_hash"]
	return ok
}

// TestIDTokensSignedWithMLDSA65PerClient: a server offering ES256 and
// ML-DSA-65 for ID tokens, with ExtensionAlgorithms on, signs each
// client's ID tokens, from the code flow and from CIBA, with the
// algorithm it chose, verifiable with that algorithm's key, and
// publishes both keys. The ML-DSA-65 ones carry no at_hash, which OIDC
// Core defines no hash for; the ES256 ones carry it as before.
func TestIDTokensSignedWithMLDSA65PerClient(t *testing.T) {
	km := newRSKeyManager(t, fapi.ES256, fapi.MLDSA65)
	h := newHarnessWithBackchannelOptions(t, memstore.NewBackchannelAuthenticationStore(), func(cfg *server.Config) {
		cfg.Algorithms.IDToken = server.AlgorithmSet{fapi.ES256, fapi.MLDSA65}
		cfg.ExtensionAlgorithms = true
	}, func(deps *server.Dependencies) { deps.Keys = km })

	for id, alg := range map[fapi.ClientID]fapi.SignatureAlgorithm{rsClientES256: fapi.ES256, rsClientMLDSA65: fapi.MLDSA65} {
		rsRegister(t, h, id, rsChoice{idToken: alg})
		wantATHash := alg != fapi.MLDSA65
		t.Run(id.String(), func(t *testing.T) {
			result, err := rsExchange(t, h, id, rsCode(t, h, id))
			if err != nil {
				t.Fatalf("ExchangeAuthorizationCode: %v", err)
			}
			checkIDTokenSignedWith(t, h, id, km, alg, result)
			if got := hasATHash(t, result.IDToken.Reveal()); got != wantATHash {
				t.Errorf("code flow ID token carries at_hash: %v, want %v", got, wantATHash)
			}

			required, ok := rsBeginCIBA(t, h, id).(server.BackchannelInteractionRequired)
			if !ok {
				t.Fatalf("BeginBackchannelAuthentication didn't require an interaction")
			}
			cibaResult, err := rsCIBATokens(t, h, id, required)
			if err != nil {
				t.Fatalf("ExchangeBackchannelAuthentication: %v", err)
			}
			checkIDTokenSignedWith(t, h, id, km, alg, cibaResult)
			if got := hasATHash(t, cibaResult.IDToken.Reveal()); got != wantATHash {
				t.Errorf("CIBA ID token carries at_hash: %v, want %v", got, wantATHash)
			}
		})
	}

	set, err := h.server.PublicJWKS(t.Context())
	if err != nil {
		t.Fatalf("PublicJWKS: %v", err)
	}
	published, err := json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(published), `"kty":"AKP"`) || !strings.Contains(string(published), `"alg":"ML-DSA-65"`) {
		t.Errorf("JWKS %s lacks the ML-DSA-65 AKP key", published)
	}
}

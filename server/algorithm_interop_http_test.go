package server_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/resource"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/serverresource"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// testResourceURL is the protected resource the algorithm interop
// tests present their access tokens at.
const testResourceURL = "https://rs.example/accounts"

// newEd25519ClientServer is the client_credentials harness with
// testClientID registered for Ed25519 client assertions (RFC 9864's
// name, not RFC 8037's EdDSA) under key, ExtensionAlgorithms on and DPoP
// proofs accepted only when signed ES384 or ES512, and the token endpoint
// and a resource server, its verifier built by serverresource from the
// same Config and Dependencies, served over HTTP.
func newEd25519ClientServer(t *testing.T, key ed25519.PublicKey) (h harness, as, rs *httptest.Server) {
	t.Helper()
	h = newHarnessWithClientCredentialsGrant(t, storage.SenderConstrainDPoP, true)
	registration, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID:                           testClientID,
		RedirectURIs:                 []fapi.RegisteredRedirectURI{testRedirectURI},
		ClientAssertionAlgorithm:     fapi.Ed25519,
		AllowedScopes:                []string{"accounts"},
		AllowsClientCredentialsGrant: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	h.clients.clients[testClientID] = registration
	h.deps.ClientKeys.(*fakeClientKeySource).keysByClient[testClientID] = []keys.VerificationKey{{Algorithm: fapi.Ed25519, PublicKey: key}}
	h = rebuilt(t, h, func(cfg *server.Config) {
		cfg.ExtensionAlgorithms = true
		cfg.Algorithms.ClientAssertion = server.AlgorithmSet{fapi.ES256, fapi.EdDSA, fapi.Ed25519}
		cfg.Algorithms.DPoPProof = server.AlgorithmSet{fapi.ES384, fapi.ES512}
	}, func(deps *server.Dependencies) {
		deps.Revocation = memstore.NewRevocationStore()
	})
	resourceURL, err := fapi.ParseEndpointURL(testResourceURL)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := serverresource.NewVerifier(h.cfg, h.deps, serverresource.Options{ResourceURLs: []fapi.URL{resourceURL}})
	if err != nil {
		t.Fatalf("serverresource.NewVerifier: %v", err)
	}
	rs = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req := resource.VerifyRequestFromHTTP(r)
		target := resourceURL.URL()
		req.URL = &target
		if _, err := verifier.Verify(r.Context(), req); err != nil {
			resource.WriteError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(rs.Close)
	return h, serveOverHTTP(t, h.server), rs
}

// ed25519Assertion is a client assertion for testClientID labelled alg,
// signed with key by externalJWS.
func ed25519Assertion(t *testing.T, key ed25519.PrivateKey, alg string, now time.Time) string {
	t.Helper()
	return externalJWS(t, key, map[string]any{"alg": alg}, map[string]any{
		"iss": testClientID.String(), "sub": testClientID.String(), "aud": testIssuer, "jti": rand.Text(),
		"iat": now.Unix(), "exp": now.Add(30 * time.Second).Unix(),
	})
}

// clientCredentialsOverHTTP requests a client_credentials token for
// "accounts", authenticated by assertion and carrying proof.
func clientCredentialsOverHTTP(t *testing.T, as *httptest.Server, assertion, proof string) wireResponse {
	t.Helper()
	return postWireForm(t, as, "/token", url.Values{
		"grant_type": {"client_credentials"}, "scope": {"accounts"},
		"client_assertion":      {assertion},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
	}, http.Header{"DPoP": {proof}})
}

// callResource presents accessToken at the resource server with the DPoP
// scheme and proof.
func callResource(t *testing.T, rs *httptest.Server, accessToken, proof string) wireResponse {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, rs.URL+"/accounts", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "DPoP "+accessToken)
	req.Header.Set("DPoP", proof)
	res, err := rs.Client().Do(req)
	if err != nil {
		t.Fatalf("GET resource: %v", err)
	}
	defer res.Body.Close()
	return wireResponse{status: res.StatusCode, header: res.Header}
}

// accessTokenThumbprint is the cnf.jkt of a JWT access token, read
// without verifying it: the client's view of what its token is bound to.
func accessTokenThumbprint(t *testing.T, accessToken string) string {
	t.Helper()
	parts := strings.Split(accessToken, ".")
	if len(parts) != 3 {
		t.Fatalf("access token has %d parts, want 3", len(parts))
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims struct {
		Cnf struct {
			JKT string `json:"jkt"`
		} `json:"cnf"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	return claims.Cnf.JKT
}

// accessTokenHash is RFC 9449 §4.2's ath for accessToken.
func accessTokenHash(accessToken string) string {
	sum := sha256.Sum256([]byte(accessToken))
	return b64(sum[:])
}

// TestExternalAlgorithmsOverHTTP checks, over HTTP and with JWTs built
// by another implementation (the standard library alone), the
// algorithms no OIDF plan exercises: a client registered for Ed25519
// (RFC 9864) authenticates with an Ed25519-labelled client assertion
// and binds its access token with a DPoP proof signed ES384 over P-384,
// or ES512 over P-521 (RFC 7518 §3.4's fixed-width R||S), the only
// algorithms the server's DPoPProof set holds. The token is bound to
// the RFC 7638 thumbprint the client computes for its key, and the
// resource server, built by serverresource from the same configuration,
// accepts it with a proof from that key, signed the same way. Every
// mismatch is refused with the error and challenge on the wire.
func TestExternalAlgorithmsOverHTTP(t *testing.T) {
	pub, clientKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h, as, rs := newEd25519ClientServer(t, pub)
	now := h.now.Unix()

	for _, tc := range []struct {
		alg   string
		curve elliptic.Curve
	}{{"ES384", elliptic.P384()}, {"ES512", elliptic.P521()}} {
		t.Run(tc.alg, func(t *testing.T) {
			dpopKey, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			res := clientCredentialsOverHTTP(t, as, ed25519Assertion(t, clientKey, "Ed25519", h.now),
				externalDPoPProof(t, dpopKey, tc.alg, http.MethodPost, testTokenEndpoint, now, nil))
			accessToken := res.requireDPoPBoundToken(t, dpopKey.Public())

			ath := map[string]any{"ath": accessTokenHash(accessToken)}
			if got := callResource(t, rs, accessToken, externalDPoPProof(t, dpopKey, tc.alg, http.MethodGet, testResourceURL, now, ath)); got.status != http.StatusNoContent {
				t.Fatalf("resource request: status %d (%s), want 204", got.status, got.header.Get("WWW-Authenticate"))
			}
			for name, proof := range map[string]string{
				"a proof from another key":   externalDPoPProof(t, mustECKey(t, tc.curve), tc.alg, http.MethodGet, testResourceURL, now, ath),
				"a proof without ath":        externalDPoPProof(t, dpopKey, tc.alg, http.MethodGet, testResourceURL, now, nil),
				"a proof labelled ES256":     externalDPoPProof(t, dpopKey, "ES256", http.MethodGet, testResourceURL, now, ath),
				"a proof for the token URL":  externalDPoPProof(t, dpopKey, tc.alg, http.MethodGet, testTokenEndpoint, now, ath),
				"a proof for another method": externalDPoPProof(t, dpopKey, tc.alg, http.MethodPost, testResourceURL, now, ath),
			} {
				t.Run("resource refuses "+name, func(t *testing.T) {
					requireDPoPAlgsChallenge(t, callResource(t, rs, accessToken, proof))
				})
			}
		})
	}

	for _, tc := range []struct {
		name             string
		assertion, proof func(t *testing.T) string
		status           int
		code             server.ErrorCode
	}{
		{
			"a DPoP proof signed ES256, outside the DPoPProof set",
			func(t *testing.T) string { return ed25519Assertion(t, clientKey, "Ed25519", h.now) },
			func(t *testing.T) string {
				return externalDPoPProof(t, mustECKey(t, elliptic.P256()), "ES256", http.MethodPost, testTokenEndpoint, now, nil)
			},
			400, server.ErrorInvalidDPoPProof,
		},
		{
			"a P-256 signature labelled ES384",
			func(t *testing.T) string { return ed25519Assertion(t, clientKey, "Ed25519", h.now) },
			func(t *testing.T) string {
				return externalDPoPProof(t, mustECKey(t, elliptic.P256()), "ES384", http.MethodPost, testTokenEndpoint, now, nil)
			},
			400, server.ErrorInvalidDPoPProof,
		},
		{
			"a P-384 signature labelled ES512",
			func(t *testing.T) string { return ed25519Assertion(t, clientKey, "Ed25519", h.now) },
			func(t *testing.T) string {
				return externalDPoPProof(t, mustECKey(t, elliptic.P384()), "ES512", http.MethodPost, testTokenEndpoint, now, nil)
			},
			400, server.ErrorInvalidDPoPProof,
		},
		{
			"an assertion labelled EdDSA from a client registered for Ed25519",
			func(t *testing.T) string { return ed25519Assertion(t, clientKey, "EdDSA", h.now) },
			func(t *testing.T) string {
				return externalDPoPProof(t, mustECKey(t, elliptic.P384()), "ES384", http.MethodPost, testTokenEndpoint, now, nil)
			},
			401, server.ErrorInvalidClient,
		},
		{
			"an Ed25519 assertion from another key",
			func(t *testing.T) string {
				_, other, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				return ed25519Assertion(t, other, "Ed25519", h.now)
			},
			func(t *testing.T) string {
				return externalDPoPProof(t, mustECKey(t, elliptic.P384()), "ES384", http.MethodPost, testTokenEndpoint, now, nil)
			},
			401, server.ErrorInvalidClient,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clientCredentialsOverHTTP(t, as, tc.assertion(t), tc.proof(t)).requireError(t, tc.status, tc.code)
		})
	}
}

// requireDPoPBoundToken checks r issued a DPoP access token bound to the
// RFC 7638 thumbprint the client computes for its key pub, and returns
// it.
func (r wireResponse) requireDPoPBoundToken(t *testing.T, pub crypto.PublicKey) string {
	t.Helper()
	tokens := r.requireTokens(t)
	if tokens["token_type"] != "DPoP" {
		t.Fatalf("token_type = %v, want DPoP", tokens["token_type"])
	}
	accessToken := tokens["access_token"].(string)
	if got, want := accessTokenThumbprint(t, accessToken), externalThumbprint(t, pub); got != want {
		t.Fatalf("cnf.jkt = %q, want the client's own thumbprint %q", got, want)
	}
	return accessToken
}

// requireDPoPAlgsChallenge checks r is a resource server's 401 with a
// DPoP challenge naming the only proof algorithms newEd25519ClientServer
// accepts.
func requireDPoPAlgsChallenge(t *testing.T, r wireResponse) {
	t.Helper()
	challenge := r.header.Get("WWW-Authenticate")
	if r.status != http.StatusUnauthorized || !strings.HasPrefix(challenge, "DPoP ") || !strings.Contains(challenge, `algs="ES384 ES512"`) {
		t.Fatalf("status %d, WWW-Authenticate %q; want 401 with a DPoP challenge naming algs ES384 and ES512", r.status, challenge)
	}
}

// mustECKey is a fresh ECDSA key on curve.
func mustECKey(t *testing.T, curve elliptic.Curve) crypto.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

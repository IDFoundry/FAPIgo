package federation_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/federation"
	intfed "go.idfoundry.dev/fapigo/internal/federation"
	"go.idfoundry.dev/fapigo/keys"
)

// okpJWKSFor is a JWK Set holding key's public half under kid, with
// "alg" alg ("" leaves it out).
func okpJWKSFor(t *testing.T, kid string, key ed25519.PrivateKey, alg string) json.RawMessage {
	t.Helper()
	entry := map[string]string{
		"kty": "OKP", "crv": "Ed25519", "kid": kid, "use": "sig",
		"x": base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey)),
	}
	if alg != "" {
		entry["alg"] = alg
	}
	set, err := json.Marshal(map[string][]map[string]string{"keys": {entry}})
	if err != nil {
		t.Fatalf("marshal jwk set: %v", err)
	}
	return set
}

// okpFederation is a Trust Anchor and a Leaf it is the immediate
// superior of, over HTTPS test servers, with Ed25519 keys: every
// statement is signed under statementAlg, the Trust Anchor's key is
// published (in its own Entity Configuration, and as the Resolver's
// configured anchor JWKS) with "alg" taAlg, and the Leaf's (in its own
// Entity Configuration, and in the Trust Anchor's Subordinate Statement
// about it) with "alg" leAlg.
type okpFederation struct {
	taID, leID string
	taJWKS     json.RawMessage
	fetcher    *fapihttp.Fetcher
	now        time.Time
}

func setupOKPFederation(t *testing.T, statementAlg fapi.SignatureAlgorithm, taAlg, leAlg string) *okpFederation {
	t.Helper()
	now := time.Now()
	_, taKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, leKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	taJWKS, leJWKS := okpJWKSFor(t, "ta", taKey, taAlg), okpJWKSFor(t, "le", leKey, leAlg)

	taMux, leMux := http.NewServeMux(), http.NewServeMux()
	taServer, leServer := httptest.NewTLSServer(taMux), httptest.NewTLSServer(leMux)
	t.Cleanup(taServer.Close)
	t.Cleanup(leServer.Close)
	taID, leID := taServer.URL, leServer.URL

	sign := func(p intfed.CreateParams) string {
		t.Helper()
		p.Algorithm, p.Now, p.Lifetime = statementAlg, now, time.Hour
		token, err := intfed.Create(p)
		if err != nil {
			t.Fatalf("intfed.Create: %v", err)
		}
		return token
	}
	taMux.HandleFunc("/.well-known/openid-federation", serveStatement(sign(intfed.CreateParams{
		Signer: taKey, KeyID: "ta", Issuer: taID, Subject: taID, JWKS: taJWKS,
		Metadata: federationEntityMetadata(t, taID+"/fetch"),
	})))
	taMux.HandleFunc("/fetch", serveFetch(map[string]string{leID: sign(intfed.CreateParams{
		Signer: taKey, KeyID: "ta", Issuer: taID, Subject: leID, JWKS: leJWKS,
	})}))
	leMux.HandleFunc("/.well-known/openid-federation", serveStatement(sign(intfed.CreateParams{
		Signer: leKey, KeyID: "le", Issuer: leID, Subject: leID, JWKS: leJWKS,
		AuthorityHints: []string{taID},
		Metadata: map[string]json.RawMessage{
			"openid_relying_party": json.RawMessage(`{"redirect_uris":["` + leID + `/cb"],"response_types":["code"]}`),
		},
	})))

	return &okpFederation{taID: taID, leID: leID, taJWKS: taJWKS, fetcher: fetcherFor(t, taServer, leServer), now: now}
}

// resolve resolves the Leaf with a Resolver whose Config.Algorithms is
// algorithms.
func (f *okpFederation) resolve(t *testing.T, algorithms []fapi.SignatureAlgorithm) error {
	t.Helper()
	r, err := federation.NewResolver(federation.Config{
		TrustAnchors: []federation.TrustAnchor{{EntityID: f.taID, JWKS: f.taJWKS}},
		Limits: federation.Limits{
			MaxPathLength: 5, MaxAuthorityHints: 5, MaxStatementLifetime: 2 * time.Hour, MaxClockSkew: 5 * time.Second,
		},
		Algorithms: algorithms,
	}, federation.Dependencies{HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	resolved, err := r.Resolve(context.Background(), f.leID)
	if err == nil && (resolved.EntityID() != f.leID || resolved.TrustAnchor() != f.taID) {
		t.Fatalf("Resolve = %s under %s, want %s under %s", resolved.EntityID(), resolved.TrustAnchor(), f.leID, f.taID)
	}
	return err
}

// TestResolveEd25519Chain: a Trust Chain signed under Ed25519 (RFC
// 9864) is refused by a Resolver whose Config.Algorithms is empty — the
// default stayed ES256, PS256 and EdDSA when the type gained Ed25519 —
// or lists EdDSA but not Ed25519, and resolves once Ed25519 is listed.
// The keys verifying it are Ed25519 keys published under either name or
// none: the Trust Anchor's as "EdDSA", the Leaf's as "Ed25519". A chain
// signed under EdDSA with keys published as "Ed25519" resolves under
// the default, and not where only Ed25519 is listed.
func TestResolveEd25519Chain(t *testing.T) {
	for name, tc := range map[string]struct {
		statementAlg fapi.SignatureAlgorithm
		taAlg, leAlg string
		algorithms   []fapi.SignatureAlgorithm
		resolves     bool
	}{
		"Ed25519, default":                    {fapi.Ed25519, "EdDSA", "Ed25519", nil, false},
		"Ed25519, EdDSA listed":               {fapi.Ed25519, "EdDSA", "Ed25519", []fapi.SignatureAlgorithm{fapi.ES256, fapi.EdDSA}, false},
		"Ed25519, Ed25519 listed":             {fapi.Ed25519, "EdDSA", "Ed25519", []fapi.SignatureAlgorithm{fapi.Ed25519}, true},
		"Ed25519, keys with no alg":           {fapi.Ed25519, "", "", []fapi.SignatureAlgorithm{fapi.ES256, fapi.Ed25519}, true},
		"EdDSA, keys published as Ed25519":    {fapi.EdDSA, "Ed25519", "Ed25519", nil, true},
		"EdDSA, Ed25519 listed but not EdDSA": {fapi.EdDSA, "Ed25519", "Ed25519", []fapi.SignatureAlgorithm{fapi.Ed25519}, false},
	} {
		t.Run(name, func(t *testing.T) {
			f := setupOKPFederation(t, tc.statementAlg, tc.taAlg, tc.leAlg)
			err := f.resolve(t, tc.algorithms)
			if tc.resolves {
				if err != nil {
					t.Fatalf("Resolve: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "Config.Algorithms") {
				t.Fatalf("Resolve = %v, want the %v statements refused", err, tc.statementAlg)
			}
		})
	}
}

// TestAutomaticClientKeySourceServesEd25519KeyUnderEitherName: an RP
// registering for Ed25519 client assertions (RFC 9864) whose
// openid_relying_party JWK Set publishes its Ed25519 key as "EdDSA" has
// that key resolved for an Ed25519 request, and not for an ES256 one.
func TestAutomaticClientKeySourceServesEd25519KeyUnderEitherName(t *testing.T) {
	_, rpKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := setupAutomaticRegistrationFixture(t, func(rpID string, _ *ecdsa.PrivateKey) json.RawMessage {
		raw, err := json.Marshal(map[string]any{
			"redirect_uris":                   []string{rpID + "/cb"},
			"token_endpoint_auth_method":      "private_key_jwt",
			"token_endpoint_auth_signing_alg": "Ed25519",
			"jwks":                            okpJWKSFor(t, "rp-ed", rpKey, "EdDSA"),
		})
		if err != nil {
			t.Fatalf("marshal openid_relying_party metadata: %v", err)
		}
		return raw
	})
	repo, err := federation.NewAutomaticClientRepository(validAutomaticRegistrationConfig(), federation.AutomaticRegistrationDependencies{Clients: alwaysFailsRepository{}, Resolver: f.newResolver(t), HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		t.Fatalf("NewAutomaticClientRepository: %v", err)
	}
	src, err := federation.NewAutomaticClientKeySource(alwaysFailsKeySource{}, repo)
	if err != nil {
		t.Fatalf("NewAutomaticClientKeySource: %v", err)
	}
	for alg, want := range map[fapi.SignatureAlgorithm]int{fapi.Ed25519: 1, fapi.EdDSA: 1, fapi.ES256: 0} {
		set, err := src.ResolveVerificationKeys(context.Background(), keys.ClientKeyRequest{
			ClientID: fapi.ClientID(f.rpID), Purpose: keys.ClientAssertionVerification, Algorithm: alg, KeyID: "rp-ed",
		})
		if err != nil {
			t.Fatalf("ResolveVerificationKeys(%v): %v", alg, err)
		}
		if len(set.Keys) != want {
			t.Fatalf("ResolveVerificationKeys(%v) returned %d keys, want %d", alg, len(set.Keys), want)
		}
		if want == 1 && !rpKey.Public().(ed25519.PublicKey).Equal(set.Keys[0].PublicKey) {
			t.Fatalf("ResolveVerificationKeys(%v) returned another key than the RP's", alg)
		}
	}
}

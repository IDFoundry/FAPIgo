package federation_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/federation"
	intfed "go.idfoundry.dev/fapigo/internal/federation"
	"go.idfoundry.dev/fapigo/keys/ephemeral"
)

// ecJWKSFor is a JWK Set holding key's public half, an ECDSA key, under
// kid with "alg" alg ("" leaves it out, so its curve implies it).
func ecJWKSFor(t *testing.T, kid string, key crypto.Signer, alg string) json.RawMessage {
	t.Helper()
	pub := key.Public().(*ecdsa.PublicKey)
	size := (pub.Curve.Params().BitSize + 7) / 8
	entry := map[string]string{
		"kty": "EC", "crv": pub.Curve.Params().Name, "kid": kid, "use": "sig",
		"x": base64.RawURLEncoding.EncodeToString(pub.X.FillBytes(make([]byte, size))),
		"y": base64.RawURLEncoding.EncodeToString(pub.Y.FillBytes(make([]byte, size))),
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

// setupECFederation is setupOKPFederation for ECDSA keys on alg's curve,
// every statement signed under alg, the keys published with "alg"
// keyAlg.
func setupECFederation(t *testing.T, alg fapi.SignatureAlgorithm, keyAlg string) *okpFederation {
	t.Helper()
	now := time.Now()
	taKey, err := ephemeral.GenerateSigner(alg)
	if err != nil {
		t.Fatal(err)
	}
	leKey, err := ephemeral.GenerateSigner(alg)
	if err != nil {
		t.Fatal(err)
	}
	taJWKS, leJWKS := ecJWKSFor(t, "ta", taKey, keyAlg), ecJWKSFor(t, "le", leKey, keyAlg)

	taMux, leMux := http.NewServeMux(), http.NewServeMux()
	taServer, leServer := httptest.NewTLSServer(taMux), httptest.NewTLSServer(leMux)
	t.Cleanup(taServer.Close)
	t.Cleanup(leServer.Close)
	taID, leID := taServer.URL, leServer.URL
	sign := func(p intfed.CreateParams) string {
		t.Helper()
		p.Algorithm, p.Now, p.Lifetime = alg, now, time.Hour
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

// resolveWith resolves f's Leaf with a Resolver over algorithms and
// extensions, returning NewResolver's error or Resolve's.
func (f *okpFederation) resolveWith(algorithms []fapi.SignatureAlgorithm, extensions bool) error {
	r, err := federation.NewResolver(federation.Config{
		TrustAnchors: []federation.TrustAnchor{{EntityID: f.taID, JWKS: f.taJWKS}},
		Limits: federation.Limits{
			MaxPathLength: 5, MaxAuthorityHints: 5, MaxStatementLifetime: 2 * time.Hour, MaxClockSkew: 5 * time.Second,
		},
		Algorithms:          algorithms,
		ExtensionAlgorithms: extensions,
	}, federation.Dependencies{HTTP: f.fetcher, Clock: fixedClock{now: f.now}})
	if err != nil {
		return err
	}
	_, err = r.Resolve(context.Background(), f.leID)
	return err
}

// TestResolveExtensionAlgorithmChains: a Trust Chain signed under ES384
// or ES512 is refused by a Resolver whose Algorithms is empty or leaves
// the algorithm out, and resolves once it's listed with
// ExtensionAlgorithms on, its keys published with or without "alg";
// NewResolver refuses to list it with ExtensionAlgorithms off.
func TestResolveExtensionAlgorithmChains(t *testing.T) {
	for _, alg := range []fapi.SignatureAlgorithm{fapi.ES384, fapi.ES512} {
		other := fapi.ES384
		if alg == fapi.ES384 {
			other = fapi.ES512
		}
		for name, tc := range map[string]struct {
			keyAlg     string
			algorithms []fapi.SignatureAlgorithm
			extensions bool
			want       string // "" resolves; else a substring of the error
		}{
			"default":                  {alg.String(), nil, false, "Config.Algorithms"},
			"extensions on, default":   {alg.String(), nil, true, "Config.Algorithms"},
			"extensions on, other":     {alg.String(), []fapi.SignatureAlgorithm{fapi.ES256, other}, true, "Config.Algorithms"},
			"listed, extensions off":   {alg.String(), []fapi.SignatureAlgorithm{fapi.ES256, alg}, false, "ExtensionAlgorithms"},
			"listed":                   {alg.String(), []fapi.SignatureAlgorithm{fapi.ES256, alg}, true, ""},
			"listed, keys with no alg": {"", []fapi.SignatureAlgorithm{alg}, true, ""},
		} {
			t.Run(alg.String()+"/"+name, func(t *testing.T) {
				err := setupECFederation(t, alg, tc.keyAlg).resolveWith(tc.algorithms, tc.extensions)
				if tc.want == "" {
					if err != nil {
						t.Fatalf("Resolve: %v", err)
					}
					return
				}
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("err = %v, want one mentioning %q", err, tc.want)
				}
			})
		}
	}
}

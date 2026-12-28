package fedregistration

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
	"unsafe"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/internal/mtls"
	"go.idfoundry.dev/fapigo/storage"
)

const testRPJWKS = `{"keys":[{"kty":"EC","crv":"P-256","kid":"rp-1","alg":"ES256","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl4P0Sr2SFmvDMTFwbjKz8XkNhP4EQhQGE-tfWFdI"}]}`

func validRPMetadataJSON() string {
	return `{
		"redirect_uris": ["https://rp.example.org/cb"],
		"token_endpoint_auth_method": "private_key_jwt",
		"token_endpoint_auth_signing_alg": "ES256",
		"jwks": ` + testRPJWKS + `
	}`
}

// newTestAutomaticClientRepository builds an AutomaticClientRepository
// with just enough wired up to exercise registeredClientConfigFromMetadata
// directly — underlying/resolver/clock are never touched by that method,
// only cfg and (when a test's own metadata declares jwks_uri) fetcher.
func newTestAutomaticClientRepository(automaticCfg AutomaticRegistrationConfig) *AutomaticClientRepository {
	return &AutomaticClientRepository{cfg: automaticCfg}
}

func newTestAutomaticClientRepositoryWithFetcher(t *testing.T, automaticCfg AutomaticRegistrationConfig, fetcher *fapihttp.Fetcher) *AutomaticClientRepository {
	t.Helper()
	return &AutomaticClientRepository{cfg: automaticCfg, fetcher: fetcher}
}

func call(t *testing.T, repo *AutomaticClientRepository, raw string) (storage.RegisteredClientConfig, json.RawMessage, error) {
	t.Helper()
	reg, err := repo.registeredClientConfigFromMetadata(context.Background(), "https://rp.example.org", json.RawMessage(raw), choiceLimits{})
	return reg.cfg, reg.jwks, err
}

// testSelfSignedCert generates a fresh, real self-signed X.509
// certificate for key — genuinely valid DER, not stand-in bytes, since
// certificateThumbprintsFromJWKS actually parses each x5c entry with
// x509.ParseCertificate before computing its thumbprint.
func testSelfSignedCert(t *testing.T, key *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "rp.example.org"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("x509.CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("x509.ParseCertificate: %v", err)
	}
	return cert
}

// jwksWithCertificate builds a one-entry JWK Set embedding cert's own
// DER as that entry's "x5c" member (RFC 7517 §4.7's own standard
// base64, not base64url).
func jwksWithCertificate(t *testing.T, key *ecdsa.PrivateKey, cert *x509.Certificate) string {
	t.Helper()
	jwk := map[string]any{
		"kty": "EC", "crv": "P-256", "kid": "rp-cert",
		"x":   base64URLEncode(key.X.FillBytes(make([]byte, 32))),
		"y":   base64URLEncode(key.Y.FillBytes(make([]byte, 32))),
		"x5c": []string{base64.StdEncoding.EncodeToString(cert.Raw)},
	}
	body, err := json.Marshal(map[string]any{"keys": []map[string]any{jwk}})
	if err != nil {
		t.Fatalf("marshal jwks: %v", err)
	}
	return string(body)
}

// generatedRPJWKS is an RP JWK Set holding one freshly generated P-256
// key, for a test that needs a usable key (testRPJWKS's isn't one).
func generatedRPJWKS(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	body, err := json.Marshal(map[string]any{"keys": []map[string]any{{
		"kty": "EC", "crv": "P-256", "kid": "rp-generated",
		"x": base64URLEncode(key.X.FillBytes(make([]byte, 32))), "y": base64URLEncode(key.Y.FillBytes(make([]byte, 32))),
	}}})
	if err != nil {
		t.Fatalf("marshal jwks: %v", err)
	}
	return string(body)
}

func base64URLEncode(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func TestRegisteredClientConfigFromMetadata(t *testing.T) {
	cfg, jwks, err := call(t, newTestAutomaticClientRepository(AutomaticRegistrationConfig{AllowedScopes: []string{"openid"}}), validRPMetadataJSON())
	if err != nil {
		t.Fatalf("registeredClientConfigFromMetadata: %v", err)
	}
	if cfg.ID != "https://rp.example.org" {
		t.Errorf("ID = %q", cfg.ID)
	}
	if len(cfg.RedirectURIs) != 1 || cfg.RedirectURIs[0] != "https://rp.example.org/cb" {
		t.Errorf("RedirectURIs = %v", cfg.RedirectURIs)
	}
	if cfg.ClientAssertionAlgorithm != fapi.ES256 {
		t.Errorf("ClientAssertionAlgorithm = %v, want ES256", cfg.ClientAssertionAlgorithm)
	}
	if len(jwks) == 0 {
		t.Errorf("jwks is empty")
	}
	if !cfg.AutomaticFederationRegistration {
		t.Errorf("AutomaticFederationRegistration = false, want true")
	}
}

// TestRegisteredClientConfigFromMetadataFetchesJWKSURI confirms jwks_uri
// is now resolved eagerly, inside registeredClientConfigFromMetadata
// itself — not deferred to the caller — and that the returned jwks
// bytes are what the endpoint actually served.
func TestRegisteredClientConfigFromMetadataFetchesJWKSURI(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(testRPJWKS))
	}))
	t.Cleanup(ts.Close)
	fetcher := testFetcher(t, ts)

	raw := `{"redirect_uris":["https://rp.example.org/cb"],"token_endpoint_auth_method":"private_key_jwt","token_endpoint_auth_signing_alg":"ES256","jwks_uri":"` + ts.URL + `/jwks.json"}`
	cfg, jwks, err := call(t, newTestAutomaticClientRepositoryWithFetcher(t, AutomaticRegistrationConfig{AllowedScopes: []string{"openid"}}, fetcher), raw)
	if err != nil {
		t.Fatalf("registeredClientConfigFromMetadata: %v", err)
	}
	if cfg.ID != "https://rp.example.org" {
		t.Errorf("ID = %q", cfg.ID)
	}
	var got, want map[string]any
	if err := json.Unmarshal(jwks, &got); err != nil {
		t.Fatalf("unmarshal returned jwks: %v", err)
	}
	if err := json.Unmarshal([]byte(testRPJWKS), &want); err != nil {
		t.Fatalf("unmarshal testRPJWKS: %v", err)
	}
	gotKeys, wantKeys := got["keys"].([]any), want["keys"].([]any)
	if len(gotKeys) != len(wantKeys) {
		t.Errorf("jwks = %s, want the endpoint's own served body", jwks)
	}
}

func TestRegisteredClientConfigFromMetadataRejectsUnreachableJWKSURI(t *testing.T) {
	raw := `{"redirect_uris":["https://rp.example.org/cb"],"token_endpoint_auth_method":"private_key_jwt","token_endpoint_auth_signing_alg":"ES256","jwks_uri":"https://does-not-resolve.invalid/jwks.json"}`
	if _, _, err := call(t, newTestAutomaticClientRepositoryWithFetcher(t, AutomaticRegistrationConfig{AllowedScopes: []string{"openid"}}, testFetcher(t)), raw); err == nil {
		t.Fatalf("registeredClientConfigFromMetadata(unreachable jwks_uri) = nil error, want error")
	}
}

func TestRegisteredClientConfigFromMetadataRejectsBothJWKSAndJWKSURI(t *testing.T) {
	raw := `{"redirect_uris":["https://rp.example.org/cb"],"token_endpoint_auth_method":"private_key_jwt","token_endpoint_auth_signing_alg":"ES256","jwks_uri":"https://rp.example.org/jwks.json","jwks":` + testRPJWKS + `}`
	if _, _, err := call(t, newTestAutomaticClientRepository(AutomaticRegistrationConfig{AllowedScopes: []string{"openid"}}), raw); err == nil {
		t.Fatalf("registeredClientConfigFromMetadata(both jwks and jwks_uri) = nil error, want error")
	}
}

func TestRegisteredClientConfigFromMetadataRejectsMissingRedirectURIs(t *testing.T) {
	raw := `{"token_endpoint_auth_method":"private_key_jwt","token_endpoint_auth_signing_alg":"ES256","jwks":` + testRPJWKS + `}`
	if _, _, err := call(t, newTestAutomaticClientRepository(AutomaticRegistrationConfig{AllowedScopes: []string{"openid"}}), raw); err == nil {
		t.Fatalf("registeredClientConfigFromMetadata(no redirect_uris) = nil error, want error")
	}
}

func TestRegisteredClientConfigFromMetadataRejectsMissingJWKS(t *testing.T) {
	raw := `{"redirect_uris":["https://rp.example.org/cb"],"token_endpoint_auth_method":"private_key_jwt","token_endpoint_auth_signing_alg":"ES256"}`
	if _, _, err := call(t, newTestAutomaticClientRepository(AutomaticRegistrationConfig{AllowedScopes: []string{"openid"}}), raw); err == nil {
		t.Fatalf("registeredClientConfigFromMetadata(no jwks) = nil error, want error")
	}
}

// TestRegisteredClientConfigFromMetadataRejectsSelfSignedWithoutX5C
// confirms self_signed_tls_client_auth is now a recognized method — it
// fails here not because the method itself is unsupported, but because
// testRPJWKS carries no "x5c" member for certificateThumbprintFromJWKS
// to compute a thumbprint from.
func TestRegisteredClientConfigFromMetadataRejectsSelfSignedWithoutX5C(t *testing.T) {
	raw := `{"redirect_uris":["https://rp.example.org/cb"],"token_endpoint_auth_method":"self_signed_tls_client_auth","jwks":` + testRPJWKS + `}`
	if _, _, err := call(t, newTestAutomaticClientRepository(AutomaticRegistrationConfig{AllowedScopes: []string{"openid"}}), raw); err == nil {
		t.Fatalf("registeredClientConfigFromMetadata(self_signed_tls_client_auth, no x5c) = nil error, want error")
	}
}

// TestRegisteredClientConfigFromMetadataRejectsSelfSignedWithMalformedJWKS
// exercises certificateThumbprintFromJWKS's own jose.ParseJWKSet error
// branch — jwks present but not a well-formed JWK Set object at all.
func TestRegisteredClientConfigFromMetadataRejectsSelfSignedWithMalformedJWKS(t *testing.T) {
	raw := `{"redirect_uris":["https://rp.example.org/cb"],"token_endpoint_auth_method":"self_signed_tls_client_auth","jwks":"not an object"}`
	if _, _, err := call(t, newTestAutomaticClientRepository(AutomaticRegistrationConfig{AllowedScopes: []string{"openid"}}), raw); err == nil {
		t.Fatalf("registeredClientConfigFromMetadata(self_signed_tls_client_auth, malformed jwks) = nil error, want error")
	}
}

// TestRegisteredClientConfigFromMetadataRejectsSelfSignedWithUnparseableX5C
// exercises certificateThumbprintFromJWKS's own "x509.ParseCertificate
// fails, skip this entry" branch specifically — valid base64 (so
// decodeX5C itself succeeds), but not valid DER underneath.
func TestRegisteredClientConfigFromMetadataRejectsSelfSignedWithUnparseableX5C(t *testing.T) {
	jwks := `{"keys":[{"kty":"EC","crv":"P-256","kid":"rp-1","x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4","y":"4Etl4P0Sr2SFmvDMTFwbjKz8XkNhP4EQhQGE-tfWFdI","x5c":["` +
		base64.StdEncoding.EncodeToString([]byte("not a real DER certificate")) + `"]}]}`
	raw := `{"redirect_uris":["https://rp.example.org/cb"],"token_endpoint_auth_method":"self_signed_tls_client_auth","jwks":` + jwks + `}`
	if _, _, err := call(t, newTestAutomaticClientRepository(AutomaticRegistrationConfig{AllowedScopes: []string{"openid"}}), raw); err == nil {
		t.Fatalf("registeredClientConfigFromMetadata(self_signed_tls_client_auth, unparseable x5c) = nil error, want error")
	}
}

// TestRegisteredClientConfigFromMetadataAcceptsSelfSignedTLSClientAuth
// confirms the full path: a jwks entry carrying a real x5c certificate
// yields a client registered for self_signed_tls_client_auth, with
// ExpectedCertificateThumbprint computed from that same certificate.
func TestRegisteredClientConfigFromMetadataAcceptsSelfSignedTLSClientAuth(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	cert := testSelfSignedCert(t, key)
	raw := `{"redirect_uris":["https://rp.example.org/cb"],"token_endpoint_auth_method":"self_signed_tls_client_auth","jwks":` + jwksWithCertificate(t, key, cert) + `}`

	cfg, _, err := call(t, newTestAutomaticClientRepository(AutomaticRegistrationConfig{AllowedScopes: []string{"openid"}}), raw)
	if err != nil {
		t.Fatalf("registeredClientConfigFromMetadata: %v", err)
	}
	if cfg.ClientAuthMethod != storage.ClientAuthMethodSelfSignedTLSClientAuth {
		t.Errorf("ClientAuthMethod = %v, want self_signed_tls_client_auth", cfg.ClientAuthMethod)
	}
	if want := mtls.Thumbprint(cert); cfg.ExpectedCertificateThumbprint != want {
		t.Errorf("ExpectedCertificateThumbprint = %q, want %q", cfg.ExpectedCertificateThumbprint, want)
	}
}

// TestRegisteredClientConfigFromMetadataSkipsUnparseableX5C: an entry
// whose x5c isn't a certificate is skipped, not fatal, so the
// certificate of another key in the same RP JWK Set still registers.
func TestRegisteredClientConfigFromMetadataSkipsUnparseableX5C(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	cert := testSelfSignedCert(t, key)
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	var good, bad map[string][]map[string]any
	if err := json.Unmarshal([]byte(jwksWithCertificate(t, key, cert)), &good); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(jwksWithCertificate(t, otherKey, cert)), &bad); err != nil {
		t.Fatal(err)
	}
	bad["keys"][0]["kid"] = "rp-bad-x5c"
	bad["keys"][0]["x5c"] = []string{base64.StdEncoding.EncodeToString([]byte("not a real DER certificate"))}
	body, err := json.Marshal(map[string]any{"keys": []map[string]any{bad["keys"][0], good["keys"][0]}})
	if err != nil {
		t.Fatal(err)
	}
	jwks := string(body)
	raw := `{"redirect_uris":["https://rp.example.org/cb"],"token_endpoint_auth_method":"self_signed_tls_client_auth","jwks":` + jwks + `}`
	cfg, _, err := call(t, newTestAutomaticClientRepository(AutomaticRegistrationConfig{AllowedScopes: []string{"openid"}}), raw)
	if err != nil {
		t.Fatalf("registeredClientConfigFromMetadata: %v", err)
	}
	if want := mtls.Thumbprint(cert); cfg.ExpectedCertificateThumbprint != want {
		t.Errorf("ExpectedCertificateThumbprint = %q, want the second key's %q", cfg.ExpectedCertificateThumbprint, want)
	}
}

// TestCertificateThumbprintsFromJWKSRequiresTheEntrysOwnKey: an entry
// whose x5c certificate holds another key than the JWK's own (RFC 7517
// §4.7) contributes no thumbprint, so a JWK Set can't register, for
// self_signed_tls_client_auth, a certificate for a key it doesn't
// list; the entry is named, with the reason, when nothing is left.
func TestCertificateThumbprintsFromJWKSRequiresTheEntrysOwnKey(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	foreign := testSelfSignedCert(t, otherKey)
	mismatched := jwksWithCertificate(t, key, foreign)
	if got, err := certificateThumbprintsFromJWKS(json.RawMessage(mismatched)); err == nil || !strings.Contains(err.Error(), `kid "rp-cert": its x5c certificate holds a different key`) {
		t.Fatalf("certificateThumbprintsFromJWKS(mismatched x5c) = %v, %v; want the entry skipped, with the reason", got, err)
	}

	own := testSelfSignedCert(t, key)
	var bad, good map[string][]map[string]any
	if err := json.Unmarshal([]byte(mismatched), &bad); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(jwksWithCertificate(t, otherKey, own)), &good); err != nil {
		t.Fatal(err)
	}
	// The second entry is otherKey's JWK carrying key's certificate:
	// mismatched too. Only an entry whose certificate is its own counts.
	good["keys"][0]["kid"] = "rp-other"
	var ok map[string][]map[string]any
	if err := json.Unmarshal([]byte(jwksWithCertificate(t, key, own)), &ok); err != nil {
		t.Fatal(err)
	}
	ok["keys"][0]["kid"] = "rp-own"
	body, err := json.Marshal(map[string]any{"keys": []map[string]any{bad["keys"][0], good["keys"][0], ok["keys"][0]}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := certificateThumbprintsFromJWKS(body)
	if err != nil {
		t.Fatalf("certificateThumbprintsFromJWKS: %v", err)
	}
	if len(got) != 1 || got[0] != mtls.Thumbprint(own) {
		t.Errorf("thumbprints = %q, want only the matching entry's %q", got, mtls.Thumbprint(own))
	}
}

// TestRegisteredClientConfigFromMetadataRejectsJWKSURIServingNoJWKS: a
// jwks_uri whose document, though served as JSON, isn't a JWK Set is
// refused at registration, not registered as the client's keys.
func TestRegisteredClientConfigFromMetadataRejectsJWKSURIServingNoJWKS(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"keys":"not an array"}`))
	}))
	t.Cleanup(ts.Close)
	raw := `{"redirect_uris":["https://rp.example.org/cb"],"token_endpoint_auth_method":"private_key_jwt","token_endpoint_auth_signing_alg":"ES256","jwks_uri":"` + ts.URL + `/jwks.json"}`
	if _, _, err := call(t, newTestAutomaticClientRepositoryWithFetcher(t, AutomaticRegistrationConfig{AllowedScopes: []string{"openid"}}, testFetcher(t, ts)), raw); err == nil || !strings.Contains(err.Error(), "parse fetched jwks") {
		t.Fatalf("registeredClientConfigFromMetadata(jwks_uri serving no JWK Set) = %v, want a parse fetched jwks error", err)
	}
}

func TestRegisteredClientConfigFromMetadataAcceptsTLSClientAuthSubjectDN(t *testing.T) {
	raw := `{"redirect_uris":["https://rp.example.org/cb"],"token_endpoint_auth_method":"tls_client_auth","tls_client_auth_subject_dn":"CN=rp.example.org","jwks":` + generatedRPJWKS(t) + `}`
	cfg, _, err := call(t, newTestAutomaticClientRepository(AutomaticRegistrationConfig{AllowedScopes: []string{"openid"}}), raw)
	if err != nil {
		t.Fatalf("registeredClientConfigFromMetadata: %v", err)
	}
	if cfg.ClientAuthMethod != storage.ClientAuthMethodTLSClientAuth {
		t.Errorf("ClientAuthMethod = %v, want tls_client_auth", cfg.ClientAuthMethod)
	}
	if cfg.ExpectedSubjectDN != "CN=rp.example.org" {
		t.Errorf("ExpectedSubjectDN = %q", cfg.ExpectedSubjectDN)
	}
}

func TestRegisteredClientConfigFromMetadataRejectsTLSClientAuthWithoutSubjectDN(t *testing.T) {
	raw := `{"redirect_uris":["https://rp.example.org/cb"],"token_endpoint_auth_method":"tls_client_auth","jwks":` + testRPJWKS + `}`
	if _, _, err := call(t, newTestAutomaticClientRepository(AutomaticRegistrationConfig{AllowedScopes: []string{"openid"}}), raw); err == nil {
		t.Fatalf("registeredClientConfigFromMetadata(tls_client_auth, no subject_dn) = nil error, want error")
	}
}

// TestRegisteredClientConfigFromMetadataRejectsTLSClientAuthWithoutUsableKey:
// a CA-issued certificate method needs a signing key in the RP JWK Set
// for the certificate to carry (OpenID Federation 1.0 §12.1.1.2); a set
// with only encryption keys, or none, would leave the subject DN alone
// authenticating the client.
func TestRegisteredClientConfigFromMetadataRejectsTLSClientAuthWithoutUsableKey(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	encOnly, err := json.Marshal(map[string]any{"keys": []map[string]any{{
		"kty": "EC", "crv": "P-256", "kid": "rp-enc", "use": "enc",
		"x": base64URLEncode(key.X.FillBytes(make([]byte, 32))), "y": base64URLEncode(key.Y.FillBytes(make([]byte, 32))),
	}}})
	if err != nil {
		t.Fatalf("marshal jwks: %v", err)
	}
	for name, jwks := range map[string]string{
		"encryption keys only": string(encOnly),
		"no keys":              `{"keys":[]}`,
	} {
		t.Run(name, func(t *testing.T) {
			raw := `{"redirect_uris":["https://rp.example.org/cb"],"token_endpoint_auth_method":"tls_client_auth","tls_client_auth_subject_dn":"CN=rp.example.org","jwks":` + jwks + `}`
			if cfg, _, err := call(t, newTestAutomaticClientRepository(AutomaticRegistrationConfig{AllowedScopes: []string{"openid"}}), raw); err == nil {
				t.Fatalf("registeredClientConfigFromMetadata(tls_client_auth, %s) = nil error (CertificateKeyThumbprints %v), want error", name, cfg.CertificateKeyThumbprints)
			}
		})
	}
}

func TestRegisteredClientConfigFromMetadataAcceptsSANMethods(t *testing.T) {
	cases := map[string]struct {
		method, field, value string
		check                func(storage.RegisteredClientConfig) string
	}{
		"san_dns":   {"tls_client_auth_san_dns", "tls_client_auth_san_dns", "rp.example.org", func(c storage.RegisteredClientConfig) string { return c.ExpectedSANDNS }},
		"san_uri":   {"tls_client_auth_san_uri", "tls_client_auth_san_uri", "https://rp.example.org/id", func(c storage.RegisteredClientConfig) string { return c.ExpectedSANURI }},
		"san_ip":    {"tls_client_auth_san_ip", "tls_client_auth_san_ip", "203.0.113.1", func(c storage.RegisteredClientConfig) string { return c.ExpectedSANIP }},
		"san_email": {"tls_client_auth_san_email", "tls_client_auth_san_email", "rp@example.org", func(c storage.RegisteredClientConfig) string { return c.ExpectedSANEmail }},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			raw := `{"redirect_uris":["https://rp.example.org/cb"],"token_endpoint_auth_method":"` + tc.method + `","` + tc.field + `":"` + tc.value + `","jwks":` + generatedRPJWKS(t) + `}`
			cfg, _, err := call(t, newTestAutomaticClientRepository(AutomaticRegistrationConfig{AllowedScopes: []string{"openid"}}), raw)
			if err != nil {
				t.Fatalf("registeredClientConfigFromMetadata: %v", err)
			}
			if got := tc.check(cfg); got != tc.value {
				t.Errorf("expected field = %q, want %q", got, tc.value)
			}
		})
	}
}

func TestRegisteredClientConfigFromMetadataRejectsSANMethodsWithoutTheirField(t *testing.T) {
	for _, method := range []string{
		"tls_client_auth_san_dns", "tls_client_auth_san_uri", "tls_client_auth_san_ip", "tls_client_auth_san_email",
	} {
		t.Run(method, func(t *testing.T) {
			raw := `{"redirect_uris":["https://rp.example.org/cb"],"token_endpoint_auth_method":"` + method + `","jwks":` + testRPJWKS + `}`
			if _, _, err := call(t, newTestAutomaticClientRepository(AutomaticRegistrationConfig{AllowedScopes: []string{"openid"}}), raw); err == nil {
				t.Fatalf("registeredClientConfigFromMetadata(%s, own field absent) = nil error, want error", method)
			}
		})
	}
}

func TestRegisteredClientConfigFromMetadataRejectsInvalidAuthMethod(t *testing.T) {
	raw := `{"redirect_uris":["https://rp.example.org/cb"],"token_endpoint_auth_method":"client_secret_basic","jwks":` + testRPJWKS + `}`
	if _, _, err := call(t, newTestAutomaticClientRepository(AutomaticRegistrationConfig{AllowedScopes: []string{"openid"}}), raw); err == nil {
		t.Fatalf("registeredClientConfigFromMetadata(client_secret_basic) = nil error, want error")
	}
}

func TestRegisteredClientConfigFromMetadataRejectsInvalidAssertionAlgorithm(t *testing.T) {
	raw := `{"redirect_uris":["https://rp.example.org/cb"],"token_endpoint_auth_method":"private_key_jwt","token_endpoint_auth_signing_alg":"none","jwks":` + testRPJWKS + `}`
	if _, _, err := call(t, newTestAutomaticClientRepository(AutomaticRegistrationConfig{AllowedScopes: []string{"openid"}}), raw); err == nil {
		t.Fatalf("registeredClientConfigFromMetadata(alg=none) = nil error, want error")
	}
}

func TestRegisteredClientConfigFromMetadataRejectsMalformedJSON(t *testing.T) {
	if _, _, err := call(t, newTestAutomaticClientRepository(AutomaticRegistrationConfig{AllowedScopes: []string{"openid"}}), `not json`); err == nil {
		t.Fatalf("registeredClientConfigFromMetadata(malformed json) = nil error, want error")
	}
}

func TestRegisteredClientConfigFromMetadataAcceptsRequestObjectSigningAlg(t *testing.T) {
	raw := `{
		"redirect_uris": ["https://rp.example.org/cb"],
		"token_endpoint_auth_method": "private_key_jwt",
		"token_endpoint_auth_signing_alg": "ES256",
		"request_object_signing_alg": "ES256",
		"require_signed_request_object": true,
		"jwks": ` + testRPJWKS + `
	}`
	cfg, _, err := call(t, newTestAutomaticClientRepository(AutomaticRegistrationConfig{AllowedScopes: []string{"openid"}, RequestObjectAlgorithms: []fapi.SignatureAlgorithm{fapi.ES256}}), raw)
	if err != nil {
		t.Fatalf("registeredClientConfigFromMetadata: %v", err)
	}
	if !cfg.RequireSignedRequestObject {
		t.Error("require_signed_request_object was lost during registration")
	}
	if alg, permitted := cfg.RequestObjectAlgorithm, cfg.RequestObjectAlgorithm != 0; !permitted || alg != fapi.ES256 {
		t.Errorf("RequestObjectAlgorithm = %v, permitted = %v, want ES256/true", alg, permitted)
	}
}

func TestRegisteredClientConfigFromMetadataRejectsInvalidRequestObjectSigningAlg(t *testing.T) {
	raw := `{
		"redirect_uris": ["https://rp.example.org/cb"],
		"token_endpoint_auth_method": "private_key_jwt",
		"token_endpoint_auth_signing_alg": "ES256",
		"request_object_signing_alg": "bogus",
		"jwks": ` + testRPJWKS + `
	}`
	if _, _, err := call(t, newTestAutomaticClientRepository(AutomaticRegistrationConfig{AllowedScopes: []string{"openid"}, RequestObjectAlgorithms: []fapi.SignatureAlgorithm{fapi.ES256}}), raw); err == nil {
		t.Fatalf("registeredClientConfigFromMetadata(bad request_object_signing_alg) = nil error, want error")
	}
}

func TestRegisteredClientConfigFromMetadataMapsMTLSSenderConstrain(t *testing.T) {
	raw := `{
		"redirect_uris": ["https://rp.example.org/cb"],
		"token_endpoint_auth_method": "private_key_jwt",
		"token_endpoint_auth_signing_alg": "ES256",
		"tls_client_certificate_bound_access_tokens": true,
		"jwks": ` + testRPJWKS + `
	}`
	cfg, _, err := call(t, newTestAutomaticClientRepository(AutomaticRegistrationConfig{AllowedScopes: []string{"openid"}}), raw)
	if err != nil {
		t.Fatalf("registeredClientConfigFromMetadata: %v", err)
	}
	if cfg.SenderConstrain != storage.SenderConstrainMTLS {
		t.Errorf("SenderConstrain = %v, want mtls", cfg.SenderConstrain)
	}
}

// clientCredentialsRPMetadataJSON is validRPMetadataJSON listing the
// client_credentials grant in grant_types, as an RP must to be
// registered for it.
func clientCredentialsRPMetadataJSON() string {
	return `{
		"redirect_uris": ["https://rp.example.org/cb"],
		"grant_types": ["authorization_code", "client_credentials"],
		"token_endpoint_auth_method": "private_key_jwt",
		"token_endpoint_auth_signing_alg": "ES256",
		"jwks": ` + testRPJWKS + `
	}`
}

func TestRegisteredClientConfigFromMetadataDoesNotGrantClientCredentialsByDefault(t *testing.T) {
	cfg, _, err := call(t, newTestAutomaticClientRepository(AutomaticRegistrationConfig{AllowedScopes: []string{"openid"}}), clientCredentialsRPMetadataJSON())
	if err != nil {
		t.Fatalf("registeredClientConfigFromMetadata: %v", err)
	}
	if cfg.AllowsClientCredentialsGrant {
		t.Errorf("AllowsClientCredentialsGrant = true, want false (AutomaticRegistrationConfig.AllowsClientCredentialsGrant not set)")
	}
}

func TestRegisteredClientConfigFromMetadataGrantsClientCredentialsWhenConfigured(t *testing.T) {
	cfg, _, err := call(t, newTestAutomaticClientRepository(AutomaticRegistrationConfig{
		AllowedScopes: []string{"openid"}, AllowsClientCredentialsGrant: true,
	}), clientCredentialsRPMetadataJSON())
	if err != nil {
		t.Fatalf("registeredClientConfigFromMetadata: %v", err)
	}
	if !cfg.AllowsClientCredentialsGrant {
		t.Errorf("AllowsClientCredentialsGrant = false, want true (AutomaticRegistrationConfig.AllowsClientCredentialsGrant is set)")
	}
}

// grantTypePermitted holds a grant that grant_types lists to what the
// Trust Chain's metadata policy on grant_types permits. Resolution
// applies a superior's subset_of or value to a grant_types that is
// present before registration reads it, so this bound is defence in
// depth that only a direct call reaches.
func TestGrantTypePermittedHoldsListedGrantsToPolicy(t *testing.T) {
	listed := []string{"authorization_code", clientCredentialsGrantType, cibaGrantType}
	codeFlowOnly := &permittedValues{values: []string{"authorization_code"}}
	for _, grant := range []string{clientCredentialsGrantType, cibaGrantType} {
		if grantTypePermitted(listed, codeFlowOnly, grant) {
			t.Errorf("grantTypePermitted(%q listed, a policy permitting authorization_code alone) = true, want false", grant)
		}
		if !grantTypePermitted(listed, nil, grant) {
			t.Errorf("grantTypePermitted(%q listed, no policy) = false, want true", grant)
		}
		if grantTypePermitted(nil, nil, grant) {
			t.Errorf("grantTypePermitted(%q, grant_types left out) = true, want false", grant)
		}
	}
}

// An RP publishing backchannel_authentication_request_signing_alg in its
// own metadata must NOT grant it CIBA when AllowsCIBA is not set — the
// whole point of AllowsCIBA being a config-level switch (mirroring
// AllowedScopes) is that self-published metadata alone can never grant
// this capability.
func TestRegisteredClientConfigFromMetadataIgnoresCIBAMetadataWhenNotAllowed(t *testing.T) {
	raw := `{
		"redirect_uris": ["https://rp.example.org/cb"],
		"grant_types": ["urn:openid:params:grant-type:ciba"],
		"token_endpoint_auth_method": "private_key_jwt",
		"token_endpoint_auth_signing_alg": "ES256",
		"backchannel_authentication_request_signing_alg": "ES256",
		"backchannel_token_delivery_mode": "poll",
		"jwks": ` + testRPJWKS + `
	}`
	cfg, _, err := call(t, newTestAutomaticClientRepository(AutomaticRegistrationConfig{AllowedScopes: []string{"openid"}}), raw)
	if err != nil {
		t.Fatalf("registeredClientConfigFromMetadata: %v", err)
	}
	if cfg.BackchannelAuthenticationRequestAlgorithm != 0 {
		t.Errorf("BackchannelAuthenticationRequestAlgorithm = %v, want unset (AllowsCIBA not set)", cfg.BackchannelAuthenticationRequestAlgorithm)
	}
}

func TestRegisteredClientConfigFromMetadataMapsCIBAMetadataWhenAllowed(t *testing.T) {
	raw := `{
		"redirect_uris": ["https://rp.example.org/cb"],
		"grant_types": ["urn:openid:params:grant-type:ciba"],
		"token_endpoint_auth_method": "private_key_jwt",
		"token_endpoint_auth_signing_alg": "ES256",
		"backchannel_authentication_request_signing_alg": "ES256",
		"backchannel_token_delivery_mode": "ping",
		"backchannel_client_notification_endpoint": "https://rp.example.org/notify",
		"jwks": ` + testRPJWKS + `
	}`
	cfg, _, err := call(t, newTestAutomaticClientRepository(AutomaticRegistrationConfig{
		AllowedScopes: []string{"openid"}, AllowsCIBA: true,
	}), raw)
	if err != nil {
		t.Fatalf("registeredClientConfigFromMetadata: %v", err)
	}
	if cfg.BackchannelAuthenticationRequestAlgorithm != fapi.ES256 {
		t.Errorf("BackchannelAuthenticationRequestAlgorithm = %v, want ES256", cfg.BackchannelAuthenticationRequestAlgorithm)
	}
	if cfg.BackchannelTokenDeliveryMode != storage.BackchannelTokenDeliveryModePing {
		t.Errorf("BackchannelTokenDeliveryMode = %v, want ping", cfg.BackchannelTokenDeliveryMode)
	}
	if cfg.BackchannelClientNotificationEndpoint.String() != "https://rp.example.org/notify" {
		t.Errorf("BackchannelClientNotificationEndpoint = %q, want https://rp.example.org/notify", cfg.BackchannelClientNotificationEndpoint.String())
	}
}

// An RP registering for CIBA must name its delivery mode (CIBA Core 1.0
// §4: backchannel_token_delivery_mode is REQUIRED), so one that doesn't
// is refused rather than registered for poll.
func TestRegisteredClientConfigFromMetadataRequiresCIBADeliveryMode(t *testing.T) {
	raw := `{
		"redirect_uris": ["https://rp.example.org/cb"],
		"grant_types": ["urn:openid:params:grant-type:ciba"],
		"token_endpoint_auth_method": "private_key_jwt",
		"token_endpoint_auth_signing_alg": "ES256",
		"backchannel_authentication_request_signing_alg": "ES256",
		"jwks": ` + testRPJWKS + `
	}`
	cfg, _, err := call(t, newTestAutomaticClientRepository(AutomaticRegistrationConfig{
		AllowedScopes: []string{"openid"}, AllowsCIBA: true,
	}), raw)
	if err == nil || !strings.Contains(err.Error(), "backchannel_token_delivery_mode") {
		t.Fatalf("registeredClientConfigFromMetadata(no backchannel_token_delivery_mode) = %v delivery, error %v; want the missing delivery mode refused", cfg.BackchannelTokenDeliveryMode, err)
	}
}

func TestRegisteredClientConfigFromMetadataRejectsInvalidCIBASigningAlg(t *testing.T) {
	raw := `{
		"redirect_uris": ["https://rp.example.org/cb"],
		"grant_types": ["urn:openid:params:grant-type:ciba"],
		"token_endpoint_auth_method": "private_key_jwt",
		"token_endpoint_auth_signing_alg": "ES256",
		"backchannel_authentication_request_signing_alg": "bogus",
		"backchannel_token_delivery_mode": "poll",
		"jwks": ` + testRPJWKS + `
	}`
	if _, _, err := call(t, newTestAutomaticClientRepository(AutomaticRegistrationConfig{
		AllowedScopes: []string{"openid"}, AllowsCIBA: true,
	}), raw); err == nil {
		t.Fatalf("registeredClientConfigFromMetadata(bogus backchannel_authentication_request_signing_alg) = nil error, want error")
	}
}

func TestRegisteredClientConfigFromMetadataRejectsInvalidCIBADeliveryMode(t *testing.T) {
	raw := `{
		"redirect_uris": ["https://rp.example.org/cb"],
		"grant_types": ["urn:openid:params:grant-type:ciba"],
		"token_endpoint_auth_method": "private_key_jwt",
		"token_endpoint_auth_signing_alg": "ES256",
		"backchannel_authentication_request_signing_alg": "ES256",
		"backchannel_token_delivery_mode": "push",
		"jwks": ` + testRPJWKS + `
	}`
	if _, _, err := call(t, newTestAutomaticClientRepository(AutomaticRegistrationConfig{
		AllowedScopes: []string{"openid"}, AllowsCIBA: true,
	}), raw); err == nil {
		t.Fatalf("registeredClientConfigFromMetadata(backchannel_token_delivery_mode=push) = nil error, want error")
	}
}

func TestRegisteredClientConfigFromMetadataRejectsInvalidCIBANotificationEndpoint(t *testing.T) {
	raw := `{
		"redirect_uris": ["https://rp.example.org/cb"],
		"grant_types": ["urn:openid:params:grant-type:ciba"],
		"token_endpoint_auth_method": "private_key_jwt",
		"token_endpoint_auth_signing_alg": "ES256",
		"backchannel_authentication_request_signing_alg": "ES256",
		"backchannel_token_delivery_mode": "ping",
		"backchannel_client_notification_endpoint": "not a url",
		"jwks": ` + testRPJWKS + `
	}`
	if _, _, err := call(t, newTestAutomaticClientRepository(AutomaticRegistrationConfig{
		AllowedScopes: []string{"openid"}, AllowsCIBA: true,
	}), raw); err == nil {
		t.Fatalf("registeredClientConfigFromMetadata(malformed backchannel_client_notification_endpoint) = nil error, want error")
	}
}

// encryptingOPConfig is an OP issuing ES256 ID tokens that encrypts ID
// tokens and UserInfo responses with ECDH-ES+A256KW and A256GCM only.
func encryptingOPConfig() AutomaticRegistrationConfig {
	keyManagement := []fapi.KeyManagementAlgorithm{fapi.ECDHESA256KW}
	contentEncryption := []fapi.ContentEncryptionAlgorithm{fapi.A256GCM}
	return AutomaticRegistrationConfig{
		AllowedScopes:                                 []string{"openid"},
		IDTokenSigningAlgorithms:                      []fapi.SignatureAlgorithm{fapi.ES256},
		IDTokenEncryptionKeyManagementAlgorithms:      keyManagement,
		IDTokenEncryptionContentEncryptionAlgorithms:  contentEncryption,
		UserInfoEncryptionKeyManagementAlgorithms:     keyManagement,
		UserInfoEncryptionContentEncryptionAlgorithms: contentEncryption,
	}
}

func TestRegisteredClientConfigFromMetadataMapsIDTokenEncryption(t *testing.T) {
	raw := `{
		"redirect_uris": ["https://rp.example.org/cb"],
		"token_endpoint_auth_method": "private_key_jwt",
		"token_endpoint_auth_signing_alg": "ES256",
		"id_token_encrypted_response_alg": "ECDH-ES+A256KW",
		"id_token_encrypted_response_enc": "A256GCM",
		"jwks": ` + rpJWKSWith(t, ecEncryptionEntry(t)) + `
	}`
	cfg, _, err := call(t, newTestAutomaticClientRepository(encryptingOPConfig()), raw)
	if err != nil {
		t.Fatalf("registeredClientConfigFromMetadata: %v", err)
	}
	if km, ce := cfg.IDTokenEncryptionKeyManagement, cfg.IDTokenEncryptionContentEncryption; km != fapi.ECDHESA256KW || ce != fapi.A256GCM {
		t.Errorf("IDTokenEncryption = %v/%v, want ECDH-ES+A256KW/A256GCM", km, ce)
	}
}

func TestRegisteredClientConfigFromMetadataRejectsUnpairedIDTokenEncryption(t *testing.T) {
	raw := `{
		"redirect_uris": ["https://rp.example.org/cb"],
		"token_endpoint_auth_method": "private_key_jwt",
		"token_endpoint_auth_signing_alg": "ES256",
		"id_token_encrypted_response_alg": "ECDH-ES+A256KW",
		"jwks": ` + testRPJWKS + `
	}`
	if _, _, err := call(t, newTestAutomaticClientRepository(AutomaticRegistrationConfig{AllowedScopes: []string{"openid"}}), raw); err == nil {
		t.Fatalf("registeredClientConfigFromMetadata(id_token enc alg without enc) = nil error, want error")
	}
}

func TestRegisteredClientConfigFromMetadataRejectsInvalidIDTokenEncryptionKeyManagement(t *testing.T) {
	raw := `{
		"redirect_uris": ["https://rp.example.org/cb"],
		"token_endpoint_auth_method": "private_key_jwt",
		"token_endpoint_auth_signing_alg": "ES256",
		"id_token_encrypted_response_alg": "bogus",
		"id_token_encrypted_response_enc": "A256GCM",
		"jwks": ` + testRPJWKS + `
	}`
	if _, _, err := call(t, newTestAutomaticClientRepository(AutomaticRegistrationConfig{AllowedScopes: []string{"openid"}}), raw); err == nil {
		t.Fatalf("registeredClientConfigFromMetadata(bogus id_token_encrypted_response_alg) = nil error, want error")
	}
}

func TestRegisteredClientConfigFromMetadataRejectsInvalidIDTokenEncryptionContentEncryption(t *testing.T) {
	raw := `{
		"redirect_uris": ["https://rp.example.org/cb"],
		"token_endpoint_auth_method": "private_key_jwt",
		"token_endpoint_auth_signing_alg": "ES256",
		"id_token_encrypted_response_alg": "ECDH-ES+A256KW",
		"id_token_encrypted_response_enc": "bogus",
		"jwks": ` + testRPJWKS + `
	}`
	if _, _, err := call(t, newTestAutomaticClientRepository(AutomaticRegistrationConfig{AllowedScopes: []string{"openid"}}), raw); err == nil {
		t.Fatalf("registeredClientConfigFromMetadata(bogus id_token_encrypted_response_enc) = nil error, want error")
	}
}

func TestRegisteredClientConfigFromMetadataMapsUserInfoEncryption(t *testing.T) {
	raw := `{
		"redirect_uris": ["https://rp.example.org/cb"],
		"token_endpoint_auth_method": "private_key_jwt",
		"token_endpoint_auth_signing_alg": "ES256",
		"userinfo_encrypted_response_alg": "ECDH-ES+A256KW",
		"userinfo_encrypted_response_enc": "A256GCM",
		"jwks": ` + rpJWKSWith(t, ecEncryptionEntry(t)) + `
	}`
	cfg, _, err := call(t, newTestAutomaticClientRepository(encryptingOPConfig()), raw)
	if err != nil {
		t.Fatalf("registeredClientConfigFromMetadata: %v", err)
	}
	if km, ce := cfg.UserInfoEncryptionKeyManagement, cfg.UserInfoEncryptionContentEncryption; km != fapi.ECDHESA256KW || ce != fapi.A256GCM {
		t.Errorf("UserInfoEncryption = %v/%v, want ECDH-ES+A256KW/A256GCM", km, ce)
	}
}

// TestRegisteredClientConfigFromMetadataRefusesEncryptionNotOffered: a
// Relying Party asking for ID tokens or UserInfo responses encrypted
// with an algorithm the OP doesn't encrypt them with fails to register,
// the error naming the parameter, rather than registering and having
// every token request refused once its code is spent. An OP encrypting
// none refuses every pair; one issuing no ID tokens leaves the ID token
// pair unchecked.
func TestRegisteredClientConfigFromMetadataRefusesEncryptionNotOffered(t *testing.T) {
	metadata := func(param, alg, enc string) string {
		return `{
			"redirect_uris": ["https://rp.example.org/cb"],
			"token_endpoint_auth_method": "private_key_jwt",
			"token_endpoint_auth_signing_alg": "ES256",
			"` + param + `_encrypted_response_alg": "` + alg + `",
			"` + param + `_encrypted_response_enc": "` + enc + `",
			"jwks": ` + testRPJWKS + `
		}`
	}
	none := AutomaticRegistrationConfig{AllowedScopes: []string{"openid"}, IDTokenSigningAlgorithms: []fapi.SignatureAlgorithm{fapi.ES256}}
	for _, tc := range []struct {
		name, param, alg, enc string
		cfg                   AutomaticRegistrationConfig
		want                  string
	}{
		{"ID token key management", "id_token", "RSA-OAEP-256", "A256GCM", encryptingOPConfig(), "id_token_encrypted_response_alg RSA-OAEP-256 is not one"},
		{"ID token content encryption", "id_token", "ECDH-ES+A256KW", "A256CBC-HS512", encryptingOPConfig(), "id_token_encrypted_response_enc A256CBC-HS512 is not one"},
		{"ID tokens never encrypted", "id_token", "RSA-OAEP-256", "A256GCM", none, "id_token_encrypted_response_alg RSA-OAEP-256 is not one"},
		{"UserInfo key management", "userinfo", "RSA-OAEP-256", "A256GCM", encryptingOPConfig(), "userinfo_encrypted_response_alg RSA-OAEP-256 is not one"},
		{"UserInfo content encryption", "userinfo", "ECDH-ES+A256KW", "A256CBC-HS512", encryptingOPConfig(), "userinfo_encrypted_response_enc A256CBC-HS512 is not one"},
		{"UserInfo responses never encrypted", "userinfo", "ECDH-ES+A256KW", "A256GCM", none, "userinfo_encrypted_response_alg ECDH-ES+A256KW is not one"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := call(t, newTestAutomaticClientRepository(tc.cfg), metadata(tc.param, tc.alg, tc.enc))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("registeredClientConfigFromMetadata = %v, want an error containing %q", err, tc.want)
			}
		})
	}
	t.Run("no ID tokens issued", func(t *testing.T) {
		cfg, _, err := call(t, newTestAutomaticClientRepository(AutomaticRegistrationConfig{AllowedScopes: []string{"openid"}}), metadata("id_token", "RSA-OAEP-256", "A256GCM"))
		if err != nil {
			t.Fatalf("registeredClientConfigFromMetadata: %v", err)
		}
		if cfg.IDTokenEncryptionKeyManagement != fapi.RSAOAEP256 {
			t.Errorf("IDTokenEncryptionKeyManagement = %v, want RSA-OAEP-256 registered unchecked", cfg.IDTokenEncryptionKeyManagement)
		}
	})
}

func TestRegisteredClientConfigFromMetadataRejectsInvalidUserInfoEncryptionKeyManagement(t *testing.T) {
	raw := `{
		"redirect_uris": ["https://rp.example.org/cb"],
		"token_endpoint_auth_method": "private_key_jwt",
		"token_endpoint_auth_signing_alg": "ES256",
		"userinfo_encrypted_response_alg": "bogus",
		"userinfo_encrypted_response_enc": "A256GCM",
		"jwks": ` + testRPJWKS + `
	}`
	if _, _, err := call(t, newTestAutomaticClientRepository(AutomaticRegistrationConfig{AllowedScopes: []string{"openid"}}), raw); err == nil {
		t.Fatalf("registeredClientConfigFromMetadata(bogus userinfo_encrypted_response_alg) = nil error, want error")
	}
}

func TestRegisteredClientConfigFromMetadataRejectsInvalidUserInfoEncryptionContentEncryption(t *testing.T) {
	raw := `{
		"redirect_uris": ["https://rp.example.org/cb"],
		"token_endpoint_auth_method": "private_key_jwt",
		"token_endpoint_auth_signing_alg": "ES256",
		"userinfo_encrypted_response_alg": "ECDH-ES+A256KW",
		"userinfo_encrypted_response_enc": "bogus",
		"jwks": ` + testRPJWKS + `
	}`
	if _, _, err := call(t, newTestAutomaticClientRepository(AutomaticRegistrationConfig{AllowedScopes: []string{"openid"}}), raw); err == nil {
		t.Fatalf("registeredClientConfigFromMetadata(bogus userinfo_encrypted_response_enc) = nil error, want error")
	}
}

func TestRegisteredClientConfigFromMetadataRejectsUnpairedUserInfoEncryption(t *testing.T) {
	raw := `{
		"redirect_uris": ["https://rp.example.org/cb"],
		"token_endpoint_auth_method": "private_key_jwt",
		"token_endpoint_auth_signing_alg": "ES256",
		"userinfo_encrypted_response_enc": "A256GCM",
		"jwks": ` + testRPJWKS + `
	}`
	if _, _, err := call(t, newTestAutomaticClientRepository(AutomaticRegistrationConfig{AllowedScopes: []string{"openid"}}), raw); err == nil {
		t.Fatalf("registeredClientConfigFromMetadata(userinfo enc without alg) = nil error, want error")
	}
}

// testFetcher builds a *fapihttp.Fetcher trusting servers' own TLS
// certificates — for the one test that needs registeredClientConfigFromMetadata
// to actually fetch a jwks_uri. Passing zero servers still yields a
// working fetcher (just one that trusts nothing extra), for a test that
// only needs a well-formed, never-actually-reachable target.
func testFetcher(t *testing.T, servers ...*httptest.Server) *fapihttp.Fetcher {
	t.Helper()
	pool := x509.NewCertPool()
	for _, s := range servers {
		pool.AddCert(s.Certificate())
	}
	httpClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	fetcher, err := fapihttp.NewFetcher(httpClient, fapihttp.FetcherConfig{
		MaxResponseBytes: 1 << 16, RequestTimeout: 5 * time.Second, MaxRedirects: 1,
		AllowLoopbackHTTP: true,
	})
	if err != nil {
		t.Fatalf("fapihttp.NewFetcher: %v", err)
	}
	return fetcher
}

// TestRememberFailureStaysWithinItsCap: client_ids cost an attacker
// nothing, so the failure cache never grows past maxFailedResolutions —
// a full cache drops expired entries first, and otherwise leaves a new
// failure unremembered rather than growing.
func TestRememberFailureStaysWithinItsCap(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	repo := &AutomaticClientRepository{
		cfg:      AutomaticRegistrationConfig{FailureCacheAge: time.Minute},
		failures: make(map[fapi.ClientID]failedResolution),
	}
	failed := context.DeadlineExceeded // any error
	for i := range maxFailedResolutions {
		repo.rememberFailure(fapi.ClientID(fmt.Sprintf("https://rp%d.example", i)), failed, now)
	}
	if len(repo.failures) != maxFailedResolutions {
		t.Fatalf("failures = %d, want the cap %d", len(repo.failures), maxFailedResolutions)
	}

	// Full, nothing expired: a new failure isn't remembered.
	repo.rememberFailure("https://new.example", failed, now.Add(time.Second))
	if _, ok := repo.failures["https://new.example"]; ok || len(repo.failures) != maxFailedResolutions {
		t.Fatalf("full cache with nothing expired remembered a new failure (len %d)", len(repo.failures))
	}

	// An already-remembered client_id is still refreshed when full.
	repo.rememberFailure("https://rp0.example", failed, now.Add(time.Second))
	if got := repo.failures["https://rp0.example"].expiresAt; !got.Equal(now.Add(time.Second + time.Minute)) {
		t.Fatalf("refreshed failure expires at %v, want %v", got, now.Add(time.Second+time.Minute))
	}

	// Once entries have expired, a new failure evicts them.
	later := now.Add(2 * time.Minute)
	repo.rememberFailure("https://new.example", failed, later)
	if _, ok := repo.failures["https://new.example"]; !ok {
		t.Fatal("failure not remembered after expired entries could be dropped")
	}
	if len(repo.failures) != 1 {
		t.Fatalf("failures after eviction = %d, want 1 (every earlier entry had expired)", len(repo.failures))
	}
}

// TestRememberFailureKeepsABoundedCopy: the failure cache keeps at most
// maxRememberedFailureBytes of a failure's message, copied out of the
// original, and a short message unchanged.
func TestRememberFailureKeepsABoundedCopy(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	repo := &AutomaticClientRepository{
		cfg:      AutomaticRegistrationConfig{FailureCacheAge: time.Minute},
		failures: make(map[fapi.ClientID]failedResolution),
	}

	long := errors.New("federation:" + strings.Repeat("é", 100_000)) // multi-byte, with the cut landing mid-rune
	repo.rememberFailure("https://long.example", long, now)
	got := repo.failures["https://long.example"].err.Error()
	if len(got) > maxRememberedFailureBytes+len(" ... (truncated)") {
		t.Fatalf("remembered message is %d bytes, want at most %d plus the marker", len(got), maxRememberedFailureBytes)
	}
	if !utf8.ValidString(got) || !strings.HasSuffix(got, " ... (truncated)") || !strings.HasPrefix(long.Error(), strings.TrimSuffix(got, " ... (truncated)")) {
		t.Fatalf("remembered message = %.60q..., want a valid prefix of the original and the truncation marker", got)
	}
	if unsafe.StringData(got) == unsafe.StringData(long.Error()) {
		t.Fatal("remembered message shares the original's memory, want a copy")
	}
	if errors.Unwrap(repo.failures["https://long.example"].err) != nil {
		t.Fatal("remembered failure keeps the original error chain, want only its message")
	}

	short := errors.New("federation: no path")
	repo.rememberFailure("https://short.example", short, now)
	if got := repo.failures["https://short.example"].err.Error(); got != short.Error() {
		t.Fatalf("remembered short message = %q, want %q", got, short.Error())
	}
}

// TestCacheRegistrationStaysWithinItsCap: an entity able to have
// subordinates registered can mint client_ids, so the success cache
// never grows past maxCachedRegistrations — a full cache drops expired
// registrations first, and otherwise leaves a new one uncached rather
// than evicting one that's still valid.
func TestCacheRegistrationStaysWithinItsCap(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	repo := &AutomaticClientRepository{cache: newRegistrationCache()}
	entry := cachedClient{expiresAt: now.Add(time.Hour)}
	for i := range maxCachedRegistrations {
		repo.cacheRegistration(fapi.ClientID(fmt.Sprintf("https://rp%d.example", i)), entry, now)
	}
	if repo.cache.len() != maxCachedRegistrations {
		t.Fatalf("cache = %d, want the cap %d", repo.cache.len(), maxCachedRegistrations)
	}

	// Full, nothing expired: a new registration isn't cached, and no
	// still-valid one is evicted for it.
	repo.cacheRegistration("https://new.example", entry, now.Add(time.Second))
	if _, ok := repo.cache.entries["https://new.example"]; ok || repo.cache.len() != maxCachedRegistrations {
		t.Fatalf("full cache with nothing expired cached a new registration (len %d)", repo.cache.len())
	}
	if _, ok := repo.cache.entries["https://rp0.example"]; !ok {
		t.Fatal("a still-valid registration was evicted")
	}

	// An already-cached client_id is still refreshed when full.
	refreshed := cachedClient{expiresAt: now.Add(2 * time.Hour)}
	repo.cacheRegistration("https://rp0.example", refreshed, now.Add(time.Second))
	if got := repo.cache.entries["https://rp0.example"].entry.expiresAt; !got.Equal(refreshed.expiresAt) {
		t.Fatalf("refreshed registration expires at %v, want %v", got, refreshed.expiresAt)
	}

	// Once registrations have expired, a new one takes their place.
	later := now.Add(90 * time.Minute)
	repo.cacheRegistration("https://new.example", cachedClient{expiresAt: later.Add(time.Hour)}, later)
	if _, ok := repo.cache.entries["https://new.example"]; !ok {
		t.Fatal("registration not cached after expired entries could be dropped")
	}
	if repo.cache.len() != 2 {
		t.Fatalf("cache after eviction = %d, want 2 (the refreshed rp0 and the new one)", repo.cache.len())
	}
}

// TestResolveDropsAnExpiredRegistration: a lookup that finds its
// client_id's registration expired removes it, rather than leaving it
// to accumulate until the cache fills.
func TestResolveDropsAnExpiredRegistration(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	id := fapi.ClientID("not-an-entity-id") // re-resolution fails before any fetch
	repo := &AutomaticClientRepository{
		clock:    fixedTestClock{now: now},
		cfg:      AutomaticRegistrationConfig{FailureCacheAge: time.Minute},
		cache:    newRegistrationCache(),
		failures: make(map[fapi.ClientID]failedResolution),
		inflight: make(map[fapi.ClientID]*inflightResolution),
	}
	repo.cache.put(id, cachedClient{expiresAt: now.Add(time.Hour)}, now.Add(-2*time.Hour))
	repo.cache.entries[id].entry.expiresAt = now.Add(-time.Second)
	if _, err := repo.resolve(context.Background(), id); err == nil {
		t.Fatal("resolve of an expired registration with an invalid entity ID = nil error, want error")
	}
	if _, ok := repo.cache.entries[id]; ok {
		t.Fatal("expired registration still cached after its lookup")
	}
}

// TestRegisteredClientConfigFromMetadataRejectsEmptyEncryptionAlgorithms:
// a present but empty encryption algorithm would read as "no encryption"
// while counting as present, so a superior's essential policy on it
// would be met by a value that turns it off. It's refused; null, which
// states nothing, is no encryption, as an absent one is.
func TestRegisteredClientConfigFromMetadataRejectsEmptyEncryptionAlgorithms(t *testing.T) {
	repo := newTestAutomaticClientRepository(AutomaticRegistrationConfig{AllowedScopes: []string{"openid"}})
	metadata := func(fields string) string {
		return `{
			"redirect_uris": ["https://rp.example.org/cb"],
			"token_endpoint_auth_method": "private_key_jwt",
			"token_endpoint_auth_signing_alg": "ES256",
			` + fields + `
			"jwks": ` + testRPJWKS + `
		}`
	}
	for _, fields := range []string{
		`"id_token_encrypted_response_alg": "", "id_token_encrypted_response_enc": "",`,
		`"id_token_encrypted_response_alg": "", "id_token_encrypted_response_enc": "A256GCM",`,
		`"userinfo_encrypted_response_alg": "ECDH-ES+A256KW", "userinfo_encrypted_response_enc": "",`,
	} {
		if _, _, err := call(t, repo, metadata(fields)); err == nil || !strings.Contains(err.Error(), "must not be empty") {
			t.Errorf("registeredClientConfigFromMetadata(%s) = %v, want an empty-value error", fields, err)
		}
	}
	cfg, _, err := call(t, repo, metadata(`"id_token_encrypted_response_alg": null, "id_token_encrypted_response_enc": null,`))
	if err != nil || cfg.IDTokenEncryptionKeyManagement != 0 {
		t.Errorf("registeredClientConfigFromMetadata(null) = %v, %v; want no encryption", cfg.IDTokenEncryptionKeyManagement, err)
	}
}

// TestEntitySectorComparesHostsInASCIIOnly: a pairwise Relying Party's
// redirect URIs must be on its Entity Identifier's host in ASCII case
// alone. A non-ASCII host that Unicode case folding matches to it
// (the Kelvin sign to "k", "İ" to "i") is dialed through IDNA as
// another DNS name, so it is refused.
func TestEntitySectorComparesHostsInASCIIOnly(t *testing.T) {
	for _, c := range []struct{ id, redirect string }{
		{"https://key.example", "https://\u212Aey.example/cb"},   // Kelvin sign
		{"https://ikey.example", "https://\u0130key.example/cb"}, // dotted capital I
		{"https://key.example", "https://\uFF2Bey.example/cb"},   // fullwidth K
	} {
		if got, err := entitySector(fapi.ClientID(c.id), []string{c.redirect}); err == nil {
			t.Errorf("entitySector(%q, %q) = %q, want an error", c.id, c.redirect, got)
		}
	}
	got, err := entitySector("https://Key.EXAMPLE/rp", []string{"https://KEY.example/cb", "https://key.Example/other"})
	if err != nil || got != "key.example" {
		t.Fatalf("entitySector(mixed-case ASCII) = %q, %v, want key.example", got, err)
	}
}

package ephemeral

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/keys"
)

func TestKeyManagerSignAndVerifyRoundTrip(t *testing.T) {
	m, err := NewKeyManager(map[keys.SigningPurpose]fapi.SignatureAlgorithm{
		keys.AccessTokenSigning: fapi.ES256,
		keys.IDTokenSigning:     fapi.PS256,
	})
	if err != nil {
		t.Fatalf("NewKeyManager: %v", err)
	}

	digest := sha256.Sum256([]byte("hello"))
	sig, err := m.Sign(context.Background(), keys.SigningRequest{
		Purpose: keys.AccessTokenSigning, Algorithm: fapi.ES256, Digest: digest[:],
	})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if sig.KeyID == "" {
		t.Fatal("Sign returned an empty KeyID")
	}

	info, err := m.PublicKey(context.Background(), keys.AccessTokenSigning, fapi.ES256)
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}
	if info.KeyID != sig.KeyID {
		t.Fatalf("PublicKey KeyID = %q, want %q (must match Sign's)", info.KeyID, sig.KeyID)
	}
	pub, ok := info.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("PublicKey type = %T, want *ecdsa.PublicKey", info.PublicKey)
	}
	if !ecdsa.VerifyASN1(pub, digest[:], sig.Value) {
		t.Fatal("signature does not verify against PublicKey's own reported key")
	}
}

// TestKeyManagerSignAndVerifyRoundTripEdDSA mirrors
// TestKeyManagerSignAndVerifyRoundTrip for EdDSA, whose SigningRequest
// carries SigningInput (the raw message) rather than Digest — see
// keys.SigningRequest's own doc comment for why the two algorithm
// families can't share a field.
func TestKeyManagerSignAndVerifyRoundTripEdDSA(t *testing.T) {
	m, err := NewKeyManager(map[keys.SigningPurpose]fapi.SignatureAlgorithm{
		keys.RequestObjectSigning: fapi.EdDSA,
	})
	if err != nil {
		t.Fatalf("NewKeyManager: %v", err)
	}

	message := []byte("hello")
	sig, err := m.Sign(context.Background(), keys.SigningRequest{
		Purpose: keys.RequestObjectSigning, Algorithm: fapi.EdDSA, SigningInput: message,
	})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if sig.KeyID == "" {
		t.Fatal("Sign returned an empty KeyID")
	}

	info, err := m.PublicKey(context.Background(), keys.RequestObjectSigning, fapi.EdDSA)
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}
	if info.KeyID != sig.KeyID {
		t.Fatalf("PublicKey KeyID = %q, want %q (must match Sign's)", info.KeyID, sig.KeyID)
	}
	pub, ok := info.PublicKey.(ed25519.PublicKey)
	if !ok {
		t.Fatalf("PublicKey type = %T, want ed25519.PublicKey", info.PublicKey)
	}
	if !ed25519.Verify(pub, message, sig.Value) {
		t.Fatal("signature does not verify against PublicKey's own reported key")
	}
}

// TestKeyManagerSignAndVerifyRoundTripEd25519 is the EdDSA round trip
// under Ed25519, RFC 9864's name for the same algorithm: an Ed25519 key
// signing the raw SigningInput.
func TestKeyManagerSignAndVerifyRoundTripEd25519(t *testing.T) {
	m, err := NewKeyManager(map[keys.SigningPurpose]fapi.SignatureAlgorithm{
		keys.IDTokenSigning: fapi.Ed25519,
	})
	if err != nil {
		t.Fatalf("NewKeyManager: %v", err)
	}
	message := []byte("hello")
	sig, err := m.Sign(context.Background(), keys.NewSigningRequest(keys.IDTokenSigning, fapi.Ed25519, message))
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	info, err := m.PublicKey(context.Background(), keys.IDTokenSigning, fapi.Ed25519)
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}
	if info.KeyID != sig.KeyID {
		t.Fatalf("PublicKey KeyID = %q, want %q (must match Sign's)", info.KeyID, sig.KeyID)
	}
	pub, ok := info.PublicKey.(ed25519.PublicKey)
	if !ok {
		t.Fatalf("PublicKey type = %T, want ed25519.PublicKey", info.PublicKey)
	}
	if !ed25519.Verify(pub, message, sig.Value) {
		t.Fatal("signature does not verify against PublicKey's own reported key")
	}
	if signer, err := GenerateSigner(fapi.Ed25519); err != nil {
		t.Fatalf("GenerateSigner(Ed25519): %v", err)
	} else if _, ok := signer.Public().(ed25519.PublicKey); !ok {
		t.Fatalf("GenerateSigner(Ed25519) key type = %T, want ed25519.PublicKey", signer.Public())
	}
}

// TestKeyManagerEdDSAIgnoresDigestField confirms Sign actually uses
// SigningInput for EdDSA, not whatever might be left in Digest — a
// caller that populated both (or the wrong one) should get a signature
// over the message it meant to sign, not a silent fallback.
func TestKeyManagerEdDSAIgnoresDigestField(t *testing.T) {
	m, err := NewKeyManager(map[keys.SigningPurpose]fapi.SignatureAlgorithm{
		keys.RequestObjectSigning: fapi.EdDSA,
	})
	if err != nil {
		t.Fatalf("NewKeyManager: %v", err)
	}

	message := []byte("the real message")
	sig, err := m.Sign(context.Background(), keys.SigningRequest{
		Purpose: keys.RequestObjectSigning, Algorithm: fapi.EdDSA,
		SigningInput: message, Digest: []byte("stale digest that must be ignored"),
	})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	info, err := m.PublicKey(context.Background(), keys.RequestObjectSigning, fapi.EdDSA)
	if err != nil {
		t.Fatalf("PublicKey: %v", err)
	}
	pub := info.PublicKey.(ed25519.PublicKey)
	if !ed25519.Verify(pub, message, sig.Value) {
		t.Fatal("signature does not verify against SigningInput — Digest was used instead")
	}
}

func TestKeyManagerRejectsUnsupportedAlgorithm(t *testing.T) {
	if _, err := NewKeyManager(map[keys.SigningPurpose]fapi.SignatureAlgorithm{
		keys.AccessTokenSigning: fapi.SignatureAlgorithm(0),
	}); err == nil || err.Error() != `ephemeral: NewKeyManager: purposes[access_token_signing] is "", which isn't a supported algorithm` {
		t.Fatalf("NewKeyManager(unsupported algorithm) = %v, want an error naming purposes", err)
	}
	if _, err := GenerateSigner(fapi.SignatureAlgorithm(0)); err == nil || err.Error() != `ephemeral: GenerateSigner: alg is "", which isn't a supported algorithm` {
		t.Fatalf("GenerateSigner(unsupported algorithm) = %v, want an error naming alg", err)
	}
}

func TestKeyManagerRejectsUnknownPurpose(t *testing.T) {
	m, err := NewKeyManager(map[keys.SigningPurpose]fapi.SignatureAlgorithm{keys.AccessTokenSigning: fapi.ES256})
	if err != nil {
		t.Fatalf("NewKeyManager: %v", err)
	}
	if _, err := m.Sign(context.Background(), keys.SigningRequest{Purpose: keys.IDTokenSigning, Digest: []byte("x")}); err == nil {
		t.Fatal("Sign(unconfigured purpose) = nil error, want error")
	}
}

// A manager answers for a purpose under the algorithm it was given
// only. Asked for another, PublicKey and Sign refuse: the purpose's
// ES256 key handed back for ES384 would be published, or would sign a
// token, under an algorithm it isn't a key of.
func TestKeyManagerRefusesAnotherAlgorithm(t *testing.T) {
	ctx := context.Background()
	m, err := NewKeyManager(map[keys.SigningPurpose]fapi.SignatureAlgorithm{
		keys.AccessTokenSigning: fapi.ES256,
		keys.IDTokenSigning:     fapi.EdDSA,
	})
	if err != nil {
		t.Fatalf("NewKeyManager: %v", err)
	}

	const want = "ephemeral: the key for purpose access_token_signing is for ES256, not ES384"
	if info, err := m.PublicKey(ctx, keys.AccessTokenSigning, fapi.ES384); err == nil || err.Error() != want {
		t.Errorf("PublicKey(ES384) = kid %q, %v, want the error %q", info.KeyID, err, want)
	}
	sig, err := m.Sign(ctx, keys.NewSigningRequest(keys.AccessTokenSigning, fapi.ES384, []byte("header.payload")))
	if err == nil || err.Error() != want {
		t.Errorf("Sign(ES384) = %d bytes from %q, %v, want the error %q", len(sig.Value), sig.KeyID, err, want)
	}

	// The unset algorithm names no key.
	if _, err := m.PublicKey(ctx, keys.AccessTokenSigning, fapi.SignatureAlgorithm(0)); err == nil {
		t.Error("PublicKey(no algorithm) = nil error, want one")
	}

	// EdDSA and Ed25519 are signed by the same kind of key, but the
	// manager publishes and names its key under the one it was given,
	// as one from keys.NewKeyManagerFromSigners does.
	if _, err := m.PublicKey(ctx, keys.IDTokenSigning, fapi.Ed25519); err == nil {
		t.Error("PublicKey(Ed25519) for an EdDSA key = nil error, want one")
	}
	if _, err := m.Sign(ctx, keys.NewSigningRequest(keys.IDTokenSigning, fapi.Ed25519, []byte("header.payload"))); err == nil {
		t.Error("Sign(Ed25519) with an EdDSA key = nil error, want one")
	}
}

// Under the algorithm it was given, each purpose's key answers, and
// signs under the kid PublicKey reports.
func TestKeyManagerAnswersUnderItsOwnAlgorithm(t *testing.T) {
	ctx := context.Background()
	purposes := map[keys.SigningPurpose]fapi.SignatureAlgorithm{
		keys.AccessTokenSigning: fapi.ES256,
		keys.IDTokenSigning:     fapi.EdDSA,
	}
	m, err := NewKeyManager(purposes)
	if err != nil {
		t.Fatalf("NewKeyManager: %v", err)
	}
	for purpose, alg := range purposes {
		info, err := m.PublicKey(ctx, purpose, alg)
		if err != nil {
			t.Fatalf("PublicKey(%v, %v): %v", purpose, alg, err)
		}
		sig, err := m.Sign(ctx, keys.NewSigningRequest(purpose, alg, []byte("header.payload")))
		if err != nil {
			t.Fatalf("Sign(%v, %v): %v", purpose, alg, err)
		}
		if sig.KeyID != info.KeyID || len(sig.Value) == 0 {
			t.Errorf("Sign(%v, %v) = %d bytes from %q, want a signature from %q", purpose, alg, len(sig.Value), sig.KeyID, info.KeyID)
		}
	}
}

func p256JWKJSON(t *testing.T, pub *ecdsa.PublicKey, kid, alg string) string {
	t.Helper()
	size := 32
	x := base64.RawURLEncoding.EncodeToString(pub.X.FillBytes(make([]byte, size)))
	y := base64.RawURLEncoding.EncodeToString(pub.Y.FillBytes(make([]byte, size)))
	return fmt.Sprintf(`{"kty":"EC","crv":"P-256","x":%q,"y":%q,"kid":%q,"use":"sig","alg":%q}`, x, y, kid, alg)
}

func TestClientKeySourceStaticJWKS(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	jwks := []byte(fmt.Sprintf(`{"keys":[%s]}`, p256JWKJSON(t, &priv.PublicKey, "kid-1", "ES256")))

	src, err := NewClientKeySource(nil, []ClientKeySpec{{ClientID: "client-1", JWKS: jwks}})
	if err != nil {
		t.Fatalf("NewClientKeySource: %v", err)
	}

	set, err := src.ResolveVerificationKeys(context.Background(), keys.ClientKeyRequest{
		ClientID: "client-1", Algorithm: fapi.ES256,
	})
	if err != nil {
		t.Fatalf("ResolveVerificationKeys: %v", err)
	}
	if len(set.Keys) != 1 || set.Keys[0].KeyID != "kid-1" {
		t.Fatalf("Keys = %+v, want one key with kid-1", set.Keys)
	}
}

func TestClientKeySourceFetchedJWKS(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"keys":[%s]}`, p256JWKJSON(t, &priv.PublicKey, "kid-2", "ES256"))
	}))
	defer ts.Close()

	fetcher, err := fapihttp.NewFetcher(ts.Client(), fapihttp.FetcherConfig{
		MaxResponseBytes: 1 << 16,
		RequestTimeout:   5 * time.Second,
		MaxRedirects:     1,
		// ts is a local httptest server on loopback; opt in to
		// fapihttp's SSRF pre-check allowing it, same as a real
		// deployment pointing at a loopback issuer would.
		AllowLoopbackHTTP: true,
	})
	if err != nil {
		t.Fatalf("fapihttp.NewFetcher: %v", err)
	}

	src, err := NewClientKeySource(fetcher, []ClientKeySpec{{ClientID: "client-1", JWKSURI: ts.URL + "/jwks"}}, WithCacheTTL(time.Minute))
	if err != nil {
		t.Fatalf("NewClientKeySource: %v", err)
	}

	set, err := src.ResolveVerificationKeys(context.Background(), keys.ClientKeyRequest{
		ClientID: "client-1", Algorithm: fapi.ES256,
	})
	if err != nil {
		t.Fatalf("ResolveVerificationKeys: %v", err)
	}
	if len(set.Keys) != 1 || set.Keys[0].KeyID != "kid-2" {
		t.Fatalf("Keys = %+v, want one key with kid-2", set.Keys)
	}
}

// TestClientKeySourceCachesWithinTTL covers currentFetchedKeys' fresh-
// cache-hit path, which had no direct test: TestClientKeySourceFetchedJWKS
// only ever exercises the cold-cache first fetch.
func TestClientKeySourceCachesWithinTTL(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	var fetches int
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fetches++
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"keys":[%s]}`, p256JWKJSON(t, &priv.PublicKey, "kid-1", "ES256"))
	}))
	defer ts.Close()

	fetcher, err := fapihttp.NewFetcher(ts.Client(), fapihttp.FetcherConfig{
		MaxResponseBytes: 1 << 16,
		RequestTimeout:   5 * time.Second,
		MaxRedirects:     1,
		// ts is a local httptest server on loopback; opt in to
		// fapihttp's SSRF pre-check allowing it, same as a real
		// deployment pointing at a loopback issuer would.
		AllowLoopbackHTTP: true,
	})
	if err != nil {
		t.Fatalf("fapihttp.NewFetcher: %v", err)
	}

	src, err := NewClientKeySource(fetcher, []ClientKeySpec{{ClientID: "client-1", JWKSURI: ts.URL + "/jwks"}}, WithCacheTTL(time.Minute))
	if err != nil {
		t.Fatalf("NewClientKeySource: %v", err)
	}

	for i := 0; i < 2; i++ {
		if _, err := src.ResolveVerificationKeys(context.Background(), keys.ClientKeyRequest{
			ClientID: "client-1", Algorithm: fapi.ES256, KeyID: "kid-1",
		}); err != nil {
			t.Fatalf("ResolveVerificationKeys[%d]: %v", i, err)
		}
	}
	if fetches != 1 {
		t.Fatalf("fetches = %d, want 1 (second resolve should be served from cache)", fetches)
	}
}

// TestClientKeySourceRefetchesOnUnknownKeyIDEvenWhenCacheFresh covers
// current's stale-key handling: a client that has rotated keys since the
// last fetch isn't stuck with a cached set that lacks the newly
// requested kid until the TTL expires — it is refetched at once, and a
// further unknown kid forces another refetch only once the minimum
// refresh interval has passed.
func TestClientKeySourceRefetchesOnUnknownKeyIDEvenWhenCacheFresh(t *testing.T) {
	priv1, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	priv2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	var fetches int
	var mu sync.Mutex
	rotated := false
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		fetches++
		w.Header().Set("Content-Type", "application/json")
		if rotated {
			fmt.Fprintf(w, `{"keys":[%s]}`, p256JWKJSON(t, &priv2.PublicKey, "kid-2", "ES256"))
		} else {
			fmt.Fprintf(w, `{"keys":[%s]}`, p256JWKJSON(t, &priv1.PublicKey, "kid-1", "ES256"))
		}
	}))
	defer ts.Close()

	fetcher, err := fapihttp.NewFetcher(ts.Client(), fapihttp.FetcherConfig{
		MaxResponseBytes: 1 << 16,
		RequestTimeout:   5 * time.Second,
		MaxRedirects:     1,
		// ts is a local httptest server on loopback; opt in to
		// fapihttp's SSRF pre-check allowing it, same as a real
		// deployment pointing at a loopback issuer would.
		AllowLoopbackHTTP: true,
	})
	if err != nil {
		t.Fatalf("fapihttp.NewFetcher: %v", err)
	}

	src, err := NewClientKeySource(fetcher, []ClientKeySpec{{ClientID: "client-1", JWKSURI: ts.URL + "/jwks"}},
		WithCacheTTL(time.Minute), WithMinRefreshInterval(10*time.Second))
	if err != nil {
		t.Fatalf("NewClientKeySource: %v", err)
	}
	now := time.Now()
	src.now = func() time.Time { return now }

	if _, err := src.ResolveVerificationKeys(context.Background(), keys.ClientKeyRequest{
		ClientID: "client-1", Algorithm: fapi.ES256, KeyID: "kid-1",
	}); err != nil {
		t.Fatalf("ResolveVerificationKeys(kid-1): %v", err)
	}

	mu.Lock()
	rotated = true
	mu.Unlock()
	resolve := func(kid string) keys.VerificationKeySet {
		t.Helper()
		set, err := src.ResolveVerificationKeys(context.Background(), keys.ClientKeyRequest{
			ClientID: "client-1", Algorithm: fapi.ES256, KeyID: kid,
		})
		if err != nil {
			t.Fatalf("ResolveVerificationKeys(%s): %v", kid, err)
		}
		return set
	}

	// The rotated-in kid forces a refetch at once, well within the TTL.
	now = now.Add(time.Second)
	if set := resolve("kid-2"); len(set.Keys) != 1 || set.Keys[0].KeyID != "kid-2" || fetches != 2 {
		t.Fatalf("rotated kid: keys = %+v, fetches = %d; want kid-2 and 2 (rotation should force a refetch)", set.Keys, fetches)
	}

	// Another unknown kid within the minimum refresh interval of that
	// forced refetch doesn't force another.
	now = now.Add(5 * time.Second)
	if set := resolve("kid-3"); len(set.Keys) != 0 || fetches != 2 {
		t.Fatalf("within the minimum refresh interval: keys = %+v, fetches = %d; want none and 2", set.Keys, fetches)
	}

	now = now.Add(6 * time.Second)
	if set := resolve("kid-3"); len(set.Keys) != 0 || fetches != 3 {
		t.Fatalf("after the interval: keys = %+v, fetches = %d; want none and 3 (an unknown kid forces a refetch once the interval has passed)", set.Keys, fetches)
	}
}

func TestClientKeySourceRejectsUnknownClient(t *testing.T) {
	src, err := NewClientKeySource(nil, nil)
	if err != nil {
		t.Fatalf("NewClientKeySource: %v", err)
	}
	if _, err := src.ResolveVerificationKeys(context.Background(), keys.ClientKeyRequest{ClientID: "client-1", Algorithm: fapi.ES256}); err == nil {
		t.Fatal("ResolveVerificationKeys(unknown client) = nil error, want error")
	}
}

func TestNewClientKeySourceRejectsUnusableSpecs(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	jwks := []byte(fmt.Sprintf(`{"keys":[%s]}`, p256JWKJSON(t, &priv.PublicKey, "kid-1", "ES256")))
	fetcher, err := fapihttp.NewFetcher(http.DefaultClient, fapihttp.FetcherConfig{MaxResponseBytes: 1 << 16, RequestTimeout: time.Second, MaxRedirects: 1})
	if err != nil {
		t.Fatalf("fapihttp.NewFetcher: %v", err)
	}

	for name, tc := range map[string]struct {
		fetcher *fapihttp.Fetcher
		specs   []ClientKeySpec
		opts    []Option
		want    string // the start of the error
	}{
		// Previously accepted, then a nil-pointer panic on first use.
		"jwks_uri without a fetcher": {nil, []ClientKeySpec{{ClientID: "c", JWKSURI: "https://rp.example/jwks"}}, nil, `ephemeral: NewClientKeySource: specs[0].JWKSURI is set, for client "c", but fetcher is nil`},
		"relative jwks_uri":          {fetcher, []ClientKeySpec{{ClientID: "c", JWKSURI: "/jwks"}}, nil, `ephemeral: NewClientKeySource: specs[0].JWKSURI "/jwks" is not an absolute URL`},
		"unparseable jwks_uri":       {fetcher, []ClientKeySpec{{ClientID: "c", JWKSURI: "https://rp.example/%zz"}}, nil, `ephemeral: NewClientKeySource: specs[0].JWKSURI, for client "c": `},
		"malformed inline jwks":      {nil, []ClientKeySpec{{ClientID: "c", JWKS: []byte(`{"keys":`)}}, nil, `ephemeral: NewClientKeySource: specs[0].JWKS, for client "c": `},
		"no client ID":               {nil, []ClientKeySpec{{JWKS: jwks}}, nil, "ephemeral: NewClientKeySource: specs[0].ClientID is empty"},
		"duplicate client ID":        {nil, []ClientKeySpec{{ClientID: "c", JWKS: jwks}, {ClientID: "c", JWKS: jwks}}, nil, `ephemeral: NewClientKeySource: specs[1].ClientID "c" repeats an earlier spec's`},
		"zero cache TTL":             {nil, nil, []Option{WithCacheTTL(0)}, "ephemeral: NewClientKeySource: WithCacheTTL: ttl must be positive"},
	} {
		if _, err := NewClientKeySource(tc.fetcher, tc.specs, tc.opts...); err == nil || !strings.HasPrefix(err.Error(), tc.want) {
			t.Errorf("%s: NewClientKeySource = %v, want an error starting %q", name, err, tc.want)
		}
	}

	// A nil fetcher is fine when every spec is inline, and a fetcher
	// makes a jwks_uri spec acceptable.
	if _, err := NewClientKeySource(nil, []ClientKeySpec{{ClientID: "a", JWKS: jwks}, {ClientID: "b", JWKS: jwks}}); err != nil {
		t.Errorf("inline specs with no fetcher: %v", err)
	}
	if _, err := NewClientKeySource(fetcher, []ClientKeySpec{{ClientID: "a", JWKSURI: "https://rp.example/jwks"}}); err != nil {
		t.Errorf("jwks_uri spec with a fetcher: %v", err)
	}
}

// TestClientKeySourceKeylessClient covers a client that does no JWS
// signing (e.g. mTLS client authentication): registered with neither
// jwks nor jwks_uri, it resolves to no keys, needs no fetcher, and never
// triggers a fetch — previously a fetch of an empty URL.
func TestClientKeySourceKeylessClient(t *testing.T) {
	src, err := NewClientKeySource(nil, []ClientKeySpec{{ClientID: "mtls-client"}})
	if err != nil {
		t.Fatalf("NewClientKeySource(keyless client, nil fetcher): %v", err)
	}
	set, err := src.ResolveVerificationKeys(context.Background(), keys.ClientKeyRequest{ClientID: "mtls-client", Algorithm: fapi.ES256})
	if err != nil {
		t.Fatalf("ResolveVerificationKeys(keyless client): %v", err)
	}
	if len(set.Keys) != 0 {
		t.Errorf("keyless client resolved %d keys, want none", len(set.Keys))
	}
}

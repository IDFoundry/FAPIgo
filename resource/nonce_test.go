package resource_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/dpop"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/internal/token"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/resource"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// nonceFixture mirrors newFixture, but builds its DPoP proof with an
// explicit (possibly empty) nonce claim and wires a memstore.NonceStore
// into the verifier, so nonce-challenge tests don't have to duplicate
// every other piece of a valid request. nonces may be shared across
// fixtures (pass the same store to simulate a client's next request
// after a challenge or a successful response), or left nil to get a
// fresh, empty one.
type nonceFixture struct {
	verifier    *resource.Verifier
	nonces      storage.NonceStore
	replay      *fakeReplayStore
	accessToken string
	dpopProof   string
	target      *url.URL
}

func newNonceFixture(t *testing.T, proofNonce string, nonces storage.NonceStore) nonceFixture {
	t.Helper()

	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate issuer key: %v", err)
	}
	dpopKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate dpop key: %v", err)
	}
	dpopJWK, err := jose.NewJWK(dpopKey.Public(), fapi.ES256)
	if err != nil {
		t.Fatalf("dpop jwk: %v", err)
	}
	thumbprint, err := dpopJWK.Thumbprint()
	if err != nil {
		t.Fatalf("dpop thumbprint: %v", err)
	}

	now := time.Now()
	target, err := url.Parse("https://rs.example.com/userinfo")
	if err != nil {
		t.Fatalf("parse target url: %v", err)
	}

	accessToken, _, err := token.IssueAccessToken(token.AccessTokenParams{
		Signer: issuerKey, Algorithm: fapi.ES256, KeyID: "as-kid",
		Issuer: testIssuer, Subject: "user-1", Audience: testIssuer,
		ClientID: "client-1", Scope: "openid",
		Confirmation: &token.Confirmation{JKT: thumbprint.String()},
		Now:          now, Lifetime: 5 * time.Minute,
		Random: rand.Reader,
	})
	if err != nil {
		t.Fatalf("issue access token: %v", err)
	}

	dpopProof, err := dpop.CreateProof(dpop.ProofRequest{
		Signer: dpopKey, Algorithm: fapi.ES256,
		Method: "GET", URL: target,
		AccessToken: accessToken,
		Nonce:       proofNonce,
		Now:         now,
		Random:      rand.Reader,
	})
	if err != nil {
		t.Fatalf("create dpop proof: %v", err)
	}

	issuerURL, err := fapi.ParseIssuerURL(testIssuer)
	if err != nil {
		t.Fatalf("ParseIssuerURL: %v", err)
	}
	jwtAccessTokens, err := resource.NewJWTAccessTokens(&fakeIssuerKeySource{set: keys.IssuerKeySet{Keys: []keys.IssuerKey{
		{KeyID: "as-kid", Algorithm: fapi.ES256, PublicKey: issuerKey.Public()},
	}}}, issuerURL, testIssuer, fapi.ES256, 5*time.Minute, 8)
	if err != nil {
		t.Fatalf("NewJWTAccessTokens: %v", err)
	}

	if nonces == nil {
		nonces = memstore.NewNonceStore()
	}
	cfg := validConfig(t)
	cfg.Limits.DPoPNonceLifetime = time.Minute
	replay := &fakeReplayStore{}
	v, err := resource.NewVerifier(cfg, resource.Dependencies{
		AccessTokens: jwtAccessTokens,
		Replay:       replay,
		Revocation:   &fakeRevocationChecker{},
		Clock:        fixedClock{now: now},
		Nonces:       nonces,
		Random:       rand.Reader,
	})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}

	return nonceFixture{verifier: v, nonces: nonces, replay: replay, accessToken: accessToken, dpopProof: dpopProof, target: target}
}

func (f nonceFixture) verify(t *testing.T) (resource.AuthorizationContext, error) {
	t.Helper()
	return f.verifier.Verify(context.Background(), resource.VerifyRequest{
		Method:        "GET",
		URL:           f.target,
		Authorization: "DPoP " + f.accessToken,
		DPoPProofs:    []string{f.dpopProof},
	})
}

func TestVerifyNonceDisabledByDefault(t *testing.T) {
	// The ordinary newFixture from verify_test.go never sets
	// Dependencies.Nonces — confirms nonce-challenge support changes
	// nothing for a verifier that never opted in.
	f := newFixture(t)
	authz, err := f.verifier.Verify(context.Background(), resource.VerifyRequest{
		Method:        "GET",
		URL:           f.target,
		Authorization: "DPoP " + f.accessToken,
		DPoPProofs:    []string{f.dpopProof},
	})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if authz.NextDPoPNonce != "" {
		t.Errorf("NextDPoPNonce = %q, want empty when nonces disabled", authz.NextDPoPNonce)
	}
}

// TestNoDPoPNoncesDisablesNonceChallenges covers NoDPoPNonces, by value
// or pointer, declining nonces as nil does: a proof without a nonce is
// accepted, and none is handed out.
func TestNoDPoPNoncesDisablesNonceChallenges(t *testing.T) {
	for _, nonces := range []storage.NonceStore{resource.NoDPoPNonces{}, &resource.NoDPoPNonces{}} {
		f := newNonceFixture(t, "", nonces)
		authz, err := f.verify(t)
		if err != nil || authz.NextDPoPNonce != "" {
			t.Fatalf("Verify(%T) = nonce %q, %v; want no nonce, no error", nonces, authz.NextDPoPNonce, err)
		}
		if nonce, err := f.verifier.IssueDPoPNonce(context.Background()); nonce != "" || err != nil {
			t.Errorf("IssueDPoPNonce(%T) = %q, %v; want none and no error", nonces, nonce, err)
		}
	}
}

func TestVerifyChallengesMissingNonce(t *testing.T) {
	f := newNonceFixture(t, "", nil)

	_, err := f.verify(t)
	if err == nil {
		t.Fatalf("Verify(no nonce) = nil error, want error")
	}
	rerr, ok := err.(*resource.Error)
	if !ok {
		t.Fatalf("error type = %T, want *resource.Error", err)
	}
	if rerr.Code() != resource.ErrorUseDPoPNonce {
		t.Errorf("Code() = %v, want %v", rerr.Code(), resource.ErrorUseDPoPNonce)
	}
	if rerr.NextDPoPNonce() == "" {
		t.Errorf("Nonce() is empty, want a freshly issued nonce")
	}

	rec := httptest.NewRecorder()
	rerr.WriteJSON(rec)
	if got := rec.Header().Get("DPoP-Nonce"); got != rerr.NextDPoPNonce() {
		t.Errorf("DPoP-Nonce header = %q, want %q", got, rerr.NextDPoPNonce())
	}
}

func TestVerifyChallengesUnknownNonce(t *testing.T) {
	f := newNonceFixture(t, "never-issued", nil)

	_, err := f.verify(t)
	rerr, ok := err.(*resource.Error)
	if !ok {
		t.Fatalf("error type = %T, want *resource.Error", err)
	}
	if rerr.Code() != resource.ErrorUseDPoPNonce {
		t.Errorf("Code() = %v, want %v", rerr.Code(), resource.ErrorUseDPoPNonce)
	}
}

// TestVerifyChallengesANonceItNeverIssued: a proof from the token's
// holder whose nonce is no nonce the verifier could have issued (11 KiB
// long, or holding control, non-ASCII or quoting characters) is
// challenged as one carrying an unknown nonce is: a 401 use_dpop_nonce
// carrying the current nonce, neither refused as a malformed proof nor
// a 500, with the proof's jti unrecorded.
func TestVerifyChallengesANonceItNeverIssued(t *testing.T) {
	for name, nonce := range map[string]string{
		"11 KiB":            strings.Repeat("n", 11<<10),
		"control bytes":     "\x00\x01\x1f\x7f",
		"non-ASCII":         "nonce-\u00e9\u2028\U0001F600",
		"quotes and spaces": `a "quoted" nonce\ with spaces`,
	} {
		f := newNonceFixture(t, nonce, nil)
		_, err := f.verify(t)
		var rerr *resource.Error
		if !errors.As(err, &rerr) || rerr.Code() != resource.ErrorUseDPoPNonce || rerr.HTTPStatus() != 401 || rerr.NextDPoPNonce() == "" || rerr.NextDPoPNonce() == nonce {
			t.Errorf("%s: Verify = %v, want a 401 use_dpop_nonce carrying the current nonce", name, err)
		}
		if len(f.replay.seen) != 0 {
			t.Errorf("%s: jti recorded for a proof refused by the nonce challenge", name)
		}
	}
}

// TestVerifyChallengesExpiredNonce confirms a nonce that was validly
// issued but has since passed its own ExpiresAt is rejected exactly
// like an unknown one — and is still consumed in the process (a stale
// nonce can't be retried indefinitely).
func TestVerifyChallengesExpiredNonce(t *testing.T) {
	nonces := memstore.NewNonceStore()
	if err := nonces.Issue(context.Background(), storage.NonceIssuance{
		Nonce: "stale-nonce", ExpiresAt: time.Now().Add(-time.Minute),
	}); err != nil {
		t.Fatalf("Issue: %v", err)
	}

	f := newNonceFixture(t, "stale-nonce", nonces)
	_, err := f.verify(t)
	rerr, ok := err.(*resource.Error)
	if !ok {
		t.Fatalf("error type = %T, want *resource.Error", err)
	}
	if rerr.Code() != resource.ErrorUseDPoPNonce {
		t.Errorf("Code() = %v, want %v", rerr.Code(), resource.ErrorUseDPoPNonce)
	}
}

func TestVerifyAcceptsValidNonceRepeatedly(t *testing.T) {
	first := newNonceFixture(t, "", nil)

	// First call: challenged, but the issued nonce is now valid for the
	// retry — exactly the flow ResourceClient.Do drives on the client
	// side. A real retry is a fresh request (new access token, new DPoP
	// proof/jti), sharing only the resource server's own nonce store.
	_, err := first.verify(t)
	rerr, ok := err.(*resource.Error)
	if !ok {
		t.Fatalf("error type = %T, want *resource.Error", err)
	}
	issued := rerr.NextDPoPNonce()

	retry := newNonceFixture(t, issued, first.nonces)
	authz, err := retry.verify(t)
	if err != nil {
		t.Fatalf("Verify(valid nonce): %v", err)
	}
	if authz.NextDPoPNonce == "" {
		t.Fatalf("NextDPoPNonce is empty, want the nonce to use next")
	}

	// A nonce is valid for its lifetime, not for one use (RFC 9449
	// §8.2): a third request, with its own proof and jti, presenting
	// the same nonce is accepted too.
	again := newNonceFixture(t, issued, first.nonces)
	if _, err := again.verify(t); err != nil {
		t.Fatalf("Verify(same nonce again) = %v, want accepted", err)
	}
}

// TestInsufficientScopeCarriesNextNonce: a 403 for a token that doesn't
// cover the request must still hand the client the nonce to use next,
// or its next request is challenged once the current one is replaced.
func TestInsufficientScopeCarriesNextNonce(t *testing.T) {
	first := newNonceFixture(t, "", nil)
	_, err := first.verify(t)
	rerr, ok := err.(*resource.Error)
	if !ok {
		t.Fatalf("error type = %T, want *resource.Error", err)
	}
	authz, err := newNonceFixture(t, rerr.NextDPoPNonce(), first.nonces).verify(t)
	if err != nil {
		t.Fatalf("Verify(valid nonce): %v", err)
	}

	e := resource.NewInsufficientScopeError(authz, "payments need the payments scope")
	if e.NextDPoPNonce() != authz.NextDPoPNonce || e.NextDPoPNonce() == "" {
		t.Fatalf("Nonce() = %q, want NextDPoPNonce %q", e.NextDPoPNonce(), authz.NextDPoPNonce)
	}
	rec := httptest.NewRecorder()
	e.WriteJSON(rec)
	if got := rec.Header().Get("DPoP-Nonce"); got != authz.NextDPoPNonce {
		t.Fatalf("DPoP-Nonce = %q, want %q", got, authz.NextDPoPNonce)
	}
	if rec.Code != 403 {
		t.Fatalf("status = %d, want 403", rec.Code)
	}
	invalid := resource.NewInvalidTokenError(authz, "invalid token claim")
	rec = httptest.NewRecorder()
	invalid.WriteJSON(rec)
	if got := rec.Header().Get("DPoP-Nonce"); invalid.NextDPoPNonce() != authz.NextDPoPNonce || got != authz.NextDPoPNonce {
		t.Errorf("invalid_token nonce = %q, DPoP-Nonce = %q, want %q", invalid.NextDPoPNonce(), got, authz.NextDPoPNonce)
	}
}

// TestIssueDPoPNonce: a nonce IssueDPoPNonce hands out ahead of a
// request (as an OpenID4VCI Nonce Response does) is accepted by Verify,
// for as many requests as present it; a Verifier without Dependencies.Nonces has none to give.
func TestIssueDPoPNonce(t *testing.T) {
	ctx := context.Background()
	first := newNonceFixture(t, "", nil)
	issued, err := first.verifier.IssueDPoPNonce(ctx)
	if err != nil || issued == "" {
		t.Fatalf("IssueDPoPNonce = %q, %v; want a nonce", issued, err)
	}
	if _, err := newNonceFixture(t, issued, first.nonces).verify(t); err != nil {
		t.Fatalf("Verify(issued nonce) = %v, want accepted", err)
	}
	if _, err := newNonceFixture(t, issued, first.nonces).verify(t); err != nil {
		t.Fatalf("Verify(issued nonce again) = %v, want accepted until it expires", err)
	}

	if nonce, err := newFixture(t).verifier.IssueDPoPNonce(ctx); nonce != "" || err != nil {
		t.Errorf("IssueDPoPNonce without Nonces = %q, %v; want none and no error", nonce, err)
	}
}

// TestNoDPoPNoncesStoresNothing covers NoDPoPNonces used as a store
// somewhere its constructor doesn't turn it into nil: both methods fail.
func TestNoDPoPNoncesStoresNothing(t *testing.T) {
	ctx := context.Background()
	if err := (resource.NoDPoPNonces{}).Issue(ctx, storage.NonceIssuance{Nonce: "n"}); err == nil {
		t.Error("Issue = nil, want an error")
	}
	if _, err := (resource.NoDPoPNonces{}).Lookup(ctx, storage.NonceLookup{Nonce: "n"}); err == nil {
		t.Error("Lookup = nil error, want one")
	}
}

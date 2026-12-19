package resource_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/dpop"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/internal/mtls"
	"go.idfoundry.dev/fapigo/internal/token"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/resource"
)

// popFixture holds both sender-constraining credentials a client could
// present, a DPoP key and a TLS client certificate, and a verifier
// trusting issuerKey's JWT access tokens over a replay store the test
// can inspect.
type popFixture struct {
	issuerKey *ecdsa.PrivateKey
	dpopKey   *ecdsa.PrivateKey
	jkt       string // the DPoP key's RFC 7638 thumbprint
	cert      *x509.Certificate
	x5t       string // the certificate's RFC 8705 thumbprint
	target    *url.URL
	now       time.Time
	replay    *fakeReplayStore
	verifier  *resource.Verifier
}

func newPoPFixture(t *testing.T) popFixture {
	t.Helper()
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dpopKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dpopJWK, err := jose.NewJWK(dpopKey.Public(), fapi.ES256)
	if err != nil {
		t.Fatalf("NewJWK: %v", err)
	}
	jkt, err := dpopJWK.Thumbprint()
	if err != nil {
		t.Fatalf("Thumbprint: %v", err)
	}
	cert := selfSignedTestClientCert(t, "client-1")
	target, err := url.Parse("https://rs.example.com/accounts")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	accessTokens, err := resource.NewJWTAccessTokens(&fakeIssuerKeySource{set: keys.IssuerKeySet{Keys: []keys.IssuerKey{
		{KeyID: "as-kid", Algorithm: fapi.ES256, PublicKey: issuerKey.Public()},
	}}}, testIssuerURL, testIssuer, fapi.ES256, 5*time.Minute, 8)
	if err != nil {
		t.Fatalf("NewJWTAccessTokens: %v", err)
	}
	replay := &fakeReplayStore{}
	v, err := resource.NewVerifier(validConfig(t), resource.Dependencies{
		AccessTokens: accessTokens, Replay: replay, Revocation: &fakeRevocationChecker{}, Clock: fixedClock{now: now},
	})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	return popFixture{
		issuerKey: issuerKey, dpopKey: dpopKey, jkt: jkt.String(), cert: cert, x5t: mtls.Thumbprint(cert),
		target: target, now: now, replay: replay, verifier: v,
	}
}

// token is an RFC 9068 access token from the issuer f's verifier
// trusts, valid for five minutes, whose "cnf" claim is cnf as written:
// a claims set the issuer could sign, but FAPIgo's never would.
func (f popFixture) token(t *testing.T, cnf string) string {
	t.Helper()
	payload := fmt.Sprintf(`{"iss":%q,"sub":"user-1","aud":%q,"client_id":"client-1","exp":%d,"iat":%d,"jti":"jti-1","scope":"read","cnf":%s}`,
		testIssuer, testIssuer, f.now.Add(5*time.Minute).Unix(), f.now.Unix(), cnf)
	tok, err := jose.Sign(f.issuerKey, jose.Header{Algorithm: fapi.ES256, Type: "at+jwt", KeyID: "as-kid"}, []byte(payload))
	if err != nil {
		t.Fatalf("jose.Sign: %v", err)
	}
	return tok
}

// proof is a DPoP proof signed with f's DPoP key for a GET of f.target,
// bound to accessToken: one Verify accepts for a token bound to that key.
func (f popFixture) proof(t *testing.T, accessToken string) string {
	t.Helper()
	proof, err := dpop.CreateProof(dpop.ProofRequest{
		Signer: f.dpopKey, Algorithm: fapi.ES256, Method: "GET", URL: f.target,
		AccessToken: accessToken, Now: f.now, Random: rand.Reader,
	})
	if err != nil {
		t.Fatalf("CreateProof: %v", err)
	}
	return proof
}

// both presents accessToken under scheme with both of f's credentials:
// its DPoP proof for the token and its client certificate.
func (f popFixture) both(t *testing.T, scheme, accessToken string) (resource.AuthorizationContext, error) {
	t.Helper()
	return f.verifier.Verify(context.Background(), resource.VerifyRequest{
		Method: "GET", URL: f.target, Authorization: scheme + " " + accessToken,
		DPoPProofs: []string{f.proof(t, accessToken)}, PeerCertificate: f.cert,
	})
}

// wantRefused checks err is a 401 invalid_token with description and a
// cause cause (by errors.Is, or else by its text), and that the
// refusal recorded no proof's jti.
func (f popFixture) wantRefused(t *testing.T, err error, description string, cause any) {
	t.Helper()
	var rerr *resource.Error
	if !errors.As(err, &rerr) || rerr.Code() != resource.ErrorInvalidToken || rerr.HTTPStatus() != 401 || rerr.PublicDescription() != description {
		t.Fatalf("Verify = %v, want a 401 invalid_token, %q", err, description)
	}
	switch c := cause.(type) {
	case error:
		if !errors.Is(err, c) {
			t.Errorf("Verify = %v, want it caused by %v", err, c)
		}
	case string:
		if !strings.Contains(err.Error(), c) {
			t.Errorf("Verify = %v, want its cause to say %q", err, c)
		}
	}
	if len(f.replay.seen) != 0 {
		t.Errorf("replay records = %d, want none for a refused request", len(f.replay.seen))
	}
}

// TestVerifyRefusesAJWTAccessTokenWithAnAmbiguousConfirmation: a JWT
// access token whose cnf names both a DPoP key and a certificate, or
// either beside any other member (RFC 7800's kid or jku, say), binds
// the token no single way. It is refused as malformed, whichever
// credential it is presented with and however well that credential
// matches the member naming it, rather than read as bound by the
// credential the request presents, and no proof's jti is recorded. The
// same claims with a cnf naming that credential alone are accepted.
func TestVerifyRefusesAJWTAccessTokenWithAnAmbiguousConfirmation(t *testing.T) {
	f := newPoPFixture(t)
	for _, c := range []struct {
		name, scheme string
		cnf          func(f popFixture) string
	}{
		{"jkt and x5t#S256, as DPoP", "DPoP", func(f popFixture) string { return fmt.Sprintf(`{"jkt":%q,"x5t#S256":%q}`, f.jkt, f.x5t) }},
		{"jkt and x5t#S256, as Bearer", "Bearer", func(f popFixture) string { return fmt.Sprintf(`{"jkt":%q,"x5t#S256":%q}`, f.jkt, f.x5t) }},
		{"x5t#S256 and jkt, as DPoP", "DPoP", func(f popFixture) string { return fmt.Sprintf(`{"x5t#S256":%q,"jkt":%q}`, f.x5t, f.jkt) }},
		{"jkt and jku", "DPoP", func(f popFixture) string { return fmt.Sprintf(`{"jkt":%q,"jku":"https://rs.example.com/jwks"}`, f.jkt) }},
		{"jkt and kid", "DPoP", func(f popFixture) string { return fmt.Sprintf(`{"jkt":%q,"kid":"dpop-key"}`, f.jkt) }},
		{"x5t#S256 and kid", "Bearer", func(f popFixture) string { return fmt.Sprintf(`{"x5t#S256":%q,"kid":"client-cert"}`, f.x5t) }},
		{"x5t#S256 and x5t", "Bearer", func(f popFixture) string { return fmt.Sprintf(`{"x5t#S256":%q,"x5t":"c2hhLTE"}`, f.x5t) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newPoPFixture(t)
			_, err := f.both(t, c.scheme, f.token(t, c.cnf(f)))
			f.wantRefused(t, err, "access token is malformed", token.ErrMalformedClaims)
		})
	}

	for scheme, cnf := range map[string]string{
		"DPoP":   fmt.Sprintf(`{"jkt":%q}`, f.jkt),
		"Bearer": fmt.Sprintf(`{"x5t#S256":%q}`, f.x5t),
	} {
		if _, err := f.both(t, scheme, f.token(t, cnf)); err != nil {
			t.Errorf("Verify(%s, cnf %s) = %v, want it accepted", scheme, cnf, err)
		}
	}
}

// TestVerifyWithBothCredentialsFollowsTheScheme: a request carrying a
// valid DPoP proof and a client certificate together is held to the
// credential its Authorization scheme names (VerifyRequest.DPoPProofs
// and PeerCertificate are each relevant to one scheme only), and the
// token must be bound that way (RFC 9449 §7.2, RFC 8705 §3):
//
//   - a DPoP-bound token sent as Bearer is refused, though its proof
//     would verify, and the proof's jti isn't recorded;
//   - a certificate-bound token sent as DPoP is refused, though the
//     certificate matches, and the proof's jti isn't recorded;
//   - a DPoP-bound token sent as DPoP is accepted, the certificate
//     beside it ignored;
//   - a certificate-bound token sent as Bearer is accepted, the DPoP
//     proof beside it neither verified nor recorded, and no nonce is
//     handed out.
func TestVerifyWithBothCredentialsFollowsTheScheme(t *testing.T) {
	mechanism := "not bound via the presented credential's mechanism"

	t.Run("DPoP-bound token as Bearer", func(t *testing.T) {
		f := newPoPFixture(t)
		_, err := f.both(t, "Bearer", f.token(t, fmt.Sprintf(`{"jkt":%q}`, f.jkt)))
		f.wantRefused(t, err, "access token is invalid", mechanism)
	})
	t.Run("certificate-bound token as DPoP", func(t *testing.T) {
		f := newPoPFixture(t)
		_, err := f.both(t, "DPoP", f.token(t, fmt.Sprintf(`{"x5t#S256":%q}`, f.x5t)))
		f.wantRefused(t, err, "access token is invalid", mechanism)
	})
	t.Run("DPoP-bound token as DPoP", func(t *testing.T) {
		f := newPoPFixture(t)
		authz, err := f.both(t, "DPoP", f.token(t, fmt.Sprintf(`{"jkt":%q}`, f.jkt)))
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if authz.ClientID != "client-1" || len(f.replay.seen) != 1 {
			t.Errorf("ClientID %q, %d replay records; want client-1 and the proof's jti recorded once", authz.ClientID, len(f.replay.seen))
		}
	})
	t.Run("certificate-bound token as Bearer", func(t *testing.T) {
		f := newPoPFixture(t)
		authz, err := f.both(t, "Bearer", f.token(t, fmt.Sprintf(`{"x5t#S256":%q}`, f.x5t)))
		if err != nil {
			t.Fatalf("Verify: %v", err)
		}
		if authz.ClientID != "client-1" || authz.NextDPoPNonce != "" || len(f.replay.seen) != 0 {
			t.Errorf("ClientID %q, NextDPoPNonce %q, %d replay records; want client-1, no nonce and the proof ignored", authz.ClientID, authz.NextDPoPNonce, len(f.replay.seen))
		}
	})
}

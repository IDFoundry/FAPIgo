package serverresource_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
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
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/serverresource"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// userInfoURL is the protected endpoint the tests in this file call.
var userInfoURL = &url.URL{Scheme: "https", Host: "as.example.com", Path: "/userinfo"}

// credentials are both sender-constraining credentials a client could
// present at once: a DPoP key and a TLS client certificate, with their
// thumbprints as the server binds tokens to them.
type credentials struct {
	dpopKey *ecdsa.PrivateKey
	jkt     string
	cert    *x509.Certificate
	x5t     string
}

func newCredentials(t *testing.T) credentials {
	t.Helper()
	dpopKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	jwk, err := jose.NewJWK(dpopKey.Public(), fapi.ES256)
	if err != nil {
		t.Fatalf("NewJWK: %v", err)
	}
	jkt, err := jwk.Thumbprint()
	if err != nil {
		t.Fatalf("Thumbprint: %v", err)
	}
	cert := clientCertificate(t)
	x5t := sha256.Sum256(cert.Raw)
	return credentials{dpopKey: dpopKey, jkt: jkt.String(), cert: cert, x5t: base64.RawURLEncoding.EncodeToString(x5t[:])}
}

// presentBoth is a request to userInfoURL presenting accessToken under
// scheme with both of c's credentials: a DPoP proof for the token, and
// the client certificate.
func (c credentials) presentBoth(t *testing.T, scheme, accessToken string, now time.Time) resource.VerifyRequest {
	t.Helper()
	proof, err := dpop.CreateProof(dpop.ProofRequest{
		Signer: c.dpopKey, Algorithm: fapi.ES256, Method: "GET", URL: userInfoURL,
		AccessToken: accessToken, Now: now, Random: rand.Reader,
	})
	if err != nil {
		t.Fatalf("CreateProof: %v", err)
	}
	return resource.VerifyRequest{
		Method: "GET", URL: userInfoURL, Authorization: scheme + " " + accessToken,
		DPoPProofs: []string{proof}, PeerCertificate: c.cert,
	}
}

// wantInvalidToken checks err is a 401 invalid_token with description,
// whose cause says cause.
func wantInvalidToken(t *testing.T, err error, description, cause string) {
	t.Helper()
	var rerr *resource.Error
	if !errors.As(err, &rerr) || rerr.Code() != resource.ErrorInvalidToken || rerr.HTTPStatus() != 401 || rerr.PublicDescription() != description {
		t.Fatalf("Verify = %v, want a 401 invalid_token, %q", err, description)
	}
	if !strings.Contains(err.Error(), cause) {
		t.Errorf("Verify = %v, want its cause to say %q", err, cause)
	}
}

// TestVerifierWithBothCredentialsFollowsTheScheme: at the protected
// endpoints, a token the server issued bound one way, presented with a
// valid DPoP proof and a client certificate together, is held to the
// credential its Authorization scheme names, in either access-token
// format: refused when the token is bound the other way (RFC 9449 §7.2,
// RFC 8705 §3), accepted when it is bound that way, the other
// credential ignored.
func TestVerifierWithBothCredentialsFollowsTheScheme(t *testing.T) {
	const mechanism = "not bound via the presented credential's mechanism"
	now := time.Now()
	ctx := context.Background()
	for name, accessTokens := range map[string]server.AccessTokenIssuer{
		"jwt":    jwtAccessTokens(t),
		"opaque": server.OpaqueAccessTokens{Store: memstore.NewAccessTokenStore()},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := serverConfig(t)
			verifier, err := serverresource.NewVerifier(cfg, serverDependencies(t, accessTokens, now), withURLs(t, serverresource.Options{}))
			if err != nil {
				t.Fatalf("NewVerifier: %v", err)
			}
			c := newCredentials(t)
			issue := func(thumbprint string, constrain storage.SenderConstrain) string {
				t.Helper()
				tok, _, err := accessTokens.IssueAccessToken(ctx, server.AccessTokenParams{
					ClientID: "client", Subject: "alice", Scope: []string{"openid"},
					Thumbprint: thumbprint, SenderConstrain: constrain,
					Issuer: cfg.Issuer.String(), Audience: cfg.Issuer.String(),
					Now: now, Lifetime: cfg.Limits.AccessTokenLifetime, Random: rand.Reader,
				})
				if err != nil {
					t.Fatalf("IssueAccessToken: %v", err)
				}
				return tok
			}
			dpopBound := issue(c.jkt, storage.SenderConstrainDPoP)
			certBound := issue(c.x5t, storage.SenderConstrainMTLS)

			_, err = verifier.Verify(ctx, c.presentBoth(t, "Bearer", dpopBound, now))
			wantInvalidToken(t, err, "access token is invalid", mechanism)
			_, err = verifier.Verify(ctx, c.presentBoth(t, "DPoP", certBound, now))
			wantInvalidToken(t, err, "access token is invalid", mechanism)

			if _, err := verifier.Verify(ctx, c.presentBoth(t, "DPoP", dpopBound, now)); err != nil {
				t.Errorf("Verify(DPoP-bound token as DPoP, certificate beside it) = %v, want it accepted", err)
			}
			if _, err := verifier.Verify(ctx, c.presentBoth(t, "Bearer", certBound, now)); err != nil {
				t.Errorf("Verify(certificate-bound token as Bearer, DPoP proof beside it) = %v, want it accepted", err)
			}
		})
	}
}

// TestVerifierRefusesAnAmbiguousConfirmation: a JWT access token signed
// with the server's own access-token key, whose cnf names both a DPoP
// key and a certificate, or either beside another member, is refused at
// the protected endpoints as malformed, whichever credential it is
// presented with. The server never issues one; a token is bound one way
// only.
func TestVerifierRefusesAnAmbiguousConfirmation(t *testing.T) {
	now := time.Now()
	ctx := context.Background()
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	km, err := keys.NewKeyManagerFromSigners([]keys.SignerSpec{{
		Purpose: keys.AccessTokenSigning, Algorithm: fapi.ES256, Signer: keys.HoldSigner(issuerKey), KeyID: "as-kid",
	}})
	if err != nil {
		t.Fatalf("NewKeyManagerFromSigners: %v", err)
	}
	accessTokens, err := server.NewJWTAccessTokens(km, fapi.ES256)
	if err != nil {
		t.Fatalf("NewJWTAccessTokens: %v", err)
	}
	cfg := serverConfig(t)
	verifier, err := serverresource.NewVerifier(cfg, serverDependencies(t, accessTokens, now), withURLs(t, serverresource.Options{}))
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	c := newCredentials(t)
	signed := func(cnf string) string {
		t.Helper()
		payload := fmt.Sprintf(`{"iss":%q,"sub":"alice","aud":%q,"client_id":"client","exp":%d,"iat":%d,"jti":"jti-1","scope":"openid","cnf":%s}`,
			cfg.Issuer.String(), cfg.Issuer.String(), now.Add(time.Minute).Unix(), now.Unix(), cnf)
		tok, err := jose.Sign(issuerKey, jose.Header{Algorithm: fapi.ES256, Type: "at+jwt", KeyID: "as-kid"}, []byte(payload))
		if err != nil {
			t.Fatalf("jose.Sign: %v", err)
		}
		return tok
	}

	for name, cnf := range map[string]string{
		"jkt and x5t#S256": fmt.Sprintf(`{"jkt":%q,"x5t#S256":%q}`, c.jkt, c.x5t),
		"jkt and kid":      fmt.Sprintf(`{"jkt":%q,"kid":"dpop-key"}`, c.jkt),
		"x5t#S256 and kid": fmt.Sprintf(`{"x5t#S256":%q,"kid":"client-cert"}`, c.x5t),
	} {
		for _, scheme := range []string{"DPoP", "Bearer"} {
			_, err := verifier.Verify(ctx, c.presentBoth(t, scheme, signed(cnf), now))
			var rerr *resource.Error
			if !errors.As(err, &rerr) || rerr.Code() != resource.ErrorInvalidToken || rerr.HTTPStatus() != 401 || rerr.PublicDescription() != "access token is malformed" || !errors.Is(err, token.ErrMalformedClaims) {
				t.Errorf("%s, as %s: Verify = %v, want a 401 invalid_token, %q, caused by token.ErrMalformedClaims", name, scheme, err, "access token is malformed")
			}
		}
	}

	if _, err := verifier.Verify(ctx, c.presentBoth(t, "DPoP", signed(fmt.Sprintf(`{"jkt":%q}`, c.jkt)), now)); err != nil {
		t.Errorf("Verify(the same token with cnf naming its DPoP key alone) = %v, want it accepted", err)
	}
}

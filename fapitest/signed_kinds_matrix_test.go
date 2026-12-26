package fapitest_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/json"
	"maps"
	"net/url"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/clientassertion"
	"go.idfoundry.dev/fapigo/internal/clientattestation"
	"go.idfoundry.dev/fapigo/internal/dpop"
	"go.idfoundry.dev/fapigo/internal/federation"
	"go.idfoundry.dev/fapigo/internal/jarm"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/internal/requestobject"
	"go.idfoundry.dev/fapigo/internal/token"
)

// The party every JWT of the matrix is from, for and about, and the other
// values they and their verifiers agree on. A real deployment has several
// parties, each with its own key; here one party with one key plays them
// all, so nothing but the kind of a JWT can get it refused.
const (
	matrixParty     = "https://party.example"
	matrixNonce     = "matrix-nonce"
	matrixTrustMark = "https://party.example/mark"
)

// kindMatrix is one party's key, and the time its JWTs are made and
// checked at.
type kindMatrix struct {
	key     *ecdsa.PrivateKey
	now     time.Time
	jwks    json.RawMessage
	target  *url.URL
	keyJWK  json.RawMessage
	markJWT string
}

// signedKind is one kind of JWT FAPIgo signs or verifies: how one is made
// and how one is verified, with the parameters its real caller uses.
type signedKind struct {
	create func(m kindMatrix) (string, error)
	verify func(m kindMatrix, jwt string) error
}

// noReplays accepts every jti: a replay isn't what the matrix tests.
type noReplays struct{}

func (noReplays) UseOnce(context.Context, string, time.Time) error { return nil }

// noKeyedReplays is noReplays for the checks that also take a key.
type noKeyedReplays struct{}

func (noKeyedReplays) UseOnce(context.Context, jose.Thumbprint, string, time.Time) error { return nil }

// sign is a JWT of a kind that has no package here to create it.
func (m kindMatrix) sign(typ string, claims map[string]any) (string, error) {
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	return jose.Sign(m.key, jose.Header{Algorithm: fapi.ES256, Type: typ, KeyID: "k"}, payload)
}

func requestObjectPolicy(m kindMatrix, signedForCIBA bool) requestobject.VerifyPolicy {
	return requestobject.VerifyPolicy{
		ExpectedClientID: matrixParty, ExpectedAudience: matrixParty, Algorithm: fapi.ES256, Now: m.now,
		MaxLifetime: time.Hour, MaxClockSkew: time.Minute, Replay: noReplays{},
		RequireNotBefore: signedForCIBA, RequireJTI: signedForCIBA, RequireIssuedAt: signedForCIBA,
	}
}

func verifyRequestObject(m kindMatrix, jwt string, policy requestobject.VerifyPolicy) error {
	object, err := requestobject.Parse(jwt)
	if err != nil {
		return err
	}
	_, err = object.Verify(context.Background(), &m.key.PublicKey, policy)
	return err
}

func createRequestObject(m kindMatrix, params map[string]json.RawMessage) (string, error) {
	return requestobject.Create(requestobject.CreateParams{
		Signer: m.key, Algorithm: fapi.ES256, KeyID: "k", ClientID: matrixParty, Audience: matrixParty,
		Now: m.now, Lifetime: time.Minute, Parameters: params,
	})
}

func signedKinds() map[string]signedKind {
	kinds := oauthKinds()
	maps.Copy(kinds, federationKinds())
	return kinds
}

func oauthKinds() map[string]signedKind {
	return map[string]signedKind{
		"client assertion": {
			create: func(m kindMatrix) (string, error) {
				return clientassertion.CreateAssertion(clientassertion.AssertionRequest{
					Signer: m.key, Algorithm: fapi.ES256, KeyID: "k", ClientID: matrixParty, Audience: matrixParty, Now: m.now, Lifetime: time.Minute, Random: rand.Reader,
				})
			},
			verify: func(m kindMatrix, jwt string) error {
				assertion, err := clientassertion.Parse(jwt)
				if err != nil {
					return err
				}
				_, err = assertion.Verify(context.Background(), &m.key.PublicKey, clientassertion.VerifyPolicy{
					ExpectedClientID: matrixParty, ExpectedAudiences: []string{matrixParty}, Algorithm: fapi.ES256, Now: m.now,
					MaxLifetime: time.Hour, MaxClockSkew: time.Minute, Replay: noReplays{},
				})
				return err
			},
		},
		"request object": {
			create: func(m kindMatrix) (string, error) {
				return createRequestObject(m, map[string]json.RawMessage{"client_id": json.RawMessage(`"` + matrixParty + `"`), "response_type": json.RawMessage(`"code"`)})
			},
			verify: func(m kindMatrix, jwt string) error {
				return verifyRequestObject(m, jwt, requestObjectPolicy(m, false))
			},
		},
		"CIBA request": {
			create: func(m kindMatrix) (string, error) {
				return createRequestObject(m, map[string]json.RawMessage{"scope": json.RawMessage(`"openid"`), "login_hint": json.RawMessage(`"user-1"`)})
			},
			verify: func(m kindMatrix, jwt string) error {
				return verifyRequestObject(m, jwt, requestObjectPolicy(m, true))
			},
		},
		"DPoP proof": {
			create: func(m kindMatrix) (string, error) {
				return dpop.CreateProof(dpop.ProofRequest{Signer: m.key, Algorithm: fapi.ES256, Method: "POST", URL: m.target, Now: m.now, Random: rand.Reader})
			},
			verify: func(m kindMatrix, jwt string) error {
				_, err := dpop.Verify(context.Background(), dpop.VerifyRequest{
					Proof: jwt, Algorithms: []fapi.SignatureAlgorithm{fapi.ES256}, Method: "POST", URL: m.target,
					Now: m.now, MaxProofAge: time.Minute, MaxClockSkew: time.Minute, Replay: noKeyedReplays{},
				})
				return err
			},
		},
		"client attestation": {
			create: func(m kindMatrix) (string, error) {
				return m.sign(clientattestation.TypHeader, map[string]any{
					"iss": matrixParty, "sub": matrixParty, "cnf": map[string]any{"jwk": m.keyJWK}, "iat": m.now.Unix(), "exp": m.now.Add(time.Minute).Unix(),
				})
			},
			verify: func(m kindMatrix, jwt string) error {
				attestation, err := clientattestation.Parse(jwt)
				if err != nil {
					return err
				}
				_, err = attestation.Verify(&m.key.PublicKey, clientattestation.VerifyPolicy{
					ExpectedIssuer: matrixParty, ExpectedSubject: matrixParty, Algorithm: fapi.ES256, Now: m.now, MaxLifetime: time.Hour, MaxClockSkew: time.Minute,
				})
				return err
			},
		},
		"attestation PoP": {
			create: func(m kindMatrix) (string, error) {
				return clientattestation.CreatePoP(clientattestation.PoPCreateRequest{Signer: m.key, Algorithm: fapi.ES256, ClientID: matrixParty, Audience: matrixParty, Now: m.now, Random: rand.Reader})
			},
			verify: func(m kindMatrix, jwt string) error {
				pop, err := clientattestation.ParsePoP(jwt)
				if err != nil {
					return err
				}
				_, err = pop.Verify(context.Background(), m.keyJWK, clientattestation.PoPVerifyPolicy{
					ClientID: matrixParty, ExpectedAudience: matrixParty, Now: m.now, MaxAge: time.Minute, MaxClockSkew: time.Minute, Replay: noKeyedReplays{},
				})
				return err
			},
		},
		"access token": {
			create: func(m kindMatrix) (string, error) {
				jwt, _, err := token.IssueAccessToken(token.AccessTokenParams{
					Signer: m.key, Algorithm: fapi.ES256, KeyID: "k", Issuer: matrixParty, Subject: matrixParty, Audience: matrixParty, ClientID: matrixParty, Scope: "openid",
					Confirmation: &token.Confirmation{JKT: "jkt"}, Now: m.now, Lifetime: time.Minute, Random: rand.Reader,
				})
				return jwt, err
			},
			verify: func(m kindMatrix, jwt string) error {
				parsed, err := token.ParseAccessToken(jwt)
				if err != nil {
					return err
				}
				_, err = parsed.Validate(&m.key.PublicKey, token.AccessTokenValidatePolicy{
					ExpectedIssuer: matrixParty, ExpectedAudience: matrixParty, Algorithm: fapi.ES256, Now: m.now, MaxLifetime: time.Hour, MaxClockSkew: time.Minute,
				})
				return err
			},
		},
		"ID token": {
			create: func(m kindMatrix) (string, error) {
				return token.IssueIDToken(token.IDTokenParams{
					Signer: m.key, Algorithm: fapi.ES256, KeyID: "k", Issuer: matrixParty, Subject: matrixParty, Audience: matrixParty, Nonce: matrixNonce, Now: m.now, Lifetime: time.Minute,
				})
			},
			verify: func(m kindMatrix, jwt string) error {
				parsed, err := token.ParseIDToken(jwt)
				if err != nil {
					return err
				}
				_, err = parsed.Validate(&m.key.PublicKey, token.IDTokenValidatePolicy{
					ExpectedIssuer: matrixParty, ExpectedAudience: matrixParty, Algorithm: fapi.ES256, ExpectedNonce: matrixNonce, Now: m.now, MaxLifetime: time.Hour, MaxClockSkew: time.Minute,
				})
				return err
			},
		},
		"JARM response": {
			create: func(m kindMatrix) (string, error) {
				return jarm.Create(jarm.CreateParams{
					Signer: m.key, Algorithm: fapi.ES256, KeyID: "k", Issuer: matrixParty, Audience: matrixParty, Now: m.now, Lifetime: time.Minute,
					Parameters: map[string]json.RawMessage{"code": json.RawMessage(`"c"`), "state": json.RawMessage(`"s"`)},
				})
			},
			verify: func(m kindMatrix, jwt string) error {
				response, err := jarm.Parse(jwt)
				if err != nil {
					return err
				}
				_, err = response.Verify(&m.key.PublicKey, jarm.VerifyPolicy{ExpectedIssuer: matrixParty, ExpectedAudience: matrixParty, Algorithm: fapi.ES256, Now: m.now, MaxLifetime: time.Hour, MaxClockSkew: time.Minute})
				return err
			},
		},
		// Verified by package client itself, which asks for these claims
		// alone; server.SignUserInfoResponse adds no time and no jti.
		"UserInfo response": {
			create: func(m kindMatrix) (string, error) {
				return m.sign("", map[string]any{"iss": matrixParty, "aud": matrixParty, "sub": matrixParty, "email": "user@party.example"})
			},
		},
	}
}

func federationKinds() map[string]signedKind {
	return map[string]signedKind{
		"entity statement": {
			create: func(m kindMatrix) (string, error) {
				return federation.Create(federation.CreateParams{Signer: m.key, Algorithm: fapi.ES256, KeyID: "k", Issuer: matrixParty, Subject: matrixParty, Now: m.now, Lifetime: time.Minute, JWKS: m.jwks})
			},
			verify: func(m kindMatrix, jwt string) error {
				statement, err := federation.Parse(jwt)
				if err != nil {
					return err
				}
				_, err = statement.Verify(&m.key.PublicKey, federation.VerifyPolicy{ExpectedIssuer: matrixParty, ExpectedSubject: matrixParty, Algorithm: fapi.ES256, Now: m.now, MaxLifetime: time.Hour, MaxClockSkew: time.Minute})
				return err
			},
		},
		"trust mark": {
			create: func(m kindMatrix) (string, error) { return m.markJWT, nil },
			verify: func(m kindMatrix, jwt string) error {
				mark, err := federation.ParseTrustMark(jwt)
				if err != nil {
					return err
				}
				_, err = mark.Verify(&m.key.PublicKey, federation.TrustMarkVerifyPolicy{ExpectedSubject: matrixParty, ExpectedTrustMarkType: matrixTrustMark, Algorithm: fapi.ES256, Now: m.now, MaxClockSkew: time.Minute})
				return err
			},
		},
		"trust mark delegation": {
			create: func(m kindMatrix) (string, error) {
				return federation.CreateTrustMarkDelegation(federation.CreateTrustMarkDelegationParams{Signer: m.key, Algorithm: fapi.ES256, KeyID: "k", Issuer: matrixParty, Subject: matrixParty, TrustMarkType: matrixTrustMark, Now: m.now, Lifetime: time.Minute})
			},
			verify: func(m kindMatrix, jwt string) error {
				delegation, err := federation.ParseTrustMarkDelegation(jwt)
				if err != nil {
					return err
				}
				_, err = delegation.Verify(&m.key.PublicKey, federation.TrustMarkDelegationVerifyPolicy{ExpectedIssuer: matrixParty, ExpectedSubject: matrixParty, ExpectedTrustMarkType: matrixTrustMark, Algorithm: fapi.ES256, Now: m.now, MaxClockSkew: time.Minute})
				return err
			},
		},
		"trust mark status response": {
			create: func(m kindMatrix) (string, error) {
				return federation.CreateTrustMarkStatusResponse(federation.CreateTrustMarkStatusResponseParams{Signer: m.key, Algorithm: fapi.ES256, KeyID: "k", Issuer: matrixParty, TrustMark: m.markJWT, Status: federation.TrustMarkStatusActive, Now: m.now})
			},
			verify: func(m kindMatrix, jwt string) error {
				response, err := federation.ParseTrustMarkStatusResponse(jwt)
				if err != nil {
					return err
				}
				_, err = response.Verify(&m.key.PublicKey, federation.TrustMarkStatusResponseVerifyPolicy{ExpectedIssuer: matrixParty, ExpectedTrustMark: m.markJWT, Algorithm: fapi.ES256, Now: m.now, MaxClockSkew: time.Minute, MaxAge: time.Hour})
				return err
			},
		},
		"resolve response": {
			create: func(m kindMatrix) (string, error) {
				return federation.CreateResolveResponse(federation.CreateResolveResponseParams{
					Signer: m.key, Algorithm: fapi.ES256, KeyID: "k", Issuer: matrixParty, Subject: matrixParty, Now: m.now, Lifetime: time.Minute,
					Metadata: map[string]json.RawMessage{"federation_entity": json.RawMessage(`{}`)}, TrustChain: []string{"statement"},
				})
			},
			verify: func(m kindMatrix, jwt string) error {
				response, err := federation.ParseResolveResponse(jwt)
				if err != nil {
					return err
				}
				_, err = response.Verify(&m.key.PublicKey, federation.ResolveResponseVerifyPolicy{ExpectedIssuer: matrixParty, ExpectedSubject: matrixParty, Algorithm: fapi.ES256, Now: m.now, MaxClockSkew: time.Minute})
				return err
			},
		},
		"historical keys response": {
			create: func(m kindMatrix) (string, error) {
				return federation.CreateHistoricalKeysResponse(federation.CreateHistoricalKeysResponseParams{
					Signer: m.key, Algorithm: fapi.ES256, KeyID: "k", Issuer: matrixParty, Now: m.now,
					Keys: []federation.HistoricalKeyParams{{KeyID: "old", Algorithm: fapi.ES256, PublicKey: &m.key.PublicKey, IssuedAt: m.now.Add(-2 * time.Hour), ExpiresAt: m.now.Add(-time.Hour)}},
				})
			},
			verify: func(m kindMatrix, jwt string) error {
				response, err := federation.ParseHistoricalKeysResponse(jwt)
				if err != nil {
					return err
				}
				_, err = response.Verify(&m.key.PublicKey, federation.HistoricalKeysVerifyPolicy{ExpectedIssuer: matrixParty, Algorithm: fapi.ES256, Now: m.now, MaxClockSkew: time.Minute})
				return err
			},
		},
	}
}

func newKindMatrix(t *testing.T) kindMatrix {
	t.Helper()
	m := kindMatrix{key: ecdsaKey(t), now: time.Now()}
	target, err := url.Parse(matrixParty + "/token")
	if err != nil {
		t.Fatal(err)
	}
	jwk, err := jose.NewJWK(&m.key.PublicKey, fapi.ES256)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jwk.WithKeyID("k").MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	m.target, m.keyJWK, m.jwks = target, raw, json.RawMessage(`{"keys":[`+string(raw)+`]}`)
	m.markJWT, err = federation.CreateTrustMark(federation.CreateTrustMarkParams{Signer: m.key, Algorithm: fapi.ES256, KeyID: "k", Issuer: matrixParty, Subject: matrixParty, TrustMarkType: matrixTrustMark, Now: m.now, Lifetime: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// sameToTheVerifier are the pairs of kinds a verifier can't tell apart by
// the JWT alone, and why that lets nobody pass one off as the other. A
// new pair is a finding: don't add it here without such a reason.
var sameToTheVerifier = map[[2]string]string{
	{"CIBA request", "request object"}: "RFC 9101 defines one kind of JWT for both. The client that signed it must authenticate to use either, and PAR then refuses it for want of response_type and redirect_uri",
	{"request object", "CIBA request"}: "as above; the backchannel authentication endpoint refuses it for want of a hint",
	{"JARM response", "request object"}: "neither has to carry a typ (JARM defines none, RFC 9101 only recommends one). Its iss is the authorization server's, not the client's as here, " +
		"and it holds none of the parameters a request needs",
}

// TestEverySignedKindAtEveryVerifier: a JWT of each kind passes its own
// verifier and no other kind's, although every one names the same party
// as issuer, subject, audience and client, and is signed with the same
// key: RFC 8725 §3.11 and §3.12's cross-JWT confusion, between every pair
// at once. The pairs in sameToTheVerifier are the only exceptions.
func TestEverySignedKindAtEveryVerifier(t *testing.T) {
	m := newKindMatrix(t)
	kinds := signedKinds()
	for made, kind := range kinds {
		jwt, err := kind.create(m)
		if err != nil {
			t.Fatalf("create a %s: %v", made, err)
		}
		for at, other := range kinds {
			if other.verify != nil {
				checkKindAtVerifier(t, made, at, other.verify(m, jwt))
			}
		}
	}
}

// checkKindAtVerifier fails t unless err, what the verifier of kind at
// answered for a JWT made as kind made, is nil exactly when the two are
// one kind, or a pair in sameToTheVerifier.
func checkKindAtVerifier(t *testing.T, made, at string, err error) {
	t.Helper()
	_, same := sameToTheVerifier[[2]string{made, at}]
	switch {
	case made == at && err != nil:
		t.Errorf("a %s is refused by its own verifier: %v", made, err)
	case made != at && err == nil && !same:
		t.Errorf("a %s is accepted as a %s", made, at)
	case same && err != nil:
		t.Errorf("a %s is no longer accepted as a %s (%v): remove the pair from sameToTheVerifier", made, at, err)
	}
}

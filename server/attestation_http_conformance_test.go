package server_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"go.idfoundry.dev/fapigo/server"
)

// attestationWire is a wallet authenticating to h's server by Client
// Attestation over HTTP, as a client built on another implementation
// would: its attestations, PoPs and DPoP proofs are built by
// externalJWS, in draft-ietf-oauth-attestation-based-client-auth-12's
// shape (no iss in either JWT).
type attestationWire struct {
	t           *testing.T
	h           harness
	ts          *httptest.Server
	attesterKey *ecdsa.PrivateKey
	instanceKey *ecdsa.PrivateKey
}

// newAttestationWire serves a fresh revocation harness — testClientID
// registered for attestation-based client authentication, with the
// client_credentials and pre-authorized code grants and the revocation
// endpoint — over HTTP, for one instance of the wallet.
func newAttestationWire(t *testing.T) attestationWire {
	t.Helper()
	attesterKey := generateKey(t)
	h := newRevocationHarness(t, attesterKey)
	return attestationWire{t: t, h: h, ts: serveOverHTTP(t, h.server), attesterKey: attesterKey, instanceKey: generateKey(t)}
}

// jwtEdit changes a JWT's header and claims before it's signed.
type jwtEdit func(header, claims map[string]any)

// setClaim sets claim name to v; a nil v removes it.
func setClaim(name string, v any) jwtEdit {
	return func(_, claims map[string]any) {
		if v == nil {
			delete(claims, name)
			return
		}
		claims[name] = v
	}
}

// setHeader sets header parameter name to v.
func setHeader(name string, v any) jwtEdit {
	return func(header, _ map[string]any) { header[name] = v }
}

// attestation is a Client Attestation for testClientID and w's instance
// key, valid for an hour from now, signed by signer, with edits applied.
func (w attestationWire) attestation(signer crypto.Signer, edits ...jwtEdit) string {
	w.t.Helper()
	header := map[string]any{"alg": "ES256", "typ": "oauth-client-attestation+jwt"}
	claims := map[string]any{
		"sub": testClientID.String(), "iat": w.h.now.Unix(), "exp": w.h.now.Add(time.Hour).Unix(),
		"cnf": map[string]any{"jwk": externalJWK(w.t, w.instanceKey.Public())},
	}
	for _, edit := range edits {
		edit(header, claims)
	}
	return externalJWS(w.t, signer, header, claims)
}

// pop is a Client Attestation PoP for the issuer, issued now, signed by
// signer, with edits applied.
func (w attestationWire) pop(signer crypto.Signer, edits ...jwtEdit) string {
	w.t.Helper()
	header := map[string]any{"alg": "ES256", "typ": "oauth-client-attestation-pop+jwt"}
	claims := map[string]any{"aud": testIssuer, "jti": rand.Text(), "iat": w.h.now.Unix()}
	for _, edit := range edits {
		edit(header, claims)
	}
	return externalJWS(w.t, signer, header, claims)
}

// valid is a fresh attestation and PoP that authenticate w's instance.
func (w attestationWire) valid() (attestations, pops []string) {
	return []string{w.attestation(w.attesterKey)}, []string{w.pop(w.instanceKey)}
}

// attestationEndpoint is an endpoint a client authenticates at by
// Client Attestation, with the request it sends there.
type attestationEndpoint struct {
	name, path string
	form       url.Values
	// dpop: the request carries a DPoP proof for the token endpoint.
	dpop bool
	// accepted checks the endpoint's answer to an authenticated request.
	accepted func(*testing.T, wireResponse)
}

func attestationEndpoints() []attestationEndpoint {
	return []attestationEndpoint{
		{
			name: "token endpoint, client_credentials", path: "/token", dpop: true,
			form:     url.Values{"grant_type": {"client_credentials"}, "scope": {"accounts"}, "client_id": {testClientID.String()}},
			accepted: func(t *testing.T, r wireResponse) { r.requireTokens(t) },
		},
		{
			name: "token endpoint, pre-authorized_code through AuthenticateAttestedClient", path: "/token", dpop: true,
			form:     url.Values{"grant_type": {preAuthorizedCodeGrant}, "pre-authorized_code": {"offer-code"}, "client_id": {testClientID.String()}},
			accepted: func(t *testing.T, r wireResponse) { r.requireTokens(t) },
		},
		{
			name: "PAR", path: "/par",
			form: url.Values{
				"client_id": {testClientID.String()}, "response_type": {"code"}, "redirect_uri": {testRedirectURI},
				"scope": {"accounts"}, "code_challenge": {testCodeChallenge}, "code_challenge_method": {"S256"}, "state": {"opaque-state"},
			},
			accepted: func(t *testing.T, r wireResponse) {
				t.Helper()
				if r.status != http.StatusCreated {
					t.Fatalf("status = %d, want 201; body %s", r.status, r.body)
				}
				r.requireNoStoreJSON(t)
			},
		},
		{
			name: "revocation", path: "/revoke",
			form:     url.Values{"token": {"no-such-token"}, "client_id": {testClientID.String()}},
			accepted: func(t *testing.T, r wireResponse) { r.requireEmpty200(t) },
		},
	}
}

// send posts ep's request with the given attestation and PoP header
// values, every one of each, and form's values in place of ep's.
func (w attestationWire) send(ep attestationEndpoint, attestations, pops []string, form url.Values) wireResponse {
	w.t.Helper()
	values := url.Values{}
	for name, v := range ep.form {
		values[name] = v
	}
	for name, v := range form {
		values[name] = v
	}
	header := http.Header{}
	for _, a := range attestations {
		header.Add("OAuth-Client-Attestation", a)
	}
	for _, p := range pops {
		header.Add("OAuth-Client-Attestation-PoP", p)
	}
	if ep.dpop {
		header.Add("DPoP", externalDPoPProof(w.t, generateKey(w.t), "ES256", http.MethodPost, testTokenEndpoint, w.h.now.Unix(), nil))
	}
	return postWireForm(w.t, w.ts, ep.path, values, header)
}

// requireNoAttestationChallenge checks a refusal carries no challenge:
// this server issues no attestation Challenges (draft-12 §6 makes them
// optional), and sends WWW-Authenticate only to a client that tried the
// Authorization header (server.Error.Challenge), which these don't.
func requireNoAttestationChallenge(t *testing.T, r wireResponse) {
	t.Helper()
	for _, name := range []string{"OAuth-Client-Attestation-Challenge", "WWW-Authenticate"} {
		if got := r.header.Values(name); len(got) != 0 {
			t.Errorf("%s = %q, want none", name, got)
		}
	}
}

// TestAttestationRefusalsOverHTTP is a conformance-style negative suite
// for attestation-based client authentication
// (draft-ietf-oauth-attestation-based-client-auth-12), sent over HTTP
// to every endpoint that authenticates a client by Client Attestation:
// the token endpoint for one of this server's grants and for a grant the
// embedder serves through AuthenticateAttestedClient, PAR and
// revocation. A request breaking any of §7.1's checks of the Client
// Attestation (rules 1-7, and its typ, §4) or §7.2's of the PoP (rules
// 1-4, 6 and 7, and its typ, §5.1; rule 8, replay, is
// TestAttestationPoPReplayRefusedOverHTTP's) is refused with 401
// invalid_client; an expired attestation whose signature verifies is
// answered 400 use_fresh_attestation (§7.4), and one from an untrusted
// attester invalid_client; one combined with a client assertion is 400
// invalid_request (RFC 6749 §2.3). Each refusal is JSON, marked
// no-store, and carries no challenge header.
func TestAttestationRefusalsOverHTTP(t *testing.T) {
	type headers func(w attestationWire) (attestations, pops []string)
	attestationOnly := func(edits ...jwtEdit) headers {
		return func(w attestationWire) ([]string, []string) {
			return []string{w.attestation(w.attesterKey, edits...)}, []string{w.pop(w.instanceKey)}
		}
	}
	popOnly := func(edits ...jwtEdit) headers {
		return func(w attestationWire) ([]string, []string) {
			return []string{w.attestation(w.attesterKey)}, []string{w.pop(w.instanceKey, edits...)}
		}
	}
	now := func(w attestationWire, d time.Duration) int64 { return w.h.now.Add(d).Unix() }
	for _, tc := range []struct {
		name    string
		headers headers
		form    url.Values
		status  int
		code    server.ErrorCode
	}{
		// §7.1 rule 1 and §7.2 rule 1: exactly one of each header.
		{"no attestation, a PoP", func(w attestationWire) ([]string, []string) {
			return nil, []string{w.pop(w.instanceKey)}
		}, nil, 401, server.ErrorInvalidClient},
		{"an attestation, no PoP", func(w attestationWire) ([]string, []string) {
			return []string{w.attestation(w.attesterKey)}, nil
		}, nil, 401, server.ErrorInvalidClient},
		{"two attestations", func(w attestationWire) ([]string, []string) {
			a := w.attestation(w.attesterKey)
			return []string{a, a}, []string{w.pop(w.instanceKey)}
		}, nil, 401, server.ErrorInvalidClient},
		{"two PoPs", func(w attestationWire) ([]string, []string) {
			return []string{w.attestation(w.attesterKey)}, []string{w.pop(w.instanceKey), w.pop(w.instanceKey)}
		}, nil, 401, server.ErrorInvalidClient},

		// The Client Attestation (§4, §7.1).
		{"attestation typed JWT", attestationOnly(setHeader("typ", "JWT")), nil, 401, server.ErrorInvalidClient},
		{"attestation without typ", attestationOnly(func(h, _ map[string]any) { delete(h, "typ") }), nil, 401, server.ErrorInvalidClient},
		{"unsigned attestation", attestationOnly(setHeader("alg", "none")), nil, 401, server.ErrorInvalidClient},
		{"attestation labelled ES384", attestationOnly(setHeader("alg", "ES384")), nil, 401, server.ErrorInvalidClient},
		{"attestation from an untrusted attester", func(w attestationWire) ([]string, []string) {
			return []string{w.attestation(generateKey(w.t))}, []string{w.pop(w.instanceKey)}
		}, nil, 401, server.ErrorInvalidClient},
		{"attestation signed by the instance key", func(w attestationWire) ([]string, []string) {
			return []string{w.attestation(w.instanceKey)}, []string{w.pop(w.instanceKey)}
		}, nil, 401, server.ErrorInvalidClient},
		{"attestation without sub", attestationOnly(setClaim("sub", nil)), nil, 401, server.ErrorInvalidClient},
		{"attestation without exp", attestationOnly(setClaim("exp", nil)), nil, 401, server.ErrorInvalidClient},
		{"attestation without cnf", attestationOnly(setClaim("cnf", nil)), nil, 401, server.ErrorInvalidClient},
		{"attestation cnf naming another key", func(w attestationWire) ([]string, []string) {
			other := externalJWK(w.t, generateKey(w.t).Public())
			return []string{w.attestation(w.attesterKey, setClaim("cnf", map[string]any{"jwk": other}))}, []string{w.pop(w.instanceKey)}
		}, nil, 401, server.ErrorInvalidClient},
		{"attestation cnf carrying the private key", func(w attestationWire) ([]string, []string) {
			jwk := externalJWK(w.t, w.instanceKey.Public())
			d, err := w.instanceKey.Bytes()
			if err != nil {
				w.t.Fatal(err)
			}
			jwk["d"] = b64(d)
			return []string{w.attestation(w.attesterKey, setClaim("cnf", map[string]any{"jwk": jwk}))}, []string{w.pop(w.instanceKey)}
		}, nil, 401, server.ErrorInvalidClient},
		{"attestation for an unregistered client", attestationOnly(setClaim("sub", "unregistered-client")), url.Values{"client_id": {"unregistered-client"}}, 401, server.ErrorInvalidClient},
		{"attestation iss naming another attester", attestationOnly(setClaim("iss", "https://other-attester.example")), nil, 401, server.ErrorInvalidClient},
		{"client_id naming another client", func(w attestationWire) ([]string, []string) { return w.valid() }, url.Values{"client_id": {"another-client"}}, 401, server.ErrorInvalidClient},
		{"attestation issued in the future", func(w attestationWire) ([]string, []string) {
			return []string{w.attestation(w.attesterKey, setClaim("iat", now(w, time.Minute)))}, []string{w.pop(w.instanceKey)}
		}, nil, 401, server.ErrorInvalidClient},
		{"attestation outliving MaxClientAttestationLifetime", func(w attestationWire) ([]string, []string) {
			return []string{w.attestation(w.attesterKey, setClaim("exp", now(w, 2*time.Hour)))}, []string{w.pop(w.instanceKey)}
		}, nil, 401, server.ErrorInvalidClient},
		{"expired attestation", func(w attestationWire) ([]string, []string) {
			return []string{w.attestation(w.attesterKey, setClaim("iat", now(w, -2*time.Hour)), setClaim("exp", now(w, -time.Hour)))}, []string{w.pop(w.instanceKey)}
		}, nil, 400, server.ErrorUseFreshAttestation},
		{"expired attestation from an untrusted attester", func(w attestationWire) ([]string, []string) {
			return []string{w.attestation(generateKey(w.t), setClaim("iat", now(w, -2*time.Hour)), setClaim("exp", now(w, -time.Hour)))}, []string{w.pop(w.instanceKey)}
		}, nil, 401, server.ErrorInvalidClient},

		// The Client Attestation PoP (§5.1, §7.2).
		{"PoP typed JWT", popOnly(setHeader("typ", "JWT")), nil, 401, server.ErrorInvalidClient},
		{"PoP typed as an attestation", popOnly(setHeader("typ", "oauth-client-attestation+jwt")), nil, 401, server.ErrorInvalidClient},
		{"unsigned PoP", popOnly(setHeader("alg", "none")), nil, 401, server.ErrorInvalidClient},
		{"PoP signed by another key", func(w attestationWire) ([]string, []string) {
			return []string{w.attestation(w.attesterKey)}, []string{w.pop(generateKey(w.t))}
		}, nil, 401, server.ErrorInvalidClient},
		{"PoP without jti", popOnly(setClaim("jti", nil)), nil, 401, server.ErrorInvalidClient},
		{"PoP without iat", popOnly(setClaim("iat", nil)), nil, 401, server.ErrorInvalidClient},
		{"PoP without aud", popOnly(setClaim("aud", nil)), nil, 401, server.ErrorInvalidClient},
		{"PoP aud the token endpoint URL", popOnly(setClaim("aud", testTokenEndpoint)), nil, 401, server.ErrorInvalidClient},
		{"PoP aud with two values", popOnly(setClaim("aud", []string{testIssuer, testTokenEndpoint})), nil, 401, server.ErrorInvalidClient},
		{"PoP iss naming another client", popOnly(setClaim("iss", "another-client")), nil, 401, server.ErrorInvalidClient},
		{"PoP older than MaxClientAttestationPoPAge", func(w attestationWire) ([]string, []string) {
			return []string{w.attestation(w.attesterKey)}, []string{w.pop(w.instanceKey, setClaim("iat", now(w, -2*time.Minute)))}
		}, nil, 401, server.ErrorInvalidClient},
		{"PoP issued in the future", func(w attestationWire) ([]string, []string) {
			return []string{w.attestation(w.attesterKey)}, []string{w.pop(w.instanceKey, setClaim("iat", now(w, time.Minute)))}
		}, nil, 401, server.ErrorInvalidClient},
		{"PoP past its exp", func(w attestationWire) ([]string, []string) {
			return []string{w.attestation(w.attesterKey)}, []string{w.pop(w.instanceKey, setClaim("exp", now(w, -time.Minute)))}
		}, nil, 401, server.ErrorInvalidClient},

		// RFC 6749 §2.3: one client authentication method per request.
		{"attestation and a client assertion", func(w attestationWire) ([]string, []string) { return w.valid() }, url.Values{
			"client_assertion":      {"eyJhbGciOiJFUzI1NiJ9.e30.c2ln"},
			"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		}, 400, server.ErrorInvalidRequest},
	} {
		for _, ep := range attestationEndpoints() {
			t.Run(ep.name+"/"+tc.name, func(t *testing.T) {
				w := newAttestationWire(t)
				attestations, pops := tc.headers(w)
				res := w.send(ep, attestations, pops, tc.form)
				res.requireError(t, tc.status, tc.code)
				requireNoAttestationChallenge(t, res)
			})
		}
	}
}

// TestAttestationAcceptedOverHTTP is the suite's positive control: a
// draft-12 attestation and PoP, built by another implementation, are
// accepted at every endpoint TestAttestationRefusalsOverHTTP refuses
// them at, so each refusal there is for the one thing its case changed.
func TestAttestationAcceptedOverHTTP(t *testing.T) {
	for _, ep := range attestationEndpoints() {
		t.Run(ep.name, func(t *testing.T) {
			w := newAttestationWire(t)
			attestations, pops := w.valid()
			ep.accepted(t, w.send(ep, attestations, pops, nil))
		})
	}
}

// TestAttestationPoPReplayRefusedOverHTTP: draft-12 §7.2 rule 8 — a PoP
// already used by the same Client Instance is refused with
// invalid_client when it's sent again, with the same attestation, at the
// endpoint that accepted it.
func TestAttestationPoPReplayRefusedOverHTTP(t *testing.T) {
	for _, ep := range attestationEndpoints() {
		t.Run(ep.name, func(t *testing.T) {
			w := newAttestationWire(t)
			attestations, pops := w.valid()
			ep.accepted(t, w.send(ep, attestations, pops, nil))
			res := w.send(ep, attestations, pops, nil)
			res.requireError(t, http.StatusUnauthorized, server.ErrorInvalidClient)
			requireNoAttestationChallenge(t, res)
		})
	}
}

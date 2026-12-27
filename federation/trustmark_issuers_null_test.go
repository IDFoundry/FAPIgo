package federation_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/federation"
	intfed "go.idfoundry.dev/fapigo/internal/federation"
	"go.idfoundry.dev/fapigo/internal/jose"
)

// TestVerifyTrustMarkRefusesANullIssuerList: a Trust Anchor's
// trust_mark_issuers maps each Trust Mark type to an array of the
// entities it accredits, an empty one accrediting anyone (OpenID
// Federation 1.0 §3.1.2). A null in its place is no array, so it must
// not read as the empty one: under RequireFederationAccreditation a mark
// from an issuer the Trust Anchor never named is refused, whether the
// type's list or the whole claim is null, or the list holds a null. A
// type's null list is refused as malformed with the Trust Anchor's
// configuration, so nothing resolves through it; the other two leave
// the type unaccredited.
func TestVerifyTrustMarkRefusesANullIssuerList(t *testing.T) {
	for name, tc := range map[string]struct {
		raw          string
		wantResolved bool // false: the Trust Anchor's configuration is refused
		wantVerified bool
	}{
		"type null":        {`{"` + testTrustMarkType + `":null}`, false, false},
		"claim null":       {`null`, true, false},
		"null in the list": {`{"` + testTrustMarkType + `":[null]}`, true, false},
		"type empty":       {`{"` + testTrustMarkType + `":[]}`, true, true}, // the control: anyone may issue
	} {
		t.Run(name, func(t *testing.T) {
			resolver, subjectID, selfIssued := setupNullIssuersFederation(t, json.RawMessage(tc.raw))
			subject, err := resolver.Resolve(context.Background(), subjectID)
			if !tc.wantResolved {
				if !errors.Is(err, intfed.ErrMalformedClaims) {
					t.Fatalf("Resolve(subject) under trust_mark_issuers %s = %v, want the Trust Anchor's configuration refused as malformed", tc.raw, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Resolve(subject): %v", err)
			}
			_, err = resolver.VerifyTrustMark(context.Background(), subject, selfIssued, federation.RequireFederationAccreditation)
			checkSelfIssuedMark(t, tc.raw, err, tc.wantVerified)
		})
	}
}

// checkSelfIssuedMark fails the test unless err, VerifyTrustMark's of a
// self-issued mark under rawIssuers as the Trust Anchor's
// trust_mark_issuers, is nil when the mark is to verify and an error
// when it isn't.
func checkSelfIssuedMark(t *testing.T, rawIssuers string, err error, wantVerified bool) {
	t.Helper()
	if wantVerified && err != nil {
		t.Fatalf("VerifyTrustMark(self-issued mark, trust_mark_issuers %s): %v", rawIssuers, err)
	}
	if !wantVerified && err == nil {
		t.Fatalf("VerifyTrustMark(self-issued mark, trust_mark_issuers %s) = nil error, want it refused", rawIssuers)
	}
}

// setupNullIssuersFederation is a TA -> LE federation whose TA's
// Entity Configuration carries rawIssuers as its trust_mark_issuers, and
// whose LE declares a Trust Mark of testTrustMarkType it issued about
// itself. It returns a resolver trusting the TA, LE's Entity
// Identifier, and that mark.
func setupNullIssuersFederation(t *testing.T, rawIssuers json.RawMessage) (*federation.Resolver, string, intfed.RawTrustMark) {
	t.Helper()
	now := time.Now()
	taKey, leKey := generateKey(t), generateKey(t)
	taJWKS, leJWKS := jwksFor(t, "ta", taKey), jwksFor(t, "le", leKey)
	taMux, leMux := http.NewServeMux(), http.NewServeMux()
	taServer, leServer := httptest.NewTLSServer(taMux), httptest.NewTLSServer(leMux)
	t.Cleanup(taServer.Close)
	t.Cleanup(leServer.Close)
	taID, leID := taServer.URL, leServer.URL

	sign := func(p intfed.CreateParams) string {
		t.Helper()
		token, err := intfed.CreateUncheckedForTesting(p)
		if err != nil {
			t.Fatalf("intfed.CreateUncheckedForTesting: %v", err)
		}
		return token
	}
	selfIssued := intfed.RawTrustMark{TrustMarkType: testTrustMarkType, TrustMark: signTrustMark(t, leKey, "le", map[string]any{
		"iss": leID, "sub": leID, "trust_mark_type": testTrustMarkType, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
	})}

	// The TA's configuration, re-signed with trust_mark_issuers replaced
	// by rawIssuers, which CreateParams can't express.
	taConfig := sign(intfed.CreateParams{
		Signer: taKey, Algorithm: fapi.ES256, KeyID: "ta",
		Issuer: taID, Subject: taID, Now: now, Lifetime: time.Hour, JWKS: taJWKS,
		Metadata:         federationEntityMetadata(t, taID+"/fetch"),
		TrustMarkIssuers: map[string][]string{testTrustMarkType: {taID}},
	})
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(taConfig, ".")[1])
	if err != nil {
		t.Fatalf("decode the TA configuration's payload: %v", err)
	}
	var claims map[string]json.RawMessage
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatalf("unmarshal the TA configuration's claims: %v", err)
	}
	claims["trust_mark_issuers"] = rawIssuers
	payload, err = json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal the TA configuration's claims: %v", err)
	}
	taConfig, err = jose.Sign(taKey, jose.Header{Algorithm: fapi.ES256, Type: "entity-statement+jwt", KeyID: "ta"}, payload)
	if err != nil {
		t.Fatalf("jose.Sign: %v", err)
	}

	taMux.HandleFunc("/.well-known/openid-federation", serveStatement(taConfig))
	taMux.HandleFunc("/fetch", serveFetch(map[string]string{leID: sign(intfed.CreateParams{
		Signer: taKey, Algorithm: fapi.ES256, KeyID: "ta",
		Issuer: taID, Subject: leID, Now: now, Lifetime: time.Hour, JWKS: leJWKS,
	})}))
	leMux.HandleFunc("/.well-known/openid-federation", serveStatement(sign(intfed.CreateParams{
		Signer: leKey, Algorithm: fapi.ES256, KeyID: "le",
		Issuer: leID, Subject: leID, Now: now, Lifetime: time.Hour, JWKS: leJWKS,
		AuthorityHints: []string{taID},
		TrustMarks:     []intfed.RawTrustMark{selfIssued},
	})))

	pool := x509.NewCertPool()
	pool.AddCert(taServer.Certificate())
	pool.AddCert(leServer.Certificate())
	fetcher, err := fapihttp.NewFetcher(&http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}, fapihttp.FetcherConfig{
		MaxResponseBytes: 1 << 16, RequestTimeout: 5 * time.Second, MaxRedirects: 1, AllowLoopbackHTTP: true,
	})
	if err != nil {
		t.Fatalf("fapihttp.NewFetcher: %v", err)
	}
	resolver, err := federation.NewResolver(federation.Config{
		TrustAnchors: []federation.TrustAnchor{{EntityID: taID, JWKS: taJWKS}},
		Limits:       federation.Limits{MaxPathLength: 5, MaxAuthorityHints: 5, MaxStatementLifetime: 2 * time.Hour, MaxClockSkew: 5 * time.Second},
	}, federation.Dependencies{HTTP: fetcher, Clock: fixedClock{now: now}})
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	return resolver, leID, selfIssued
}

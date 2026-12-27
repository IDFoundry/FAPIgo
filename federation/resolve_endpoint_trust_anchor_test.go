package federation_test

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/federation"
	intfed "go.idfoundry.dev/fapigo/internal/federation"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/keys"
)

const (
	// secondTrustAnchorID is a Trust Anchor the fixture's Resolver
	// trusts besides the resolver itself. Nothing serves it: a response
	// resolved under it would have to come from the resolver.
	secondTrustAnchorID = "https://second-ta.example.org"
	// unconfiguredEntityID is no Trust Anchor the Resolver trusts.
	unconfiguredEntityID = "https://unconfigured.example.org"
)

// twoAnchorResolveFixture is one TLS server that is a Trust Anchor
// (anchorID) with a federation_fetch_endpoint, the subject it is the
// Immediate Superior of (subjectID, at /op), and a resolve endpoint
// (/resolve) answering with whichever Resolve Response a test stages,
// whatever the request's trust_anchor. Its Resolver trusts anchorID and
// secondTrustAnchorID, and the requests name anchorID as the resolver.
type twoAnchorResolveFixture struct {
	anchorID, subjectID string
	anchorKey           *ecdsa.PrivateKey
	resolver            *federation.Resolver

	// The statements trust_chain claims are built from: the subject's
	// Entity Configuration, the anchor's Subordinate Statement about the
	// subject, the anchor's Entity Configuration, an unconfigured
	// entity's Entity Configuration, and a statement about the anchor
	// issued by that unconfigured entity.
	subjectConfig, anchorAboutSubject, anchorConfig string
	unconfiguredConfig, unconfiguredAboutAnchor     string

	mu       sync.Mutex
	response string
}

func newTwoAnchorResolveFixture(t *testing.T) *twoAnchorResolveFixture {
	t.Helper()
	now := time.Now()
	anchorKey, secondKey, subjectKey, unconfiguredKey := generateKey(t), generateKey(t), generateKey(t), generateKey(t)
	anchorJWKS, subjectJWKS := jwksFor(t, "ta", anchorKey), jwksFor(t, "op", subjectKey)

	mux := http.NewServeMux()
	ts := httptest.NewTLSServer(mux)
	t.Cleanup(ts.Close)
	f := &twoAnchorResolveFixture{anchorID: ts.URL, subjectID: ts.URL + "/op", anchorKey: anchorKey}

	sign := func(p intfed.CreateParams) string {
		t.Helper()
		p.Algorithm, p.Now, p.Lifetime = fapi.ES256, now, time.Hour
		token, err := intfed.Create(p)
		if err != nil {
			t.Fatalf("intfed.Create(%s about %s): %v", p.Issuer, p.Subject, err)
		}
		return token
	}
	f.anchorConfig = sign(intfed.CreateParams{
		Signer: anchorKey, KeyID: "ta", Issuer: f.anchorID, Subject: f.anchorID, JWKS: anchorJWKS,
		Metadata: federationEntityMetadata(t, f.anchorID+"/fetch"),
	})
	f.anchorAboutSubject = sign(intfed.CreateParams{
		Signer: anchorKey, KeyID: "ta", Issuer: f.anchorID, Subject: f.subjectID, JWKS: subjectJWKS,
	})
	f.subjectConfig = sign(intfed.CreateParams{
		Signer: subjectKey, KeyID: "op", Issuer: f.subjectID, Subject: f.subjectID, JWKS: subjectJWKS,
		AuthorityHints: []string{f.anchorID},
		Metadata: map[string]json.RawMessage{
			"openid_provider": json.RawMessage(`{"issuer":"` + f.subjectID + `","token_endpoint":"` + f.subjectID + `/token"}`),
		},
	})
	f.unconfiguredConfig = sign(intfed.CreateParams{
		Signer: unconfiguredKey, KeyID: "u", Issuer: unconfiguredEntityID, Subject: unconfiguredEntityID,
		JWKS: jwksFor(t, "u", unconfiguredKey),
	})
	f.unconfiguredAboutAnchor = sign(intfed.CreateParams{
		Signer: unconfiguredKey, KeyID: "u", Issuer: unconfiguredEntityID, Subject: f.anchorID, JWKS: anchorJWKS,
	})

	mux.HandleFunc("/.well-known/openid-federation", serveStatement(f.anchorConfig))
	mux.HandleFunc("/op/.well-known/openid-federation", serveStatement(f.subjectConfig))
	mux.HandleFunc("/fetch", serveFetch(map[string]string{f.subjectID: f.anchorAboutSubject}))
	mux.HandleFunc("/resolve", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		response := f.response
		f.mu.Unlock()
		w.Header().Set("Content-Type", federation.ResolveResponseContentType)
		w.Write([]byte(response))
	})

	resolver, err := federation.NewResolver(federation.Config{
		TrustAnchors: []federation.TrustAnchor{
			{EntityID: f.anchorID, JWKS: anchorJWKS},
			{EntityID: secondTrustAnchorID, JWKS: jwksFor(t, "second", secondKey)},
		},
		Limits: federation.Limits{MaxPathLength: 5, MaxAuthorityHints: 5, MaxStatementLifetime: 2 * time.Hour, MaxClockSkew: 5 * time.Second},
	}, federation.Dependencies{HTTP: fetcherFor(t, ts), Clock: federation.SystemClock{}})
	if err != nil {
		t.Fatalf("NewResolver: %v", err)
	}
	f.resolver = resolver
	return f
}

// serve stages token as /resolve's answer.
func (f *twoAnchorResolveFixture) serve(token string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.response = token
}

// signResponse signs a Resolve Response about the subject, from the
// anchor, carrying trustChain.
func (f *twoAnchorResolveFixture) signResponse(t *testing.T, trustChain []string) string {
	t.Helper()
	token, err := intfed.CreateResolveResponse(intfed.CreateResolveResponseParams{
		Signer: f.anchorKey, Algorithm: fapi.ES256, KeyID: "ta",
		Issuer: f.anchorID, Subject: f.subjectID,
		Now: time.Now(), Lifetime: time.Hour,
		Metadata:   map[string]json.RawMessage{"openid_provider": json.RawMessage(`{"issuer":"` + f.subjectID + `"}`)},
		TrustChain: trustChain,
	})
	if err != nil {
		t.Fatalf("intfed.CreateResolveResponse: %v", err)
	}
	return token
}

// signResponseClaims signs what signResponse does, with the
// trust_chain claim's JSON given verbatim, for the shapes
// CreateResolveResponse refuses to produce.
func (f *twoAnchorResolveFixture) signResponseClaims(t *testing.T, trustChainJSON string) string {
	t.Helper()
	now := time.Now().Unix()
	payload := `{"iss":` + strconv.Quote(f.anchorID) + `,"sub":` + strconv.Quote(f.subjectID) +
		`,"iat":` + strconv.FormatInt(now, 10) + `,"exp":` + strconv.FormatInt(now+3600, 10) +
		`,"metadata":{"openid_provider":{"issuer":` + strconv.Quote(f.subjectID) + `}}` +
		`,"trust_chain":` + trustChainJSON + `}`
	token, err := jose.Sign(f.anchorKey, jose.Header{Algorithm: fapi.ES256, Type: "resolve-response+jwt", KeyID: "ta"}, []byte(payload))
	if err != nil {
		t.Fatalf("jose.Sign: %v", err)
	}
	return token
}

// resolveUnder asks the resolve endpoint about the subject under
// trustAnchor, trusting the anchor as the resolver.
func (f *twoAnchorResolveFixture) resolveUnder(trustAnchor string) (federation.ResolveResponseClaims, error) {
	return f.resolver.ResolveViaEndpoint(context.Background(), federation.ResolveRequest{
		Endpoint: f.anchorID + "/resolve", ExpectedIssuer: f.anchorID,
		Subject: f.subjectID, TrustAnchor: trustAnchor,
	})
}

// TestResolveViaEndpointReportsTheTrustAnchor: a trust_chain ending at
// the requested Trust Anchor is accepted, and ResolveResponseClaims
// names that Trust Anchor, whether the chain ends with its Entity
// Configuration or, leaving that out as OpenID Federation 1.0 §4
// allows, with its Subordinate Statement.
func TestResolveViaEndpointReportsTheTrustAnchor(t *testing.T) {
	f := newTwoAnchorResolveFixture(t)
	cases := map[string][]string{
		"ending with its Entity Configuration":                        {f.subjectConfig, f.anchorAboutSubject, f.anchorConfig},
		"ending with its Subordinate Statement about the next entity": {f.subjectConfig, f.anchorAboutSubject},
		"of the Trust Anchor's Entity Configuration alone":            {f.anchorConfig},
	}
	for name, chain := range cases {
		t.Run(name, func(t *testing.T) {
			f.serve(f.signResponse(t, chain))
			claims, err := f.resolveUnder(f.anchorID)
			if err != nil {
				t.Fatalf("ResolveViaEndpoint: %v", err)
			}
			if claims.TrustAnchor != f.anchorID {
				t.Errorf("TrustAnchor = %q, want %q", claims.TrustAnchor, f.anchorID)
			}
			if !slices.Equal(claims.TrustChain, chain) {
				t.Errorf("TrustChain has %d entries, want the %d received", len(claims.TrustChain), len(chain))
			}
		})
	}
}

// TestResolveViaEndpointAcceptsAResolveIssuerResponse: what a resolve
// endpoint built on this package answers, a real Resolve result signed
// by ResolveIssuer.Response, passes the trust_chain check.
func TestResolveViaEndpointAcceptsAResolveIssuerResponse(t *testing.T) {
	f := newTwoAnchorResolveFixture(t)
	resolved, err := f.resolver.Resolve(context.Background(), f.subjectID)
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	issuer, err := federation.NewResolveIssuer(federation.ResolveIssueConfig{EntityID: f.anchorID}, federation.ResolveIssueDependencies{
		Signer: keys.HoldSigner(f.anchorKey), Algorithm: fapi.ES256, KeyID: "ta", Clock: federation.SystemClock{},
	})
	if err != nil {
		t.Fatalf("NewResolveIssuer: %v", err)
	}
	token, err := issuer.Response(context.Background(), federation.ResolveResponseParams{Resolved: resolved, TrustAnchors: []string{secondTrustAnchorID, f.anchorID}})
	if err != nil {
		t.Fatalf("Response: %v", err)
	}
	f.serve(token)

	claims, err := f.resolveUnder(f.anchorID)
	if err != nil {
		t.Fatalf("ResolveViaEndpoint: %v", err)
	}
	if claims.TrustAnchor != resolved.TrustAnchor() {
		t.Errorf("TrustAnchor = %q, want the resolved %q", claims.TrustAnchor, resolved.TrustAnchor())
	}
	if !slices.Equal(claims.TrustChain, resolved.Tokens()) {
		t.Errorf("TrustChain has %d entries, want the %d resolved", len(claims.TrustChain), len(resolved.Tokens()))
	}
}

// TestResolveViaEndpointRefusesATrustChainEndingElsewhere: a resolver
// that ignores the request's trust_anchor, or returns a chain ending
// anywhere but at it, is refused, even when the chain ends at another
// Trust Anchor this Resolver trusts.
func TestResolveViaEndpointRefusesATrustChainEndingElsewhere(t *testing.T) {
	f := newTwoAnchorResolveFixture(t)
	cases := []struct {
		name        string
		chain       []string
		trustAnchor string
		endsAt      string
	}{
		{
			name:  "at another configured Trust Anchor",
			chain: []string{f.subjectConfig, f.anchorAboutSubject, f.anchorConfig}, trustAnchor: secondTrustAnchorID, endsAt: f.anchorID,
		},
		{
			name:  "at the other Trust Anchor's Subordinate Statement",
			chain: []string{f.subjectConfig, f.anchorAboutSubject}, trustAnchor: secondTrustAnchorID, endsAt: f.anchorID,
		},
		{
			name:  "at an unconfigured entity",
			chain: []string{f.subjectConfig, f.unconfiguredConfig}, trustAnchor: f.anchorID, endsAt: unconfiguredEntityID,
		},
		{
			// The last entry's subject is the requested Trust Anchor,
			// but another entity issued it.
			name:  "at a statement about the Trust Anchor issued by another entity",
			chain: []string{f.subjectConfig, f.unconfiguredAboutAnchor}, trustAnchor: f.anchorID, endsAt: unconfiguredEntityID,
		},
		{
			name:  "at the subject's own Entity Configuration",
			chain: []string{f.subjectConfig}, trustAnchor: f.anchorID, endsAt: f.subjectID,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f.serve(f.signResponse(t, tc.chain))
			_, err := f.resolveUnder(tc.trustAnchor)
			want := "trust_chain ends at " + strconv.Quote(tc.endsAt) + ", not the requested trust anchor " + strconv.Quote(tc.trustAnchor)
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("ResolveViaEndpoint = %v, want an error containing %q", err, want)
			}
		})
	}
}

// TestResolveViaEndpointRefusesADegenerateTrustChain: trust_chain is
// REQUIRED to hold the chain from the subject to the Trust Anchor
// (OpenID Federation 1.0 §8.3.2); an empty or null one, or one whose
// last entry isn't an Entity Statement, answers nothing about which
// Trust Anchor was used.
func TestResolveViaEndpointRefusesADegenerateTrustChain(t *testing.T) {
	f := newTwoAnchorResolveFixture(t)
	resolveResponseEntry := f.signResponse(t, []string{f.anchorConfig})
	cases := []struct {
		name  string
		token func(t *testing.T) string
		want  string
	}{
		{"empty", func(t *testing.T) string { return f.signResponseClaims(t, `[]`) }, "trust_chain is empty"},
		{"null", func(t *testing.T) string { return f.signResponseClaims(t, `null`) }, "trust_chain is empty"},
		{"a string, not an array", func(t *testing.T) string { return f.signResponseClaims(t, strconv.Quote(f.anchorConfig)) }, "malformed claims: trust_chain"},
		{"an entry that isn't a string", func(t *testing.T) string { return f.signResponseClaims(t, `[1]`) }, "malformed claims: trust_chain"},
		{"a last entry that isn't a JWT", func(t *testing.T) string {
			return f.signResponse(t, []string{f.anchorConfig, "not-a-jwt"})
		}, "trust_chain does not end with an Entity Statement"},
		{"a last entry that is another kind of JWT", func(t *testing.T) string {
			return f.signResponse(t, []string{f.subjectConfig, resolveResponseEntry})
		}, "trust_chain does not end with an Entity Statement"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f.serve(tc.token(t))
			_, err := f.resolveUnder(f.anchorID)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ResolveViaEndpoint = %v, want an error containing %q", err, tc.want)
			}
		})
	}
}

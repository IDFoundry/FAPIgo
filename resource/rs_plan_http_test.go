package resource_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"mime"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/mtls"
	"go.idfoundry.dev/fapigo/internal/token"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/resource"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// This file is a resource-server conformance plan: the checks a
// conformance suite makes of a protected resource (RFC 6750, RFC 9449
// §4.3, §7 and §9, RFC 8705 §3), against a resource.Verifier served
// over a real HTTP listener the way the package documents —
// VerifyRequestFromHTTP, Verify, WriteError — with requests built by a
// client on another implementation: DPoP proofs signed with the
// standard library alone. Each check reads the status, the challenge
// and the body on the wire.

// rsPlanTarget is the protected resource: Config.ResourceURLs'
// origin, at /accounts.
const rsPlanTarget = "https://rs.example.com/accounts"

// rsPlanAlgs is the algs parameter of the plan's DPoP challenges: the
// default DPoPProofAlgorithms, which validConfig leaves empty.
const rsPlanAlgs = `algs="ES256 PS256 EdDSA Ed25519"`

// rsPlan is a resource server under test and a client of it: an
// access token bound to the client's DPoP key, and the issuer key the
// verifier trusts.
type rsPlan struct {
	t           *testing.T
	ts          *httptest.Server
	now         time.Time
	issuerKey   *ecdsa.PrivateKey
	dpopKey     *ecdsa.PrivateKey
	accessToken string
	revocation  *fakeRevocationChecker
}

// newRSPlan serves a resource.Verifier for issuer testIssuer's JWT
// access tokens over HTTP, at /accounts, with DPoP nonces required when
// nonces is set, and issues the plan's client a DPoP-bound token.
func newRSPlan(t *testing.T, nonces bool) *rsPlan {
	t.Helper()
	p := &rsPlan{t: t, now: time.Now(), issuerKey: newP256(t), dpopKey: newP256(t), revocation: &fakeRevocationChecker{}}
	issuerURL, err := fapi.ParseIssuerURL(testIssuer)
	if err != nil {
		t.Fatal(err)
	}
	accessTokens, err := resource.NewJWTAccessTokens(&fakeIssuerKeySource{set: keys.IssuerKeySet{Keys: []keys.IssuerKey{
		{KeyID: "as-kid", Algorithm: fapi.ES256, PublicKey: p.issuerKey.Public()},
	}}}, issuerURL, testIssuer, fapi.ES256, 5*time.Minute, 8)
	if err != nil {
		t.Fatal(err)
	}
	cfg := validConfig(t)
	deps := resource.Dependencies{AccessTokens: accessTokens, Replay: memstore.NewReplayStore(), Revocation: p.revocation, Clock: fixedClock{now: p.now}}
	if nonces {
		cfg.Limits.DPoPNonceLifetime = time.Minute
		deps.Nonces = memstore.NewNonceStore()
		deps.Random = rand.Reader
	}
	verifier, err := resource.NewVerifier(cfg, deps)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	p.ts = httptest.NewUnstartedServer(rsPlanHandler(verifier))
	p.ts.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
	p.ts.StartTLS()
	t.Cleanup(p.ts.Close)
	p.accessToken = p.issue(func(params *token.AccessTokenParams) {
		params.Confirmation = &token.Confirmation{JKT: rsThumbprint(t, &p.dpopKey.PublicKey)}
	})
	return p
}

// rsPlanHandler is the protected resource: 200 with the token's
// subject when Verify accepts the request, its error otherwise.
func rsPlanHandler(verifier *resource.Verifier) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authz, err := verifier.Verify(r.Context(), resource.VerifyRequestFromHTTP(r))
		if err != nil {
			resource.WriteError(w, err)
			return
		}
		authz.SetDPoPNonce(w.Header())
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"sub": authz.InternalSubject})
	})
}

// issue is an access token from testIssuer for user-1, valid for five
// minutes from now, with edit applied to its parameters.
func (p *rsPlan) issue(edit func(*token.AccessTokenParams)) string {
	p.t.Helper()
	params := token.AccessTokenParams{
		Signer: p.issuerKey, Algorithm: fapi.ES256, KeyID: "as-kid",
		Issuer: testIssuer, Subject: "user-1", Audience: testIssuer, ClientID: "client-1", Scope: "accounts",
		Now: p.now, Lifetime: 5 * time.Minute, Random: rand.Reader,
	}
	edit(&params)
	accessToken, _, err := token.IssueAccessToken(params)
	if err != nil {
		p.t.Fatalf("IssueAccessToken: %v", err)
	}
	return accessToken
}

// proof is a DPoP proof for GET rsPlanTarget and the plan's access
// token, from the plan's DPoP key, built with the standard library
// alone, with edits applied to its header and claims (a nil claim value
// removes the claim).
func (p *rsPlan) proof(edits ...func(header, claims map[string]any)) string {
	p.t.Helper()
	header := map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": rsJWK(&p.dpopKey.PublicKey)}
	claims := map[string]any{"jti": rand.Text(), "htm": http.MethodGet, "htu": rsPlanTarget, "iat": p.now.Unix(), "ath": rsAccessTokenHash(p.accessToken)}
	for _, edit := range edits {
		edit(header, claims)
	}
	for name, v := range claims {
		if v == nil {
			delete(claims, name)
		}
	}
	return rsSign(p.t, p.dpopKey, header, claims)
}

// claim sets claim name to v in a proof; nil removes it.
func claim(name string, v any) func(header, claims map[string]any) {
	return func(_, claims map[string]any) { claims[name] = v }
}

// rsResponse is a response the plan's client received, read in full.
type rsResponse struct {
	status int
	header http.Header
	body   []byte
}

// send makes a request to the resource server at path with header.
func (p *rsPlan) send(method, path string, header http.Header, body io.Reader) rsResponse {
	p.t.Helper()
	return sendWith(p.t, p.ts.Client(), method, p.ts.URL+path, header, body)
}

func sendWith(t *testing.T, client *http.Client, method, target string, header http.Header, body io.Reader) rsResponse {
	t.Helper()
	req, err := http.NewRequest(method, target, body)
	if err != nil {
		t.Fatal(err)
	}
	for name, values := range header {
		for _, v := range values {
			req.Header.Add(name, v)
		}
	}
	res, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, target, err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return rsResponse{status: res.StatusCode, header: res.Header, body: b}
}

// dpopRequest is the headers of a DPoP request presenting accessToken
// with proofs.
func dpopRequest(accessToken string, proofs ...string) http.Header {
	return http.Header{"Authorization": {"DPoP " + accessToken}, "Dpop": proofs}
}

// requireAccepted checks r is the resource's 200 for user-1.
func (r rsResponse) requireAccepted(t *testing.T) {
	t.Helper()
	if r.status != http.StatusOK {
		t.Fatalf("status = %d, WWW-Authenticate %q, body %s; want 200", r.status, r.header.Get("WWW-Authenticate"), r.body)
	}
	var body struct{ Sub string }
	if err := json.Unmarshal(r.body, &body); err != nil || body.Sub != "user-1" {
		t.Fatalf("body %s: %v", r.body, err)
	}
}

// requireRefused checks r is status with a challenge in scheme
// carrying code (RFC 6750 §3, RFC 9449 §7.1) — a DPoP challenge naming
// the accepted algorithms — and a JSON body with the same error.
func (r rsResponse) requireRefused(t *testing.T, status int, scheme string, code resource.ErrorCode) {
	t.Helper()
	if r.status != status {
		t.Fatalf("status = %d, WWW-Authenticate %q, body %s; want %d", r.status, r.header.Get("WWW-Authenticate"), r.body, status)
	}
	challenge := r.header.Get("WWW-Authenticate")
	if !strings.HasPrefix(challenge, scheme+" ") || !strings.Contains(challenge, `error="`+string(code)+`"`) {
		t.Errorf("WWW-Authenticate = %q, want a %s challenge with error %q", challenge, scheme, code)
	}
	if scheme == "DPoP" && !strings.Contains(challenge, rsPlanAlgs) {
		t.Errorf("WWW-Authenticate = %q, want %s", challenge, rsPlanAlgs)
	}
	if mediaType, _, err := mime.ParseMediaType(r.header.Get("Content-Type")); err != nil || mediaType != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", r.header.Get("Content-Type"))
	}
	var body struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(r.body, &body); err != nil || body.Error != string(code) {
		t.Errorf("body %s, want error %q", r.body, code)
	}
}

// requireNoCredentials checks r is RFC 6750 §3.1's answer to a request
// with no credentials this server accepts: 401, a challenge for both
// schemes without error information, and no body.
func (r rsResponse) requireNoCredentials(t *testing.T) {
	t.Helper()
	if r.status != http.StatusUnauthorized {
		t.Fatalf("status = %d, body %s; want 401", r.status, r.body)
	}
	if got, want := r.header.Get("WWW-Authenticate"), "Bearer, DPoP "+rsPlanAlgs; got != want {
		t.Errorf("WWW-Authenticate = %q, want %q", got, want)
	}
	if len(r.body) != 0 {
		t.Errorf("body %q, want none", r.body)
	}
}

// TestResourceServerPlanOverHTTP runs the plan's DPoP checks: a valid
// request is accepted — with the scheme in any case (RFC 9110 §11.1),
// and with a query string its proof's htu leaves out (RFC 9449 §4.3
// check 9) — and each request breaking one rule is refused with the
// status, challenge and error the RFCs give it.
func TestResourceServerPlanOverHTTP(t *testing.T) {
	t.Run("accepted", func(t *testing.T) {
		p := newRSPlan(t, false)
		p.send(http.MethodGet, "/accounts", dpopRequest(p.accessToken, p.proof()), nil).requireAccepted(t)
		p.send(http.MethodGet, "/accounts", http.Header{"Authorization": {"dpop " + p.accessToken}, "Dpop": {p.proof()}}, nil).requireAccepted(t)
		p.send(http.MethodGet, "/accounts?page=2", dpopRequest(p.accessToken, p.proof()), nil).requireAccepted(t)
	})

	t.Run("no credentials", func(t *testing.T) {
		p := newRSPlan(t, false)
		p.send(http.MethodGet, "/accounts", nil, nil).requireNoCredentials(t)
		// RFC 6750 §2.3 and FAPI 2.0: a token is accepted only in the
		// Authorization header, never in the query or a form body.
		p.send(http.MethodGet, "/accounts?access_token="+url.QueryEscape(p.accessToken), http.Header{"Dpop": {p.proof()}}, nil).requireNoCredentials(t)
		form := url.Values{"access_token": {p.accessToken}}.Encode()
		p.send(http.MethodPost, "/accounts", http.Header{"Content-Type": {"application/x-www-form-urlencoded"}, "Dpop": {p.proof(claim("htm", http.MethodPost))}}, strings.NewReader(form)).requireNoCredentials(t)
		p.send(http.MethodGet, "/accounts", http.Header{"Authorization": {"Basic Y2xpZW50OnNlY3JldA=="}}, nil).requireNoCredentials(t)
	})

	type refusal struct {
		name   string
		header func(p *rsPlan) http.Header
		status int
		scheme string
		code   resource.ErrorCode
	}
	proofOnly := func(edits ...func(header, claims map[string]any)) func(p *rsPlan) http.Header {
		return func(p *rsPlan) http.Header { return dpopRequest(p.accessToken, p.proof(edits...)) }
	}
	withToken := func(edit func(*rsPlan, *token.AccessTokenParams)) func(p *rsPlan) http.Header {
		return func(p *rsPlan) http.Header {
			p.accessToken = p.issue(func(params *token.AccessTokenParams) {
				params.Confirmation = &token.Confirmation{JKT: rsThumbprint(p.t, &p.dpopKey.PublicKey)}
				edit(p, params)
			})
			return dpopRequest(p.accessToken, p.proof())
		}
	}
	for _, tc := range []refusal{
		// The Authorization header (RFC 6750 §2.1, RFC 9449 §7.1).
		{"DPoP-bound token as Bearer", func(p *rsPlan) http.Header {
			return http.Header{"Authorization": {"Bearer " + p.accessToken}}
		}, 401, "Bearer", resource.ErrorInvalidToken},
		{"DPoP scheme without a DPoP header", func(p *rsPlan) http.Header {
			return http.Header{"Authorization": {"DPoP " + p.accessToken}}
		}, 400, "DPoP", resource.ErrorInvalidRequest},
		{"DPoP scheme without a token", func(p *rsPlan) http.Header {
			return http.Header{"Authorization": {"DPoP "}, "Dpop": {p.proof()}}
		}, 400, "DPoP", resource.ErrorInvalidRequest},
		{"two Authorization headers", func(p *rsPlan) http.Header {
			return http.Header{"Authorization": {"DPoP " + p.accessToken, "DPoP " + p.accessToken}, "Dpop": {p.proof()}}
		}, 400, "Bearer", resource.ErrorInvalidRequest},

		// The access token.
		{"expired access token", withToken(func(p *rsPlan, params *token.AccessTokenParams) {
			params.Now = params.Now.Add(-time.Hour)
		}), 401, "DPoP", resource.ErrorInvalidToken},
		{"access token from another issuer", withToken(func(p *rsPlan, params *token.AccessTokenParams) {
			params.Issuer = "https://other-as.example.com"
		}), 401, "DPoP", resource.ErrorInvalidToken},
		{"access token for another audience", withToken(func(p *rsPlan, params *token.AccessTokenParams) {
			params.Audience = "https://other-rs.example.com"
		}), 401, "DPoP", resource.ErrorInvalidToken},
		{"access token signed by another key", withToken(func(p *rsPlan, params *token.AccessTokenParams) {
			params.Signer = newP256(p.t)
		}), 401, "DPoP", resource.ErrorInvalidToken},
		{"access token bound to another DPoP key", withToken(func(p *rsPlan, params *token.AccessTokenParams) {
			params.Confirmation = &token.Confirmation{JKT: rsThumbprint(p.t, &newP256(p.t).PublicKey)}
		}), 401, "DPoP", resource.ErrorInvalidToken},
		{"revoked access token", func(p *rsPlan) http.Header {
			jti := rsAccessTokenID(p.t, p.accessToken)
			p.revocation.revoked = map[string]bool{storage.AccessTokenRevocationKey(testIssuer, jti): true}
			return dpopRequest(p.accessToken, p.proof())
		}, 401, "DPoP", resource.ErrorInvalidToken},

		// The DPoP proof (RFC 9449 §4.3).
		{"two DPoP headers", func(p *rsPlan) http.Header {
			return dpopRequest(p.accessToken, p.proof(), p.proof())
		}, 401, "DPoP", resource.ErrorInvalidDPoPProof},
		{"proof typed JWT", proofOnly(func(h, _ map[string]any) { h["typ"] = "JWT" }), 401, "DPoP", resource.ErrorInvalidDPoPProof},
		{"unsigned proof", func(p *rsPlan) http.Header {
			header := map[string]any{"typ": "dpop+jwt", "alg": "none", "jwk": rsJWK(&p.dpopKey.PublicKey)}
			claims := map[string]any{"jti": rand.Text(), "htm": http.MethodGet, "htu": rsPlanTarget, "iat": p.now.Unix(), "ath": rsAccessTokenHash(p.accessToken)}
			return dpopRequest(p.accessToken, rsSegment(header)+"."+rsSegment(claims)+".")
		}, 401, "DPoP", resource.ErrorInvalidDPoPProof},
		{"proof labelled HS256", proofOnly(func(h, _ map[string]any) { h["alg"] = "HS256" }), 401, "DPoP", resource.ErrorInvalidDPoPProof},
		{"proof jwk carrying the private key", func(p *rsPlan) http.Header {
			return dpopRequest(p.accessToken, p.proof(func(h, _ map[string]any) {
				jwk := rsJWK(&p.dpopKey.PublicKey)
				d, err := p.dpopKey.Bytes()
				if err != nil {
					p.t.Fatal(err)
				}
				jwk["d"] = base64.RawURLEncoding.EncodeToString(d)
				h["jwk"] = jwk
			}))
		}, 401, "DPoP", resource.ErrorInvalidDPoPProof},
		{"proof signed by a key other than its jwk", func(p *rsPlan) http.Header {
			other := newP256(p.t)
			header := map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": rsJWK(&p.dpopKey.PublicKey)}
			claims := map[string]any{"jti": rand.Text(), "htm": http.MethodGet, "htu": rsPlanTarget, "iat": p.now.Unix(), "ath": rsAccessTokenHash(p.accessToken)}
			return dpopRequest(p.accessToken, rsSign(p.t, other, header, claims))
		}, 401, "DPoP", resource.ErrorInvalidDPoPProof},
		{"proof for another method", proofOnly(claim("htm", http.MethodPost)), 401, "DPoP", resource.ErrorInvalidDPoPProof},
		{"proof for another path", proofOnly(claim("htu", "https://rs.example.com/payments")), 401, "DPoP", resource.ErrorInvalidDPoPProof},
		{"proof for another origin", proofOnly(claim("htu", "https://other-rs.example.com/accounts")), 401, "DPoP", resource.ErrorInvalidDPoPProof},
		{"proof without jti", proofOnly(claim("jti", nil)), 401, "DPoP", resource.ErrorInvalidDPoPProof},
		{"proof without iat", proofOnly(claim("iat", nil)), 401, "DPoP", resource.ErrorInvalidDPoPProof},
		{"proof older than MaxDPoPProofAge", func(p *rsPlan) http.Header {
			return dpopRequest(p.accessToken, p.proof(claim("iat", p.now.Add(-2*time.Minute).Unix())))
		}, 401, "DPoP", resource.ErrorInvalidDPoPProof},
		{"proof issued in the future", func(p *rsPlan) http.Header {
			return dpopRequest(p.accessToken, p.proof(claim("iat", p.now.Add(time.Minute).Unix())))
		}, 401, "DPoP", resource.ErrorInvalidDPoPProof},
		{"proof without ath", proofOnly(claim("ath", nil)), 401, "DPoP", resource.ErrorInvalidDPoPProof},
		{"proof with another token's ath", proofOnly(claim("ath", rsAccessTokenHash("another-access-token"))), 401, "DPoP", resource.ErrorInvalidDPoPProof},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newRSPlan(t, false)
			p.send(http.MethodGet, "/accounts", tc.header(p), nil).requireRefused(t, tc.status, tc.scheme, tc.code)
		})
	}

	t.Run("replayed proof", func(t *testing.T) {
		p := newRSPlan(t, false)
		proof := p.proof()
		p.send(http.MethodGet, "/accounts", dpopRequest(p.accessToken, proof), nil).requireAccepted(t)
		p.send(http.MethodGet, "/accounts", dpopRequest(p.accessToken, proof), nil).requireRefused(t, 401, "DPoP", resource.ErrorInvalidDPoPProof)
	})
}

// TestResourceServerPlanNoncesOverHTTP runs the plan's RFC 9449 §9
// checks against a resource server requiring DPoP nonces: a proof
// without a nonce, or with one the server never issued, is answered 401
// use_dpop_nonce in a DPoP challenge with a fresh nonce in DPoP-Nonce,
// and the retry carrying that nonce is accepted.
func TestResourceServerPlanNoncesOverHTTP(t *testing.T) {
	p := newRSPlan(t, true)
	for name, proof := range map[string]string{
		"no nonce":      p.proof(),
		"unknown nonce": p.proof(claim("nonce", "never-issued")),
	} {
		t.Run(name, func(t *testing.T) {
			challenged := p.send(http.MethodGet, "/accounts", dpopRequest(p.accessToken, proof), nil)
			challenged.requireRefused(t, http.StatusUnauthorized, "DPoP", resource.ErrorUseDPoPNonce)
			nonce := challenged.header.Get("DPoP-Nonce")
			if nonce == "" {
				t.Fatal("use_dpop_nonce without a DPoP-Nonce header")
			}
			p.send(http.MethodGet, "/accounts", dpopRequest(p.accessToken, p.proof(claim("nonce", nonce))), nil).requireAccepted(t)
		})
	}
}

// TestResourceServerPlanMTLSOverHTTP runs the plan's RFC 8705 §3 checks
// over a real TLS connection: an access token bound to the client's
// certificate is accepted when presented with the Bearer scheme on a
// connection that certificate authenticated, and refused 401
// invalid_token, in a Bearer challenge, on a connection with no
// certificate or another one. Presented as DPoP, with a valid proof, it
// is refused too: it isn't bound to a DPoP key.
func TestResourceServerPlanMTLSOverHTTP(t *testing.T) {
	p := newRSPlan(t, false)
	clientCert := newClientCertificate(t)
	p.accessToken = p.issue(func(params *token.AccessTokenParams) {
		params.Confirmation = &token.Confirmation{X5TS256: mtls.Thumbprint(clientCert.Leaf)}
	})
	bearer := http.Header{"Authorization": {"Bearer " + p.accessToken}}
	connection := func(cert *tls.Certificate) *http.Client {
		c := p.ts.Client()
		transport := c.Transport.(*http.Transport).Clone()
		if cert != nil {
			transport.TLSClientConfig.Certificates = []tls.Certificate{*cert}
		}
		return &http.Client{Transport: transport}
	}
	sendWith(t, connection(&clientCert), http.MethodGet, p.ts.URL+"/accounts", bearer, nil).requireAccepted(t)
	other := newClientCertificate(t)
	for name, cert := range map[string]*tls.Certificate{"no certificate": nil, "another certificate": &other} {
		t.Run(name, func(t *testing.T) {
			sendWith(t, connection(cert), http.MethodGet, p.ts.URL+"/accounts", bearer, nil).requireRefused(t, http.StatusUnauthorized, "Bearer", resource.ErrorInvalidToken)
		})
	}
	t.Run("presented as DPoP", func(t *testing.T) {
		sendWith(t, connection(&clientCert), http.MethodGet, p.ts.URL+"/accounts", dpopRequest(p.accessToken, p.proof()), nil).requireRefused(t, http.StatusUnauthorized, "DPoP", resource.ErrorInvalidToken)
	})
}

func newP256(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// newClientCertificate is a throwaway self-signed client certificate
// with its key, for a TLS client to present.
func newClientCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key := newP256(t)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "client-1"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

// rsSegment is v as a JWS segment: its JSON, base64url-encoded.
func rsSegment(v map[string]any) string {
	b, _ := json.Marshal(v)
	return base64.RawURLEncoding.EncodeToString(b)
}

// rsSign signs header and claims as an ES256 compact JWS with the
// standard library alone (RFC 7518 §3.4: R||S, 32 bytes each).
func rsSign(t *testing.T, key *ecdsa.PrivateKey, header, claims map[string]any) string {
	t.Helper()
	input := rsSegment(header) + "." + rsSegment(claims)
	digest := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// rsJWK is pub as a public JWK (RFC 7518 §6.2.1).
func rsJWK(pub *ecdsa.PublicKey) map[string]any {
	point, _ := pub.Bytes()
	return map[string]any{
		"kty": "EC", "crv": "P-256",
		"x": base64.RawURLEncoding.EncodeToString(point[1:33]), "y": base64.RawURLEncoding.EncodeToString(point[33:]),
	}
}

// rsThumbprint is pub's RFC 7638 thumbprint, computed by the client.
func rsThumbprint(t *testing.T, pub *ecdsa.PublicKey) string {
	t.Helper()
	b, err := json.Marshal(rsJWK(pub))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// rsAccessTokenHash is RFC 9449 §4.2's ath for accessToken.
func rsAccessTokenHash(accessToken string) string {
	sum := sha256.Sum256([]byte(accessToken))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// rsAccessTokenID is a JWT access token's jti, the key a revocation
// checker is asked about.
func rsAccessTokenID(t *testing.T, accessToken string) string {
	t.Helper()
	parts := strings.Split(accessToken, ".")
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims struct {
		JTI string `json:"jti"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	return claims.JTI
}

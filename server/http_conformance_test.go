package server_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"hash"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"go.idfoundry.dev/fapigo/server"
)

// This file holds what the conformance-style tests share: a server
// served over a real HTTP listener the way an embedder wires one, a
// client side that speaks only HTTP, and a JOSE encoder built on the
// standard library alone, standing in for a client written against
// another implementation. Those tests check what a conformance suite
// checks: the status, the error and the headers on the wire.

// serveOverHTTP serves srv's token, PAR, backchannel authentication and
// revocation endpoints over a real HTTP listener, wired as the package
// documents: each request read with its *FromHTTP constructor, a
// failure written with WriteError, and a result with its own WriteJSON
// (a revocation as an empty 200). The token endpoint also serves the
// pre-authorized code grant, as an embedder serves a grant of its own
// (issuePreAuthorizedCodeTokens). The endpoints keep the public URLs
// srv is configured with (https://as.example/...): the listener stands
// where a TLS-terminating proxy forwards them, so a DPoP proof or client
// assertion names the configured URL, not the listener's.
func serveOverHTTP(t *testing.T, srv *server.Server) *httptest.Server {
	t.Helper()
	return serveOverHTTPWith(t, srv, nil)
}

// serveOverHTTPWith is serveOverHTTP, calling started, when not nil,
// with each CIBA request the backchannel authentication endpoint
// accepts, before acknowledging it: where an embedder starts the end
// user's authentication, keeping the request's Handle to complete it
// with.
func serveOverHTTPWith(t *testing.T, srv *server.Server, started func(server.BackchannelInteractionRequired)) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		req, err := server.TokenEndpointRequestFromHTTP(r)
		if err != nil {
			server.WriteError(w, err)
			return
		}
		var result server.TokenResult
		switch req.GrantType() {
		case "authorization_code":
			result, err = srv.ExchangeAuthorizationCode(r.Context(), req.AuthorizationCodeExchange())
		case "refresh_token":
			result, err = srv.RefreshAccessToken(r.Context(), req.RefreshToken())
		case "client_credentials":
			result, err = srv.RequestClientCredentialsToken(r.Context(), req.ClientCredentials())
		case server.CIBAGrantType:
			result, err = srv.ExchangeBackchannelAuthentication(r.Context(), req.BackchannelTokenExchange())
		case preAuthorizedCodeGrant:
			result, err = issuePreAuthorizedCodeTokens(r.Context(), srv, req)
		default:
			err = server.NewError(server.ErrorUnsupportedGrantType, http.StatusBadRequest, "")
		}
		if err != nil {
			server.WriteError(w, err)
			return
		}
		result.WriteJSON(w)
	})
	mux.HandleFunc("POST /par", func(w http.ResponseWriter, r *http.Request) {
		req, err := server.PushAuthorizationRequestFromHTTP(r)
		if err != nil {
			server.WriteError(w, err)
			return
		}
		result, err := srv.PushAuthorizationRequest(r.Context(), req)
		if err != nil {
			server.WriteError(w, err)
			return
		}
		result.WriteJSON(w)
	})
	mux.HandleFunc("POST /backchannel-authenticate", func(w http.ResponseWriter, r *http.Request) {
		req, err := server.BeginBackchannelAuthenticationRequestFromHTTP(r)
		if err != nil {
			server.WriteError(w, err)
			return
		}
		action, err := srv.BeginBackchannelAuthentication(r.Context(), req)
		if err != nil {
			server.WriteError(w, err)
			return
		}
		switch a := action.(type) {
		case server.BackchannelInteractionRequired:
			if started != nil {
				started(a)
			}
			a.WriteJSON(w)
		case server.BackchannelAuthenticationLocalError:
			a.Error.WriteJSON(w)
		default:
			t.Errorf("BeginBackchannelAuthentication returned %T", action)
			http.Error(w, "server_error", http.StatusInternalServerError)
		}
	})
	mux.HandleFunc("POST /revoke", func(w http.ResponseWriter, r *http.Request) {
		req, err := server.TokenRevocationRequestFromHTTP(r)
		if err == nil {
			_, err = srv.RevokeToken(r.Context(), req)
		}
		if err != nil {
			server.WriteError(w, err)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	return ts
}

// issuePreAuthorizedCodeTokens serves the pre-authorized code grant as
// an embedder does (Config.AdditionalGrantTypes): the client
// authenticated with AuthenticateAttestedClient, its DPoP proof checked
// with VerifyTokenRequestBinding, and the access token issued with
// IssueAccessToken. Which codes to redeem is the embedder's decision;
// this one redeems any, since these tests are about the client
// authentication and the binding.
func issuePreAuthorizedCodeTokens(ctx context.Context, srv *server.Server, req server.TokenEndpointRequest) (server.TokenResult, error) {
	attested, err := srv.AuthenticateAttestedClient(ctx, req.AttestedClientAuthentication())
	if err != nil {
		return server.TokenResult{}, err
	}
	binding, err := srv.VerifyTokenRequestBinding(ctx, attested.Client(), req)
	if err != nil {
		return server.TokenResult{}, err
	}
	subject, err := server.NewSubjectID("holder-1")
	if err != nil {
		return server.TokenResult{}, err
	}
	return srv.IssueAccessToken(ctx, server.IssueAccessTokenRequest{
		GrantType: preAuthorizedCodeGrant, Client: attested, Binding: binding,
		Subject: subject, Scope: []string{"accounts"},
	})
}

// wireResponse is an HTTP response as a client receives it, read in
// full.
type wireResponse struct {
	status int
	header http.Header
	body   []byte
}

// postWireForm posts form to ts's path as application/x-www-form-urlencoded,
// with every value of header added, as a client that speaks only HTTP
// sends it.
func postWireForm(t *testing.T, ts *httptest.Server, path string, form url.Values, header http.Header) wireResponse {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, ts.URL+path, strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for name, values := range header {
		for _, v := range values {
			req.Header.Add(name, v)
		}
	}
	res, err := ts.Client().Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("read %s response: %v", path, err)
	}
	return wireResponse{status: res.StatusCode, header: res.Header, body: body}
}

// requireNoStoreJSON checks the response is JSON and marked
// uncacheable, as RFC 6749 §5.1 has every token and error response be.
func (r wireResponse) requireNoStoreJSON(t *testing.T) {
	t.Helper()
	if mediaType, _, err := mime.ParseMediaType(r.header.Get("Content-Type")); err != nil || mediaType != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", r.header.Get("Content-Type"))
	}
	if got := r.header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
}

// requireError checks r is an RFC 6749 §5.2 error response with status
// and code.
func (r wireResponse) requireError(t *testing.T, status int, code server.ErrorCode) {
	t.Helper()
	if r.status != status {
		t.Fatalf("status = %d, want %d; body %s", r.status, status, r.body)
	}
	r.requireNoStoreJSON(t)
	var body struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(r.body, &body); err != nil {
		t.Fatalf("error body %q: %v", r.body, err)
	}
	if body.Error != string(code) {
		t.Fatalf("error = %q, want %q; body %s", body.Error, code, r.body)
	}
}

// requireTokens checks r is a successful RFC 6749 §5.1 token response
// and returns its members.
func (r wireResponse) requireTokens(t *testing.T) map[string]any {
	t.Helper()
	if r.status != http.StatusOK {
		t.Fatalf("status = %d, want 200; body %s", r.status, r.body)
	}
	r.requireNoStoreJSON(t)
	var body map[string]any
	if err := json.Unmarshal(r.body, &body); err != nil {
		t.Fatalf("token response %q: %v", r.body, err)
	}
	if s, _ := body["access_token"].(string); s == "" {
		t.Fatalf("token response without an access_token: %s", r.body)
	}
	return body
}

// requireEmpty200 checks r is RFC 7009 §2.2's answer: 200 with an empty
// body.
func (r wireResponse) requireEmpty200(t *testing.T) {
	t.Helper()
	if r.status != http.StatusOK || len(r.body) != 0 {
		t.Fatalf("status = %d, body %q; want 200 with an empty body", r.status, r.body)
	}
}

// b64 is base64url without padding (RFC 7515 §2).
func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// externalJWS signs claims under header as a compact JWS the way a
// client built on another JOSE implementation would, with the standard
// library alone: an ECDSA signature is RFC 7518 §3.4's fixed-width R||S,
// over the hash the key's curve calls for, and an Ed25519 one RFC 8037's.
// header's alg is sent as given, so a test can mislabel a signature;
// alg "none" sends an empty signature.
func externalJWS(t *testing.T, key crypto.Signer, header, claims map[string]any) string {
	t.Helper()
	h, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	c, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("marshal claims: %v", err)
	}
	input := b64(h) + "." + b64(c)
	if header["alg"] == "none" {
		return input + "."
	}
	var sig []byte
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		size := (k.Curve.Params().BitSize + 7) / 8
		var digest hash.Hash
		switch size {
		case 32:
			digest = sha256.New()
		case 48:
			digest = sha512.New384()
		default:
			digest = sha512.New()
		}
		digest.Write([]byte(input))
		r, s, err := ecdsa.Sign(rand.Reader, k, digest.Sum(nil))
		if err != nil {
			t.Fatalf("ecdsa.Sign: %v", err)
		}
		sig = append(r.FillBytes(make([]byte, size)), s.FillBytes(make([]byte, size))...)
	case ed25519.PrivateKey:
		sig = ed25519.Sign(k, []byte(input))
	default:
		t.Fatalf("externalJWS: unsupported key %T", key)
	}
	return input + "." + b64(sig)
}

// externalJWK is pub as an RFC 7517 public JWK, built with the standard
// library alone: an EC key's coordinates padded to the curve's width
// (RFC 7518 §6.2.1.2), an Ed25519 key as RFC 8037's OKP.
func externalJWK(t *testing.T, pub crypto.PublicKey) map[string]any {
	t.Helper()
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		point, err := k.Bytes()
		if err != nil {
			t.Fatalf("PublicKey.Bytes: %v", err)
		}
		size := (len(point) - 1) / 2
		return map[string]any{
			"kty": "EC", "crv": k.Curve.Params().Name,
			"x": b64(point[1 : 1+size]), "y": b64(point[1+size:]),
		}
	case ed25519.PublicKey:
		return map[string]any{"kty": "OKP", "crv": "Ed25519", "x": b64(k)}
	default:
		t.Fatalf("externalJWK: unsupported key %T", pub)
		return nil
	}
}

// externalThumbprint is pub's RFC 7638 JWK thumbprint, computed from
// externalJWK's required members alone: what a client expects the
// server to bind its tokens to.
func externalThumbprint(t *testing.T, pub crypto.PublicKey) string {
	t.Helper()
	jwk := externalJWK(t, pub)
	// encoding/json sorts map keys, which is RFC 7638 §3.2's
	// lexicographic order, and adds no whitespace.
	members := map[string]any{}
	for _, name := range []string{"crv", "e", "kty", "n", "x", "y"} {
		if v, ok := jwk[name]; ok {
			members[name] = v
		}
	}
	canonical, err := json.Marshal(members)
	if err != nil {
		t.Fatalf("marshal thumbprint input: %v", err)
	}
	sum := sha256.Sum256(canonical)
	return b64(sum[:])
}

// externalDPoPProof is an RFC 9449 §4.2 DPoP proof for POST to htu,
// built by externalJWS: header typ dpop+jwt, alg and the public jwk of
// key, and claims jti, htm, htu and iat, with extra's members added
// (overriding any of those; a nil value deletes it).
func externalDPoPProof(t *testing.T, key crypto.Signer, alg, method, htu string, iat int64, extra map[string]any) string {
	t.Helper()
	claims := map[string]any{"jti": rand.Text(), "htm": method, "htu": htu, "iat": iat}
	for name, v := range extra {
		if v == nil {
			delete(claims, name)
			continue
		}
		claims[name] = v
	}
	return externalJWS(t, key, map[string]any{"typ": "dpop+jwt", "alg": alg, "jwk": externalJWK(t, key.Public())}, claims)
}

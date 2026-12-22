package client_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
)

// publicSealer is a TokenSetSealer for p.
func publicSealer(t *testing.T, p *client.PublicClient, keys ...[]byte) *client.TokenSetSealer {
	t.Helper()
	s, err := client.NewPublicTokenSetSealer(p, keys)
	if err != nil {
		t.Fatalf("NewPublicTokenSetSealer: %v", err)
	}
	return s
}

// writeEveryPublicToken answers a token request with every member a
// PublicClient keeps: a scope, authorization details, a lifetime and a
// refresh token beside the access token.
func writeEveryPublicToken(tokenType string) func(w http.ResponseWriter, n int) {
	return func(w http.ResponseWriter, n int) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": fmt.Sprintf("access-%d", n), "token_type": tokenType, "expires_in": 300,
			"refresh_token": fmt.Sprintf("refresh-%d", n), "scope": "pid",
			"authorization_details": []map[string]any{{"type": "openid_credential", "credential_configuration_id": "pid"}},
		})
	}
}

// fixedPublicTokenSet is a set as a PublicClient's
// ExchangePreAuthorizedCode returns it, with every field it sets.
func fixedPublicTokenSet() client.TokenSet {
	return client.TokenSet{
		AccessToken: fapi.NewSecret("access-1"), TokenType: "DPoP", Scope: "pid",
		AuthorizationDetails: json.RawMessage(`[{"credential_configuration_id":"pid","type":"openid_credential"}]`),
		ExpiresIn:            5 * time.Minute, HasExpiresIn: true, ObtainedAt: time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC),
		RefreshToken: fapi.NewSecret("refresh-1"), HasRefreshToken: true,
		Issuer: testIssuer, Resource: []string{"https://issuer.example"},
	}
}

// restartedPublicClients is two PublicClients for as, from one
// configuration and DPoP key: a wallet's before and after a restart.
func restartedPublicClients(t *testing.T, as *publicAS) (before, after *client.PublicClient) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/token", as.handler(t))
	mux.HandleFunc("/revoke", as.handler(t))
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	cfg, deps := publicClientSetup(t, ts)
	return newPublicClientFrom(t, cfg, deps), newPublicClientFrom(t, cfg, deps)
}

func newPublicClientFrom(t *testing.T, cfg client.PublicClientConfig, deps client.PublicClientDependencies) *client.PublicClient {
	t.Helper()
	p, err := client.NewPublicClient(cfg, deps)
	if err != nil {
		t.Fatalf("NewPublicClient: %v", err)
	}
	return p
}

// TestPublicTokenSetSealerRoundTrips: a PublicClient's token sets, as
// ExchangePreAuthorizedCode returns them (DPoP-bound, or Bearer under
// BearerTokensAccepted, with no ID token), open to the same values, the
// issuer included, and show no token in the clear.
func TestPublicTokenSetSealerRoundTrips(t *testing.T) {
	at := time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)
	for _, tokenType := range []string{"DPoP", "Bearer"} {
		p := newPublicClient(t, &publicAS{respond: writeEveryPublicToken(tokenType)}, func(cfg *client.PublicClientConfig, deps *client.PublicClientDependencies) {
			cfg.BearerTokens = client.BearerTokensAccepted
			deps.Clock = stoppedClock(at)
		})
		tokens, err := p.ExchangePreAuthorizedCode(t.Context(), preAuthorizedRequest())
		if err != nil {
			t.Fatalf("%s: ExchangePreAuthorizedCode: %v", tokenType, err)
		}
		if tokens.TokenType != tokenType || tokens.Scope != "pid" || len(tokens.AuthorizationDetails) == 0 ||
			!tokens.HasExpiresIn || !tokens.ObtainedAt.Equal(at) || !tokens.HasRefreshToken || tokens.HasIDToken ||
			tokens.Issuer != testIssuer || len(tokens.Resource) != 1 {
			t.Fatalf("%s: tokens = %v, want every field a PublicClient sets", tokenType, revealed(tokens))
		}

		s := publicSealer(t, p, sealKey(1))
		sealed, err := s.Seal(tokens, "holder-1")
		if err != nil {
			t.Fatalf("%s: Seal: %v", tokenType, err)
		}
		for _, secret := range []string{"access-1", "refresh-1"} {
			if bytes.Contains(sealed, []byte(secret)) {
				t.Errorf("%s: the sealed set shows %q in the clear", tokenType, secret)
			}
		}
		opened, reseal, err := s.Open(sealed, "holder-1")
		if err != nil || reseal {
			t.Fatalf("%s: Open = reseal %v, %v", tokenType, reseal, err)
		}
		if got, want := revealed(opened), revealed(tokens); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: opened = %v\nwant %v", tokenType, got, want)
		}
	}
}

// TestPublicTokenSetSealerRestoresTokensThatRefreshAndRevoke: a set one
// PublicClient sealed opens in another built from the same
// configuration and DPoP key, as after a restart, and refreshes and
// revokes there: the restored refresh token and resource are sent, with
// a proof from the same key and no client authentication.
func TestPublicTokenSetSealerRestoresTokensThatRefreshAndRevoke(t *testing.T) {
	as := &publicAS{respond: writePublicTokens("DPoP")}
	before, after := restartedPublicClients(t, as)
	tokens, err := before.ExchangePreAuthorizedCode(t.Context(), preAuthorizedRequest())
	if err != nil {
		t.Fatalf("ExchangePreAuthorizedCode: %v", err)
	}
	sealed, err := publicSealer(t, before, sealKey(1)).Seal(tokens, "holder-1")
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	s := publicSealer(t, after, sealKey(1))
	restored, _, err := s.Open(sealed, "holder-1")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	refreshed, err := after.RefreshTokens(t.Context(), client.RefreshTokenRequest{Tokens: restored})
	if err != nil || refreshed.AccessToken.Reveal() != "access-2" {
		t.Fatalf("RefreshTokens(restored) = %v, %v", revealed(refreshed), err)
	}
	resealed, err := s.Seal(refreshed, "holder-1")
	if err != nil {
		t.Fatalf("Seal(refreshed): %v", err)
	}
	reopened, _, err := s.Open(resealed, "holder-1")
	if err != nil {
		t.Fatalf("Open(resealed): %v", err)
	}
	if err := after.RevokeToken(t.Context(), reopened); err != nil {
		t.Fatalf("RevokeToken(restored): %v", err)
	}

	if len(as.forms) != 3 {
		t.Fatalf("%d requests, want a redemption, a refresh and a revocation", len(as.forms))
	}
	for i, want := range []map[string]string{
		1: {"grant_type": "refresh_token", "refresh_token": "refresh-1", "resource": "https://issuer.example"},
		2: {"token": "refresh-2", "token_type_hint": "refresh_token"},
	} {
		for name, value := range want {
			if got := as.forms[i].Get(name); got != value {
				t.Errorf("request %d: %s = %q, want %q", i, name, got, value)
			}
		}
	}
	for i, header := range as.headers {
		if header.Get("Authorization") != "" || as.forms[i].Has("client_id") || as.forms[i].Has("client_assertion") {
			t.Errorf("request %d authenticates a client", i)
		}
	}
	if first, refresh := proofThumbprint(t, as.headers[0].Get("DPoP")), proofThumbprint(t, as.headers[1].Get("DPoP")); refresh != first {
		t.Errorf("the refresh's proof key %s isn't the redemption's %s", refresh, first)
	}
}

// TestPublicTokenSetSealerRestoresAPresentableAccessToken: a restored
// DPoP-bound access token passes a resource.Verifier, presented with
// ProtectedResource by a PublicClient built again with the key it is
// bound to.
func TestPublicTokenSetSealerRestoresAPresentableAccessToken(t *testing.T) {
	issuerKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ci := newCredentialIssuer(t, issuerKey)
	var tokenThumbprints []string
	cfg, deps := boundTokenAS(t, issuerKey, &tokenThumbprints)
	before := newPublicClientFrom(t, cfg, deps)
	tokens, err := before.ExchangePreAuthorizedCode(t.Context(), preAuthorizedRequest())
	if err != nil {
		t.Fatalf("ExchangePreAuthorizedCode: %v", err)
	}
	sealed, err := publicSealer(t, before, sealKey(1)).Seal(tokens, "holder-1")
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	after := newPublicClientFrom(t, cfg, deps)
	restored, _, err := publicSealer(t, after, sealKey(1)).Open(sealed, "holder-1")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, ci.ts.URL+"/credential", strings.NewReader(`{"credential_configuration_id":"pid"}`))
	if err != nil {
		t.Fatal(err)
	}
	res, err := after.ProtectedResource(restored).Do(t.Context(), req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	body, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK || string(body) != "credential" {
		t.Fatalf("Do = %d %q, want 200 credential", res.StatusCode, body)
	}
	for i, proof := range ci.proofs {
		if got := proofThumbprint(t, proof); len(tokenThumbprints) != 1 || got != tokenThumbprints[0] {
			t.Errorf("proof %d: key thumbprint %s, want the token request's %v", i, got, tokenThumbprints)
		}
	}
}

// TestPublicTokenSetSealerRotatesKeys: as for a Client's sealer, a set
// sealed with an old key opens while it's listed and asks to be sealed
// again, and doesn't once the key is dropped.
func TestPublicTokenSetSealerRotatesKeys(t *testing.T) {
	p := newPublicClient(t, &publicAS{respond: writePublicTokens("DPoP")}, nil)
	tokens, err := p.ExchangePreAuthorizedCode(t.Context(), preAuthorizedRequest())
	if err != nil {
		t.Fatalf("ExchangePreAuthorizedCode: %v", err)
	}
	sealed, err := publicSealer(t, p, sealKey(1)).Seal(tokens, "holder-1")
	if err != nil {
		t.Fatal(err)
	}
	rotated := publicSealer(t, p, sealKey(2), sealKey(1))
	opened, reseal, err := rotated.Open(sealed, "holder-1")
	if err != nil || !reseal {
		t.Fatalf("Open(after rotation) = reseal %v, %v; want the old key to open it and ask for a reseal", reseal, err)
	}
	resealed, err := rotated.Seal(opened, "holder-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, reseal, err := publicSealer(t, p, sealKey(2)).Open(resealed, "holder-1"); err != nil || reseal {
		t.Errorf("Open(resealed, new key alone) = reseal %v, %v", reseal, err)
	}
	if _, _, err := publicSealer(t, p, sealKey(2)).Open(sealed, "holder-1"); !errors.Is(err, client.ErrUnreadableTokenSet) {
		t.Errorf("Open(sealed with a dropped key) = %v, want ErrUnreadableTokenSet", err)
	}
}

// TestPublicTokenSetSealerRefuses: a PublicClient's sealer opens only
// its own sets for the owner they were sealed for: not another
// issuer's PublicClient's, nor a Client's of the same issuer under the
// same keys, a set sealed before PublicClients had a sealer included,
// and a Client's sealer doesn't open a PublicClient's.
func TestPublicTokenSetSealerRefuses(t *testing.T) {
	p := newPublicClient(t, &publicAS{respond: writePublicTokens("DPoP")}, nil)
	tokens, err := p.ExchangePreAuthorizedCode(t.Context(), preAuthorizedRequest())
	if err != nil {
		t.Fatalf("ExchangePreAuthorizedCode: %v", err)
	}
	s := publicSealer(t, p, sealKey(1))
	sealed, err := s.Seal(tokens, "holder-1")
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Clone(sealed)
	tampered[len(tampered)-1] ^= 1
	otherVersion := bytes.Clone(sealed)
	otherVersion[0] = 2

	other := newPublicClient(t, &publicAS{respond: writePublicTokens("DPoP")}, func(cfg *client.PublicClientConfig, _ *client.PublicClientDependencies) {
		issuer, err := fapi.ParseIssuerURL(otherIssuer)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Issuer = issuer
	})
	otherTokens, err := other.ExchangePreAuthorizedCode(t.Context(), preAuthorizedRequest())
	if err != nil {
		t.Fatalf("ExchangePreAuthorizedCode(other issuer): %v", err)
	}
	otherIssuers, err := publicSealer(t, other, sealKey(1)).Seal(otherTokens, "holder-1")
	if err != nil {
		t.Fatal(err)
	}
	confidential := sealer(t, testClientID, sealKey(1))
	clients, err := confidential.Seal(fullTokenSet(), "holder-1")
	if err != nil {
		t.Fatal(err)
	}
	sealedByV080, err := base64.StdEncoding.DecodeString(tokenSetSealedByV080)
	if err != nil {
		t.Fatal(err)
	}

	for name, tc := range map[string]struct {
		sealer *client.TokenSetSealer
		sealed []byte
		owner  string
	}{
		"another owner's":                  {s, sealed, "holder-2"},
		"another issuer's public client's": {s, otherIssuers, "holder-1"},
		"a Client's of the same issuer":    {s, clients, "holder-1"},
		"a Client's sealed by v0.80.0":     {s, sealedByV080, "user-1"},
		"tampered":                         {s, tampered, "holder-1"},
		"other version":                    {s, otherVersion, "holder-1"},
		"too short":                        {s, sealed[:4], "holder-1"},
		"empty":                            {s, nil, "holder-1"},
		"a public client's, by a Client's sealer": {confidential, sealed, "holder-1"},
	} {
		_, _, err := tc.sealer.Open(tc.sealed, tc.owner)
		var cerr *client.Error
		if !errors.Is(err, client.ErrUnreadableTokenSet) || !errors.As(err, &cerr) {
			t.Errorf("%s: Open = %v, want a *client.Error for ErrUnreadableTokenSet", name, err)
		}
	}
}

// TestPublicTokenSetSealerRefusesMisuse: NewPublicTokenSetSealer needs a
// PublicClient from NewPublicClient and keys a Client's sealer would
// take, and Seal refuses what it refuses for a Client: no owner, a set
// from another issuer or recording none, and resources RFC 8707 doesn't
// allow.
func TestPublicTokenSetSealerRefusesMisuse(t *testing.T) {
	p := newPublicClient(t, &publicAS{respond: writePublicTokens("DPoP")}, nil)
	for name, tc := range map[string]struct {
		p    *client.PublicClient
		keys [][]byte
		want string
	}{
		"nil PublicClient":  {nil, [][]byte{sealKey(1)}, "the *PublicClient is nil or wasn't made by NewPublicClient"},
		"zero PublicClient": {&client.PublicClient{}, [][]byte{sealKey(1)}, "the *PublicClient is nil or wasn't made by NewPublicClient"},
		"no keys":           {p, nil, "keys must hold at least one key"},
		"16-byte key":       {p, [][]byte{sealKey(1)[:16]}, "keys[0] is 16 bytes, want 32"},
	} {
		if _, err := client.NewPublicTokenSetSealer(tc.p, tc.keys); err == nil || err.Error() != "client: NewPublicTokenSetSealer: "+tc.want {
			t.Errorf("NewPublicTokenSetSealer(%s) = %v, want %q", name, err, tc.want)
		}
	}

	tokens, err := p.ExchangePreAuthorizedCode(t.Context(), preAuthorizedRequest())
	if err != nil {
		t.Fatalf("ExchangePreAuthorizedCode: %v", err)
	}
	s := publicSealer(t, p, sealKey(1))
	for name, tc := range map[string]struct {
		mutate func(*client.TokenSet)
		owner  string
	}{
		"no owner":             {func(*client.TokenSet) {}, ""},
		"another Issuer":       {func(t *client.TokenSet) { t.Issuer = otherIssuer }, "holder-1"},
		"no issuer":            {func(t *client.TokenSet) { t.Issuer = "" }, "holder-1"},
		"another ID token iss": {func(t *client.TokenSet) { t.HasIDToken, t.IDTokenClaims.Issuer = true, otherIssuer }, "holder-1"},
		"a repeated resource":  {func(t *client.TokenSet) { t.Resource = []string{"https://issuer.example", "https://issuer.example"} }, "holder-1"},
	} {
		set := tokens
		tc.mutate(&set)
		var cerr *client.Error
		if _, err := s.Seal(set, tc.owner); !errors.As(err, &cerr) || cerr.Code() != client.ErrorInvalidRequest {
			t.Errorf("Seal(%s) = %v, want an invalid_request *client.Error", name, err)
		}
	}
}

// publicTokenSetSealedByV098 is fixedPublicTokenSet as the first
// PublicClient sealer sealed it, with sealKey(1) for owner holder-1.
const publicTokenSetSealedByV098 = "Aa4hbC7QbsLDqjOF/AYMS36Zr0lHkmpjVjq707JGYWsIpDIp0aDQxeQIqzlGxdXD" +
	"iWyvpQ8QXkkz0Sbov31eF7vP5bJvFw1obDwfyUKY+Uh5hZ81znU6XkwdoKQzD6/E" +
	"Rq0/wyHPklvOWXdaVbuIVotZgmxZ4duxBxvqQ6QcOPnLCMBdjieR7nUeOK1mRHkZ" +
	"1vMEgl2H95zb2g6wZvq8HYLqOHHise8DzmfEBXyB1wZBo3GKXLcbHrTviYT1vymI" +
	"epuOkXE77J8/AOqj8yYDsEJ9GW4/8FW50RC/aqs/78V9Ra+AxLlnjOkDeP+aYOFE" +
	"OTfNRtUGHH/ZLW7JKqTB1Acx4TTsRx7loQnb7ncBAgjk252P0dxB4jbb+vr4Nlmd" +
	"MgwcBThPNLW4HNzDbb5DMaFojdxwdOveJWw="

// TestPublicTokenSetSealedByAnEarlierVersionOpens pins a PublicClient's
// sealed format, its additional data included: a set sealed when the
// sealer was added still opens, to the same values.
func TestPublicTokenSetSealedByAnEarlierVersionOpens(t *testing.T) {
	sealed, err := base64.StdEncoding.DecodeString(publicTokenSetSealedByV098)
	if err != nil {
		t.Fatal(err)
	}
	p := newPublicClient(t, &publicAS{respond: writePublicTokens("DPoP")}, nil)
	opened, reseal, err := publicSealer(t, p, sealKey(1)).Open(sealed, "holder-1")
	if err != nil || reseal {
		t.Fatalf("Open = reseal %v, %v", reseal, err)
	}
	if got, want := revealed(opened), revealed(fixedPublicTokenSet()); !reflect.DeepEqual(got, want) {
		t.Errorf("opened = %v\nwant %v", got, want)
	}
}

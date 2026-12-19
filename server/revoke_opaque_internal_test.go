package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/token"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// frozenClock is a Clock stopped at now.
type frozenClock struct{ now time.Time }

func (c frozenClock) Now() time.Time { return c.now }

// TestIsOwnOpaqueAccessToken: RevokeToken answers a client's own live
// opaque access token unsupported_token_type (RFC 7009 §2.2.1), which
// this server can't revoke, rather than the 200 that says it did;
// another client's, another issuer's, one recorded without an issuer, an
// unknown one, and any under JWT access tokens aren't reported.
func TestIsOwnOpaqueAccessToken(t *testing.T) {
	issuer, err := fapi.ParseIssuerURL("https://as.example.com")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	clock := frozenClock{now: now}
	store := memstore.NewAccessTokenStore()
	for raw, iss := range map[string]string{
		"opaque-at":    `"https://as.example.com"`,
		"other-issuer": `"https://tenant-b.example.com"`,
		"no-issuer":    "",
	} {
		var claims map[string]json.RawMessage
		if iss != "" {
			claims = map[string]json.RawMessage{token.IssuerRecordClaim: json.RawMessage(iss)}
		}
		if err := store.CreateAccessToken(context.Background(), storage.NewAccessToken{
			TokenHash: sha256.Sum256([]byte(raw)), ClientID: "client-1", Subject: "user-1",
			Claims: claims, ExpiresAt: now.Add(time.Minute),
		}); err != nil {
			t.Fatal(err)
		}
	}
	opaque := &Server{cfg: Config{Issuer: issuer}, deps: Dependencies{AccessTokens: OpaqueAccessTokens{Store: store}, Clock: clock}}
	for _, tc := range []struct {
		client fapi.ClientID
		token  string
		want   bool
	}{
		{"client-1", "opaque-at", true},
		{"client-2", "opaque-at", false},
		{"client-1", "unknown", false},
		{"client-1", "other-issuer", false},
		{"client-1", "no-issuer", false},
	} {
		if got, err := opaque.isOwnOpaqueAccessToken(context.Background(), tc.client, tc.token); got != tc.want || err != nil {
			t.Errorf("isOwnOpaqueAccessToken(%s, %q) = %v, %v, want %v", tc.client, tc.token, got, err, tc.want)
		}
	}
	pointer := &Server{cfg: Config{Issuer: issuer}, deps: Dependencies{AccessTokens: &OpaqueAccessTokens{Store: store}, Clock: clock}}
	if got, err := pointer.isOwnOpaqueAccessToken(context.Background(), "client-1", "opaque-at"); !got || err != nil {
		t.Errorf("isOwnOpaqueAccessToken under *OpaqueAccessTokens = %v, %v, want true", got, err)
	}
	jwt := &Server{deps: Dependencies{AccessTokens: JWTAccessTokens{}}}
	if got, err := jwt.isOwnOpaqueAccessToken(context.Background(), "client-1", "opaque-at"); got || err != nil {
		t.Errorf("isOwnOpaqueAccessToken under JWT access tokens = %v, %v, want false", got, err)
	}
	// A store that couldn't answer isn't a no: RevokeToken's 200 would
	// tell the client the token was revoked.
	down := &Server{cfg: Config{Issuer: issuer}, deps: Dependencies{AccessTokens: OpaqueAccessTokens{Store: unavailableAccessTokens{}}, Clock: clock}}
	if got, err := down.isOwnOpaqueAccessToken(context.Background(), "client-1", "opaque-at"); got || err == nil || err.Code() != ErrorServerError {
		t.Errorf("isOwnOpaqueAccessToken with the store down = %v, %v, want false and server_error", got, err)
	}
}

// TestIsOwnOpaqueAccessTokenOnlyWhileLive: the client's own opaque
// access token is reported only until its ExpiresAt plus
// Limits.MaxClockSkew on the server's Clock, as isOwnJWTAccessToken
// reports a JWT one, so RevokeToken answers it unsupported_token_type
// while live and 200 once expired (an invalid token, RFC 7009 §2.2),
// whatever the access token format. The store still holds the expired
// record: LookupAccessToken leaves expiry to its caller.
func TestIsOwnOpaqueAccessTokenOnlyWhileLive(t *testing.T) {
	issuer, err := fapi.ParseIssuerURL("https://as.example.com")
	if err != nil {
		t.Fatal(err)
	}
	const skew = 5 * time.Second
	expiresAt := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	store := memstore.NewAccessTokenStore()
	if err := store.CreateAccessToken(context.Background(), storage.NewAccessToken{
		TokenHash: sha256.Sum256([]byte("opaque-at")), ClientID: "client-1", Subject: "user-1",
		Claims:    map[string]json.RawMessage{token.IssuerRecordClaim: json.RawMessage(`"https://as.example.com"`)},
		ExpiresAt: expiresAt,
	}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		now  time.Time
		want bool
	}{
		{"before its expiry", expiresAt.Add(-time.Minute), true},
		{"past its expiry, within the clock skew", expiresAt.Add(skew - time.Nanosecond), true},
		{"at its expiry plus the clock skew", expiresAt.Add(skew), false},
		{"an hour past its expiry", expiresAt.Add(time.Hour), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := &Server{
				cfg:  Config{Issuer: issuer, Limits: Limits{MaxClockSkew: skew}},
				deps: Dependencies{AccessTokens: OpaqueAccessTokens{Store: store}, Clock: frozenClock{now: tc.now}},
			}
			if got, err := s.isOwnOpaqueAccessToken(context.Background(), "client-1", "opaque-at"); got != tc.want || err != nil {
				t.Errorf("isOwnOpaqueAccessToken(client-1, opaque-at) %v after its expiry = %v, %v, want %v", tc.now.Sub(expiresAt), got, err, tc.want)
			}
		})
	}
}

// unavailableAccessTokens is an AccessTokenStore that can't answer.
type unavailableAccessTokens struct{ storage.AccessTokenStore }

func (unavailableAccessTokens) LookupAccessToken(context.Context, storage.AccessTokenLookup) (storage.LookedUpAccessToken, error) {
	return storage.LookedUpAccessToken{}, fmt.Errorf("db: %w", storage.ErrStoreUnavailable)
}

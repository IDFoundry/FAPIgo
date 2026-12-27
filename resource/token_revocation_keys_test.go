package resource_test

import (
	"context"
	"net/url"
	"strconv"
	"testing"
	"time"

	"go.idfoundry.dev/fapigo/internal/mtls"
	"go.idfoundry.dev/fapigo/resource"
)

// singleRevocationChecker is a RevocationChecker without IsAnyRevoked,
// as a custom checker may be.
type singleRevocationChecker struct{ revoked map[string]bool }

func (c singleRevocationChecker) IsRevoked(_ context.Context, key string) (bool, error) {
	return c.revoked[key], nil
}

// namespacedTokenKey is the key a server of issuer revokes the access
// token whose own key is key under.
func namespacedTokenKey(issuer, key string) string {
	return "access-token:" + strconv.Itoa(len(issuer)) + ":" + issuer + key
}

// TestVerifyChecksTheTokenRevocationKey covers a token's own revocation
// key: one its issuer revoked is refused. Another issuer's revocation of
// the same key doesn't refuse it, nor does the key alone, which servers
// before v0.85.0 wrote. Each holds for a checker with and without
// IsAnyRevoked.
func TestVerifyChecksTheTokenRevocationKey(t *testing.T) {
	for name, tc := range map[string]struct {
		revoked string
		refused bool
	}{
		"its own":           {revoked: namespacedTokenKey(testIssuer, "token-1"), refused: true},
		"another issuer's":  {revoked: namespacedTokenKey("https://other.example.com", "token-1")},
		"another token's":   {revoked: namespacedTokenKey(testIssuer, "token-2")},
		"without an issuer": {revoked: "token-1"},
	} {
		for kind, checker := range revocationCheckers(tc.revoked) {
			t.Run(name+"/"+kind, func(t *testing.T) {
				err := verifyWithRevocation(t, checker, false)
				if !tc.refused {
					requireVerifyOutcome(t, err, "", "")
					return
				}
				requireVerifyOutcome(t, err, resource.ErrorInvalidToken, "access token has been revoked")
			})
		}
	}
}

// revocationCheckers are checkers with and without IsAnyRevoked that
// report revoked as revoked, and nothing else.
func revocationCheckers(revoked string) map[string]resource.RevocationChecker {
	keys := map[string]bool{revoked: true}
	return map[string]resource.RevocationChecker{
		"single": singleRevocationChecker{revoked: keys},
		"batch":  &batchRevocationChecker{revoked: keys},
	}
}

// TestVerifyRefusesATokenWithoutAnIssuer: a resolver that reports no
// issuer leaves nothing to look the token's revocation up by, so the
// token is a server error, whatever the checker holds, never accepted.
func TestVerifyRefusesATokenWithoutAnIssuer(t *testing.T) {
	for kind, checker := range revocationCheckers("nothing of this token's") {
		t.Run(kind, func(t *testing.T) {
			requireVerifyOutcome(t, verifyWithRevocation(t, checker, true), resource.ErrorServerError, "access token resolver returned no issuer")
		})
	}
}

// verifyWithRevocation verifies an mTLS-bound token with key "token-1"
// and no grant claims against checker.
func verifyWithRevocation(t *testing.T, checker resource.RevocationChecker, noIssuer bool) error {
	t.Helper()
	now := time.Now()
	cert := selfSignedTestClientCert(t, "client-1")
	target, err := url.Parse("https://rs.example.com/accounts")
	if err != nil {
		t.Fatal(err)
	}
	v, err := resource.NewVerifier(validConfig(t), resource.Dependencies{
		AccessTokens: grantClaimResolver{thumbprint: mtls.Thumbprint(cert), now: now, noIssuer: noIssuer},
		Replay:       &fakeReplayStore{},
		Revocation:   checker,
		Clock:        fixedClock{now: now},
	})
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	_, err = v.Verify(context.Background(), resource.VerifyRequest{Method: "GET", URL: target, Authorization: "Bearer token", PeerCertificate: cert})
	return err
}

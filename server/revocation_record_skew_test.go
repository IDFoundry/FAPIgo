package server_test

import (
	"testing"
	"time"

	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
)

// TestRevokedAccessTokensRecordOutlastsAnyResourceServersSkew: the record
// that revokes a reused code's access token lasts until no resource
// server accepts the token, whichever MaxClockSkew it runs: production
// assurance lets it have 60 seconds, and its clock may lag this server's
// by as much, while this server's own may be 10 seconds.
func TestRevokedAccessTokensRecordOutlastsAnyResourceServersSkew(t *testing.T) {
	const resourceServerSkew = time.Minute
	h := newHarness(t, server.ProfileFAPISecurity, true)
	dpopKey := generateKey(t)
	code := completeSuccessfulAuthorization(t, h, []string{"openid", "accounts"})
	tokens, err := exchangeCode(t, h, code, dpopKey)
	if err != nil {
		t.Fatalf("ExchangeAuthorizationCode: %v", err)
	}
	expiresAt := h.now.Add(tokens.ExpiresIn)
	if _, err := exchangeCode(t, h, code, dpopKey); err == nil {
		t.Fatal("the reused code was exchanged")
	}
	until, ok := h.revocation.until[storage.AccessTokenRevocationKey(testIssuer, accessTokenJTI(t, h, tokens.AccessToken.Reveal()))]
	if !ok {
		t.Fatal("the reuse recorded no revocation of the access token")
	}
	if last := expiresAt.Add(2 * resourceServerSkew); until.Before(last) {
		t.Errorf("the record lasts until %v, %v before a resource server may still accept the token", until, last.Sub(until))
	}
}

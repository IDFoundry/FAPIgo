package server_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/pairwise"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// prefixedInternalSubject is an internal subject beginning with the
// pairwise test servers' Prefix, so it reads as a pairwise sub.
const prefixedInternalSubject = testPairwisePrefix + "user-1"

// TestPrefixedInternalSubjectGetsNoPairwiseSub: an internal subject
// beginning with Config.Subjects' Prefix would read as a pairwise sub,
// so a pairwise client gets no grant for it, whichever the deriver:
// completing its authorization fails with server_error and stores no
// code, and ClientSubject refuses it. A subject holding the prefix
// anywhere but at its start is unaffected.
func TestPrefixedInternalSubjectGetsNoPairwiseSub(t *testing.T) {
	for name, deriver := range map[string]func(*testing.T) pairwise.Deriver{
		"one-way":    hmacDeriver,
		"reversible": reversiblePairwise,
		"mapping":    mappingPairwise,
	} {
		t.Run(name, func(t *testing.T) { testPrefixedInternalSubjectGetsNoPairwiseSub(t, deriver(t)) })
	}
}

func testPrefixedInternalSubjectGetsNoPairwiseSub(t *testing.T, deriver pairwise.Deriver) {
	h := withPairwise(t, newHarness(t, server.ProfileFAPISecurity, true), pairwiseClient(false), deriver)
	completed, err := h.server.CompleteAuthorization(context.Background(), server.CompleteAuthorizationRequest{
		Handle: interactionFor(t, h, nil).Handle, Result: authorizedAs(t, h, prefixedInternalSubject),
	})
	if err != nil {
		t.Fatalf("CompleteAuthorization: %v", err)
	}
	if local, ok := completed.(server.AuthorizationLocalError); !ok || local.Error.Code() != server.ErrorServerError {
		t.Fatalf("result = %#v, want a server_error local error", completed)
	}
	if n := len(h.grants.codes); n != 0 {
		t.Errorf("%d authorization codes stored, want none", n)
	}
	if _, err := h.server.ClientSubject(context.Background(), testClientID, mustAuthenticated(t, prefixedInternalSubject)); serverErrorCode(t, err) != server.ErrorServerError {
		t.Errorf("ClientSubject = %v, want server_error", err)
	}

	inside := "user-" + testPairwisePrefix + "1"
	if got := completeAs(t, h, interactionFor(t, h, nil), inside); got["code"] == "" {
		t.Errorf("completion for %q = %v, want a code", inside, got)
	}
}

// TestPrefixedInternalSubjectAtPublicClient: a public client's sub is the
// internal subject itself, which no pairwise sub can be mistaken for, so
// its grant for an internal subject beginning with the Prefix is made
// as before.
func TestPrefixedInternalSubjectAtPublicClient(t *testing.T) {
	public := pairwiseClient(false)
	public.SubjectType = fapi.SubjectTypePublic
	h := withPairwise(t, newHarness(t, server.ProfileFAPISecurity, true), public, hmacDeriver(t))
	got := completeAs(t, h, interactionFor(t, h, nil), prefixedInternalSubject)
	if got["code"] == "" {
		t.Fatalf("completion = %v, want a code", got)
	}
	if sub := exchangeForValidatedIDToken(t, h, got["code"]).Subject; sub != prefixedInternalSubject {
		t.Errorf("ID token sub = %q, want %q", sub, prefixedInternalSubject)
	}
}

// TestPrefixedInternalSubjectAtCIBACompletion: completing a backchannel
// authentication for an internal subject beginning with the Prefix
// fails with server_error at a pairwise client, and issues nothing; at a
// public client it completes.
func TestPrefixedInternalSubjectAtCIBACompletion(t *testing.T) {
	h := cibaWithPairwise(t, hmacDeriver(t))
	required := beginBackchannel(t, h, standardBackchannelParams(t))
	err := h.server.CompleteBackchannelAuthentication(context.Background(), server.CompleteBackchannelAuthenticationRequest{
		Handle: required.Handle, Result: authorizedAs(t, h, prefixedInternalSubject),
	})
	if serverErrorCode(t, err) != server.ErrorServerError {
		t.Fatalf("CompleteBackchannelAuthentication = %v, want server_error", err)
	}
	if _, err := exchangeCIBA(t, h, required.AuthReqID.String()); err == nil {
		t.Error("tokens were issued for the refused completion")
	}

	public := pairwiseClient(true)
	public.SubjectType = fapi.SubjectTypePublic
	register(t, h, public)
	required = beginBackchannel(t, h, standardBackchannelParams(t))
	approveBackchannelAs(t, h, required, prefixedInternalSubject)
	result, err := exchangeCIBA(t, h, required.AuthReqID.String())
	if err != nil {
		t.Fatalf("exchange at a public client: %v", err)
	}
	if sub := validateIDToken(t, h, result.IDToken.Reveal(), result.AccessToken.Reveal()).Subject; sub != prefixedInternalSubject {
		t.Errorf("ID token sub = %q, want %q", sub, prefixedInternalSubject)
	}
}

// TestPrefixedInternalSubjectEmbedderGrant: a grant the embedder serves
// itself (IssueRefreshToken, IssueAccessToken) gets its sub as the
// server's own grants do, so one for an internal subject beginning with
// the Prefix at a pairwise client is refused with server_error too.
func TestPrefixedInternalSubjectEmbedderGrant(t *testing.T) {
	attesterKey := generateKey(t)
	h := newAttestationHarness(t, time.Now(), attesterKey, server.RegisteredAttesterKeys{}, func(cfg *server.Config, c *storage.RegisteredClientConfig) {
		cfg.AdditionalGrantTypes = []string{preAuthorizedCodeGrant}
		c.AllowedScopes = []string{"accounts"}
		c.SubjectType = fapi.SubjectTypePairwise
		c.Sector = "wallet.example"
	})
	h.cfg.Subjects = server.SubjectConfig{
		Default: fapi.SubjectTypePublic, Enforcement: server.SubjectTypesPerClient,
		Prefix: mustPrefix(t, testPairwisePrefix),
	}
	h.deps.PairwiseSubjects = hmacDeriver(t)
	h.deps.AccessTokens = server.OpaqueAccessTokens{Store: memstore.NewAccessTokenStore()}
	srv, err := server.New(h.cfg, h.deps)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	h.server = srv

	issue := func(subject string) error {
		instance := &attestedInstance{t: t, h: h, attesterKey: attesterKey, instanceKey: generateKey(t)}
		attested, binding := embedderTokenRequest(t, instance)
		_, err := h.server.IssueRefreshToken(context.Background(), server.IssueRefreshTokenRequest{
			GrantType: preAuthorizedCodeGrant, Client: attested, Binding: binding,
			Subject: mustSubjectID(t, subject), Scope: []string{"accounts"},
		})
		return err
	}
	if err := issue(prefixedInternalSubject); serverErrorCode(t, err) != server.ErrorServerError {
		t.Errorf("IssueRefreshToken for %q = %v, want server_error", prefixedInternalSubject, err)
	}
	if err := issue("holder-1"); err != nil {
		t.Errorf("IssueRefreshToken for holder-1: %v", err)
	}
}

// TestPrefixedInternalSubjectGrantIssuedBefore: a grant made for an
// internal subject beginning with the Prefix before such subjects were
// refused keeps working, since a grant's sub is never derived again:
// its code exchanges and it refreshes with the sub it was issued with,
// and a signed UserInfo response with that sub is accepted. The internal
// subject itself is still refused as the UserInfo sub.
func TestPrefixedInternalSubjectGrantIssuedBefore(t *testing.T) {
	deriver := hmacDeriver(t)
	h, client := userInfoPairwiseHarness(t, deriver)
	code := completeSuccessfulAuthorization(t, h, []string{"openid", "accounts", "offline_access"})
	grantSub := regrantStoredCodes(t, h, deriver, prefixedInternalSubject)

	first, err := exchangeCode(t, h, code, generateKey(t))
	if err != nil {
		t.Fatalf("ExchangeAuthorizationCode: %v", err)
	}
	if got := validateIDToken(t, h, first.IDToken.Reveal(), first.AccessToken.Reveal()).Subject; got != grantSub {
		t.Errorf("ID token sub = %q, want the grant's %q", got, grantSub)
	}
	store := h.deps.AccessTokens.(server.OpaqueAccessTokens).Store.(*memstore.AccessTokenStore)
	assertOpaqueRecordSubjects(t, store, first.AccessToken.Reveal(), prefixedInternalSubject, grantSub, client.Sector())
	refreshed, err := refreshWith(t, h, first.RefreshToken.Reveal(), "")
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if got := validateIDToken(t, h, refreshed.IDToken.Reveal(), refreshed.AccessToken.Reveal()).Subject; got != grantSub {
		t.Errorf("refreshed ID token sub = %q, want the grant's %q", got, grantSub)
	}
	assertUserInfoSub(t, h, client, grantSub, false)
	assertUserInfoSub(t, h, client, prefixedInternalSubject, true)
}

// regrantStoredCodes rewrites every stored authorization code's grant
// for internal, with the pairwise sub deriver gives it, as a code issued
// before such a subject was refused is, and returns that sub.
func regrantStoredCodes(t *testing.T, h harness, deriver pairwise.Deriver, internal string) string {
	t.Helper()
	h.grants.mu.Lock()
	defer h.grants.mu.Unlock()
	var clientSub string
	for hash, code := range h.grants.byHash {
		var record map[string]json.RawMessage
		if err := json.Unmarshal(code.Grant, &record); err != nil {
			t.Fatal(err)
		}
		var sector string
		if err := json.Unmarshal(record["pairwise_sector"], &sector); err != nil {
			t.Fatalf("the stored grant has no pairwise_sector: %v", err)
		}
		in, err := pairwise.NewInput(testIssuer, sector, internal)
		if err != nil {
			t.Fatal(err)
		}
		body, err := deriver.DerivePairwiseSubject(context.Background(), in)
		if err != nil {
			t.Fatal(err)
		}
		clientSub = testPairwisePrefix + body
		record["sub"], _ = json.Marshal(internal)
		record["client_sub"], _ = json.Marshal(clientSub)
		if code.Grant, err = json.Marshal(record); err != nil {
			t.Fatal(err)
		}
		h.grants.byHash[hash] = code
	}
	if clientSub == "" {
		t.Fatal("no stored code to rewrite")
	}
	return clientSub
}

// TestSignUserInfoResponseRefusesPrefixedInternalSubject: for a pairwise
// client of a server whose deriver is a built-in fixed-length one, a
// prefixed sub must have the body length that deriver derives, so an
// internal subject beginning with the Prefix (from a grant made before
// such subjects were refused) isn't signed as the sub. A body of the
// right length is accepted, issued or not: it may be from the client's
// earlier sector.
func TestSignUserInfoResponseRefusesPrefixedInternalSubject(t *testing.T) {
	for name, tc := range map[string]struct {
		deriver    func(*testing.T) pairwise.Deriver
		bodyLength int
	}{
		"one-way":    {hmacDeriver, pairwise.HMACBodyLength},
		"reversible": {reversiblePairwise, pairwise.ReversibleBodyLength},
	} {
		t.Run(name, func(t *testing.T) {
			h, client := userInfoPairwiseHarness(t, tc.deriver(t))
			for sub, wantRefused := range map[string]bool{
				clientSubjectOf(t, h, "user-1"):                           false,
				prefixedInternalSubject:                                   true,
				testPairwisePrefix + strings.Repeat("A", tc.bodyLength-1): true,
				testPairwisePrefix + strings.Repeat("A", tc.bodyLength):   false,
				testPairwisePrefix + strings.Repeat("A", tc.bodyLength+1): true,
			} {
				assertUserInfoSub(t, h, client, sub, wantRefused)
			}
		})
	}
}

// userInfoPairwiseHarness is a harness signing UserInfo responses, with
// testClientID registered pairwise under deriver, and that client.
func userInfoPairwiseHarness(t *testing.T, deriver pairwise.Deriver) (harness, storage.RegisteredClient) {
	t.Helper()
	h := newHarness(t, server.ProfileFAPISecurity, true)
	h.cfg.Algorithms.UserInfo = server.AlgorithmSet{fapi.ES256}
	h = withPairwise(t, h, pairwiseClient(false), deriver)
	client, err := h.clients.ResolveClient(context.Background(), testClientID)
	if err != nil {
		t.Fatal(err)
	}
	return h, client
}

// assertUserInfoSub signs a UserInfo response with sub for client and
// checks it is refused, with server_error, exactly when wantRefused.
func assertUserInfoSub(t *testing.T, h harness, client storage.RegisteredClient, sub string, wantRefused bool) {
	t.Helper()
	raw, err := json.Marshal(sub)
	if err != nil {
		t.Fatal(err)
	}
	_, serr := h.server.SignUserInfoResponse(context.Background(), client, map[string]json.RawMessage{"sub": raw})
	switch {
	case wantRefused && (serr == nil || serr.Code() != server.ErrorServerError):
		t.Errorf("sub %q: %v, want server_error", sub, serr)
	case !wantRefused && serr != nil:
		t.Errorf("sub %q: refused (%v), want it signed", sub, serr)
	}
}

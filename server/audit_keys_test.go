package server_test

import (
	"context"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/server"
)

// auditKeysWant is what an event records of the signatures behind it:
// the algorithm this server signed for the client, whether that came
// with a key ID, and the algorithm and key ID the client authenticated
// with.
type auditKeysWant struct {
	issued      fapi.SignatureAlgorithm
	issuedKeyID string // "" with issued set: any non-empty key ID
	client      fapi.SignatureAlgorithm
	clientKeyID string
}

// checkAuditKeys fails t unless event records want.
func checkAuditKeys(t *testing.T, event server.AuditEvent, want auditKeysWant) {
	t.Helper()
	if event.Algorithm != want.issued {
		t.Errorf("%v: Algorithm = %v, want %v", event.Type, event.Algorithm, want.issued)
	}
	switch {
	case want.issued == 0 && event.KeyID != "":
		t.Errorf("%v: KeyID = %q, want none", event.Type, event.KeyID)
	case want.issued != 0 && want.issuedKeyID == "" && event.KeyID == "":
		t.Errorf("%v: KeyID is empty, want the signing key's", event.Type)
	case want.issuedKeyID != "" && event.KeyID != want.issuedKeyID:
		t.Errorf("%v: KeyID = %q, want %q", event.Type, event.KeyID, want.issuedKeyID)
	}
	if event.ClientAlgorithm != want.client || event.ClientKeyID != want.clientKeyID {
		t.Errorf("%v: ClientAlgorithm, ClientKeyID = %v, %q; want %v, %q", event.Type, event.ClientAlgorithm, event.ClientKeyID, want.client, want.clientKeyID)
	}
}

// onlyEvent returns the one event of events match picks.
func onlyEvent(t *testing.T, events []server.AuditEvent, match func(server.AuditEvent) bool) server.AuditEvent {
	t.Helper()
	var found []server.AuditEvent
	for _, e := range events {
		if match(e) {
			found = append(found, e)
		}
	}
	if len(found) != 1 {
		t.Fatalf("found %d matching events in %+v, want 1", len(found), events)
	}
	return found[0]
}

// TestTokenEventsRecordTheirKeys: each token endpoint's successful event
// records the algorithm and key ID of the ID token it issued, if any,
// and the algorithm of the client assertion the client authenticated
// with (which names no kid here). The embedder's token events record
// neither: AuthenticateAttestedClient's event records the attestation's
// PoP.
func TestTokenEventsRecordTheirKeys(t *testing.T) {
	wants := map[string]auditKeysWant{
		"authorization code exchange":                       {issued: fapi.ES256, client: fapi.ES256},
		"authorization code exchange recording both tokens": {issued: fapi.ES256, client: fapi.ES256},
		"refresh":                {issued: fapi.ES256, client: fapi.ES256},
		"client credentials":     {client: fapi.ES256},
		"CIBA exchange":          {issued: fapi.ES256, client: fapi.ES256},
		"embedder access token":  {},
		"embedder refresh token": {},
		"token revocation":       {client: fapi.ES256},
	}
	for name, flow := range failClosedFlows() {
		want, ok := wants[name]
		if !ok {
			t.Fatalf("no expectation for flow %q", name)
		}
		t.Run(name, func(t *testing.T) {
			sink := &fakeAuditSink{}
			if _, err := flow.run(t, func(h harness) harness {
				return withDependencies(t, h, func(d *server.Dependencies) { d.Audit = sink })
			}); err != nil {
				t.Fatalf("%v: %v", flow.event, err)
			}
			events := sink.all()
			checkAuditKeys(t, onlyEvent(t, events, successOf(flow.event)), want)
			if name == "embedder access token" || name == "embedder refresh token" {
				checkAuditKeys(t, onlyEvent(t, events, successOf(server.AuditEventAuthenticateAttestedClient)), auditKeysWant{client: fapi.ES256})
			}
		})
	}
}

// TestAuditEventsRecordEachClientsSigningAlgorithm: for a client whose
// registration chose PS256 on a server offering ES256 and PS256, the
// events record PS256 and the PS256 key for the ID tokens and JARM
// responses signed for it, error redirects included, ES256 for the
// client assertions it authenticated with, and no key for a plain
// authorization response.
func TestAuditEventsRecordEachClientsSigningAlgorithm(t *testing.T) {
	both := server.AlgorithmSet{fapi.ES256, fapi.PS256}
	km := newRSKeyManager(t, fapi.ES256, fapi.PS256)
	signedForClient := auditKeysWant{issued: fapi.PS256, issuedKeyID: "as-PS256"}
	authenticated := auditKeysWant{client: fapi.ES256}
	both256 := auditKeysWant{issued: fapi.PS256, issuedKeyID: "as-PS256", client: fapi.ES256}
	// withSink is h rebuilt with sink as its audit sink.
	withSink := func(t *testing.T, h harness) (harness, *fakeAuditSink) {
		sink := &fakeAuditSink{}
		return withDependencies(t, h, func(d *server.Dependencies) { d.Audit = sink }), sink
	}

	t.Run("ID tokens", func(t *testing.T) {
		h, sink := withSink(t, newRSHarness(t, server.ProfileFAPISecurity, rsAlgorithms{idToken: both, jarm: both}, km))
		rsRegister(t, h, rsClientPS256, rsChoice{idToken: fapi.PS256, jarm: fapi.PS256})
		if _, err := rsExchange(t, h, rsClientPS256, rsCode(t, h, rsClientPS256)); err != nil {
			t.Fatalf("ExchangeAuthorizationCode: %v", err)
		}
		required, ok := rsBeginCIBA(t, h, rsClientPS256).(server.BackchannelInteractionRequired)
		if !ok {
			t.Fatalf("BeginBackchannelAuthentication didn't require an interaction")
		}
		if _, err := rsCIBATokens(t, h, rsClientPS256, required); err != nil {
			t.Fatalf("ExchangeBackchannelAuthentication: %v", err)
		}
		events := sink.all()
		checkAuditKeys(t, onlyEvent(t, events, successOf(server.AuditEventPushAuthorizationRequest)), authenticated)
		checkAuditKeys(t, onlyEvent(t, events, successOf(server.AuditEventCompleteAuthorization)), auditKeysWant{})
		checkAuditKeys(t, onlyEvent(t, events, successOf(server.AuditEventExchangeAuthorizationCode)), both256)
		checkAuditKeys(t, onlyEvent(t, events, successOf(server.AuditEventBeginBackchannelAuthentication)), authenticated)
		checkAuditKeys(t, onlyEvent(t, events, successOf(server.AuditEventExchangeBackchannelAuthentication)), both256)
	})

	t.Run("JARM responses", func(t *testing.T) {
		h, sink := withSink(t, newRSHarness(t, server.ProfileFAPISecurityWithMessageSigning, rsAlgorithms{idToken: both, jarm: both}, km))
		client := rsRegister(t, h, rsClientPS256, rsChoice{idToken: fapi.PS256, jarm: fapi.PS256})
		rsAuthorize(t, h, rsClientPS256)

		// A denied interaction redirects with a JARM error response,
		// signed for the client all the same.
		pushed, err := rsPush(t, h, rsClientPS256, "openid accounts", nil)
		if err != nil {
			t.Fatalf("PushAuthorizationRequest: %v", err)
		}
		action, err := h.server.BeginAuthorization(context.Background(), server.BeginAuthorizationRequest{RequestURI: pushed.RequestURI.String(), ClientID: rsClientPS256})
		if err != nil {
			t.Fatalf("BeginAuthorization: %v", err)
		}
		interaction, ok := action.(server.InteractionRequired)
		if !ok {
			t.Fatalf("action = %T, want server.InteractionRequired", action)
		}
		if _, err := h.server.CompleteAuthorization(context.Background(), server.CompleteAuthorizationRequest{Handle: interaction.Handle, Result: server.Deny("")}); err != nil {
			t.Fatalf("CompleteAuthorization: %v", err)
		}
		if _, err := buildAuthorizationErrorRedirect(context.Background(), h.server, client, testRedirectURI, "state-1", "invalid_request", ""); err != nil {
			t.Fatalf("BuildAuthorizationErrorRedirect: %v", err)
		}
		events := sink.all()
		failed := func(eventType server.AuditEventType) func(server.AuditEvent) bool {
			return func(e server.AuditEvent) bool { return e.Type == eventType && e.Outcome == server.AuditOutcomeFailure }
		}
		checkAuditKeys(t, onlyEvent(t, events, successOf(server.AuditEventCompleteAuthorization)), signedForClient)
		checkAuditKeys(t, onlyEvent(t, events, failed(server.AuditEventCompleteAuthorization)), signedForClient)
		checkAuditKeys(t, onlyEvent(t, events, failed(server.AuditEventBeginAuthorization)), signedForClient)
	})
}

// TestAuditEventsRecordTheClientAssertionKeyID: an event records the kid
// the client's assertion named, and a failure records no keys.
func TestAuditEventsRecordTheClientAssertionKeyID(t *testing.T) {
	h := newHarness(t, server.ProfileFAPISecurity, true)
	h.deps.ClientKeys.(*fakeClientKeySource).keysByClient[testClientID] = []keys.VerificationKey{{KeyID: "client-key-1", Algorithm: fapi.ES256, PublicKey: &h.key.PublicKey}}
	push := func(assertion string) {
		_, _ = h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
			HTTP:       server.FormRequest{Parameters: plainFormParameters(t, assertion, nil)},
			DPoPProofs: []string{createDPoPProofForPAR(t, generateKey(t), h.now)},
		})
	}
	push(assertionAs(t, h, h.key, testClientID, "client-key-1"))
	push(assertionAs(t, h, generateKey(t), testClientID, "client-key-1"))
	events := h.audit.all()
	checkAuditKeys(t, onlyEvent(t, events, successOf(server.AuditEventPushAuthorizationRequest)), auditKeysWant{client: fapi.ES256, clientKeyID: "client-key-1"})
	checkAuditKeys(t, onlyEvent(t, events, func(e server.AuditEvent) bool {
		return e.Type == server.AuditEventPushAuthorizationRequest && e.Outcome == server.AuditOutcomeFailure
	}), auditKeysWant{})
}

// TestAuditEventRecordsAnEncryptedIDTokensSigningKey: for an ID token
// signed and then encrypted, the event records the key it was signed
// with.
func TestAuditEventRecordsAnEncryptedIDTokensSigningKey(t *testing.T) {
	encryptionKey := rsaTestKey(t, 2048)
	h := newHarnessWithIDTokenEncryption(t,
		server.KeyManagementAlgorithmSet{fapi.RSAOAEP256}, server.ContentEncryptionAlgorithmSet{fapi.A256GCM},
		&fakeClientEncryptionKeys{keysByClient: map[fapi.ClientID][]keys.ClientEncryptionKey{
			testClientID: {{KeyID: "enc-key-1", Algorithm: fapi.RSAOAEP256, PublicKey: &encryptionKey.PublicKey}},
		}},
	)
	code := completeSuccessfulAuthorization(t, h, []string{"openid", "accounts"})
	if _, err := h.server.ExchangeAuthorizationCode(context.Background(), server.AuthorizationCodeExchangeRequest{
		HTTP:       server.FormRequest{Parameters: exchangeFormParams(h.clientAssertion(t), code, testRedirectURI, testCodeVerifier)},
		DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
	}); err != nil {
		t.Fatalf("ExchangeAuthorizationCode: %v", err)
	}
	checkAuditKeys(t, onlyEvent(t, h.audit.all(), successOf(server.AuditEventExchangeAuthorizationCode)), auditKeysWant{issued: fapi.ES256, issuedKeyID: "as-key-1", client: fapi.ES256})
}

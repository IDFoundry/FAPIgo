package fapitest

import (
	"context"
	"encoding/json"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/server"
)

// publishedClientKeys is a keys.ClientKeySource that knows a client by
// the keys it publishes and nothing else: what a server has that
// registered the result of Client.PublicJWKS, or that fetches it from
// the client's jwks_uri. The harness's own sources read the client's key
// manager directly, so they resolve a key whether the client publishes
// it or not.
type publishedClientKeys struct {
	client func() *client.Client
}

func (p publishedClientKeys) ResolveVerificationKeys(ctx context.Context, req keys.ClientKeyRequest) (keys.VerificationKeySet, error) {
	set, err := p.client().PublicJWKS(ctx)
	if err != nil {
		return keys.VerificationKeySet{}, err
	}
	document, err := json.Marshal(set)
	if err != nil {
		return keys.VerificationKeySet{}, err
	}
	registered, err := keys.NewStaticClientKeys(map[fapi.ClientID]keys.ClientKeyMaterial{ClientID: {JWKS: document}})
	if err != nil {
		return keys.VerificationKeySet{}, err
	}
	return registered.ResolveVerificationKeys(ctx, req)
}

// TestServerAcceptsCIBARequestsWithOnlyThePublishedClientKeys confirms a
// server that holds only what Client.PublicJWKS publishes can verify a
// CIBA client's signed authentication request and the client assertions
// around it. The client here signs each with a key of its own, as
// keys/ephemeral generates them, so the published set must hold both:
// without the request key the server answers invalid_request, "no
// matching client key".
func TestServerAcceptsCIBARequestsWithOnlyThePublishedClientKeys(t *testing.T) {
	ctx := context.Background()
	var clientKeys keys.KeyManager
	f := newCIBAFlowWithClientKeys(t, func(f *cibaFlow, manager keys.KeyManager) keys.ClientKeySource {
		clientKeys = manager
		return publishedClientKeys{client: func() *client.Client { return f.c }}
	})

	assertion, err := clientKeys.PublicKey(ctx, keys.ClientAuthentication, fapi.ES256)
	if err != nil {
		t.Fatalf("PublicKey(ClientAuthentication): %v", err)
	}
	request, err := clientKeys.PublicKey(ctx, keys.BackchannelAuthenticationRequestSigning, fapi.ES256)
	if err != nil {
		t.Fatalf("PublicKey(BackchannelAuthenticationRequestSigning): %v", err)
	}
	if assertion.KeyID == request.KeyID {
		t.Fatalf("the client signs its assertions and its CIBA requests with one key (kid %q); this test needs two", request.KeyID)
	}

	session, err := f.c.BeginBackchannelAuthentication(ctx, client.BeginBackchannelAuthenticationRequest{Scope: []string{"openid", "accounts"}, LoginHint: Subject, BindingMessage: "W4SCT"})
	if err != nil {
		t.Fatalf("BeginBackchannelAuthentication, with the server holding only the client's published keys: %v", err)
	}
	result, err := f.c.PollBackchannelAuthentication(ctx, session)
	if err != nil {
		t.Fatalf("PollBackchannelAuthentication: %v", err)
	}
	if _, ok := result.(client.BackchannelAuthenticationPending); !ok {
		t.Fatalf("poll = %T, want a pending result: nobody has decided yet", result)
	}
}

// TestServerAcceptsCodeFlowWithOnlyThePublishedClientKeys is the same
// for the authorization code flow under message signing: the server
// verifies the client's assertions and its signed request object, each
// signed with a key of its own, against the published set alone.
func TestServerAcceptsCodeFlowWithOnlyThePublishedClientKeys(t *testing.T) {
	var h *Harness
	h = New(t, Config{
		Profile: server.ProfileFAPISecurityWithMessageSigning,
		Server: func(_ *server.Config, deps *server.Dependencies) {
			deps.ClientKeys = publishedClientKeys{client: func() *client.Client { return h.Client }}
		},
	})
	ctx := context.Background()

	set, err := h.Client.PublicJWKS(ctx)
	if err != nil {
		t.Fatalf("PublicJWKS: %v", err)
	}
	if len(set.Keys) != 2 {
		t.Fatalf("the client publishes %d keys, want 2: its client assertion key and its request object key", len(set.Keys))
	}
	if _, err := h.RunAuthorizationCodeFlow(ctx, []string{"openid", "accounts"}); err != nil {
		t.Fatalf("RunAuthorizationCodeFlow, with the server holding only the client's published keys: %v", err)
	}
}

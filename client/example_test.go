package client_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/client/sessioncookie"
	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/keys/ephemeral"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// Discover reads an authorization server's OpenID Connect Discovery
// document. Here the server is a local test server, so the fetcher
// allows loopback hosts; against a real one, use fapihttp.NewHTTPClient's
// transport and leave every loopback option off.
func ExampleDiscover() {
	var issuer string
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                issuer,
			"authorization_endpoint":                issuer + "/authorize",
			"token_endpoint":                        issuer + "/token",
			"pushed_authorization_request_endpoint": issuer + "/par",
			"jwks_uri":                              issuer + "/jwks",
			"response_types_supported":              []string{"code"},
			"id_token_signing_alg_values_supported": []string{"ES256"},
		})
	}))
	defer ts.Close()
	issuer = ts.URL

	cfg := fapihttp.RecommendedFetcherConfig()
	cfg.AllowLoopbackHosts = true // the test server only
	fetcher, err := fapihttp.NewFetcher(ts.Client(), cfg)
	if err != nil {
		fmt.Println(err)
		return
	}
	iss, err := fapi.ParseIssuerURL(issuer)
	if err != nil {
		fmt.Println(err)
		return
	}
	discovered, err := client.Discover(context.Background(), fetcher, iss)
	if err != nil {
		fmt.Println(err)
		return
	}
	for _, endpoint := range []fapi.URL{discovered.Endpoints.PushedAuthorizationRequest, discovered.Endpoints.Authorization, discovered.Endpoints.Token} {
		u, _ := url.Parse(endpoint.String())
		fmt.Println(u.Path)
	}
	// Output:
	// /par
	// /authorize
	// /token
}

// NewFromDiscovery builds a Client from its authorization server's
// discovery document, which supplies the issuer and endpoints and is
// checked against Config. Every HTTP request goes through
// fapihttp.NewHTTPClient's transport, which refuses private and loopback
// addresses when it dials, since the endpoints come from fetched
// metadata.
//
// This wiring is for development: sessions in storage/memstore and keys
// from keys/ephemeral, accepted only under AssuranceDevelopment. A
// deployment sets AssuranceProduction, with a durable session store (the
// sqlstore module's) and keys whose custody it declares
// (keys.NewKeyManagerFromSigners with keys.DeclareCustody):
// docs/PRODUCTION_CHECKLIST.md lists everything that changes.
func ExampleNewFromDiscovery() {
	ctx := context.Background()
	transport, err := fapihttp.NewHTTPClient(fapihttp.RecommendedTransportConfig())
	if err != nil {
		log.Fatal(err)
	}
	fetcher, err := fapihttp.NewFetcher(transport, fapihttp.RecommendedFetcherConfig())
	if err != nil {
		log.Fatal(err)
	}
	issuer, err := fapi.ParseIssuerURL("https://as.example.com")
	if err != nil {
		log.Fatal(err)
	}
	discovered, err := client.Discover(ctx, fetcher, issuer)
	if err != nil {
		log.Fatal(err)
	}
	// The authorization server's signing keys, from its jwks_uri.
	issuerKeys, err := discovered.IssuerKeySource(fetcher, 10*time.Minute)
	if err != nil {
		log.Fatal(err)
	}
	// This client's own keys: one for its client assertions
	// (private_key_jwt), one for its DPoP proofs.
	rpKeys, err := ephemeral.NewKeyManager(map[keys.SigningPurpose]fapi.SignatureAlgorithm{
		keys.ClientAuthentication: fapi.ES256,
		keys.DPoPProofSigning:     fapi.ES256,
	})
	if err != nil {
		log.Fatal(err)
	}

	c, err := client.NewFromDiscovery(discovered, client.Config{
		ClientID:                       "demo-client",
		RedirectURI:                    "https://rp.example.com/callback",
		Profile:                        client.ProfileFAPISecurity,
		Algorithms:                     client.RecommendedAlgorithms(),
		Limits:                         client.RecommendedLimits(),
		Assurance:                      client.AssuranceDevelopment,
		AuthorizationResponseIssPolicy: client.RequireAuthorizationResponseIss,
		SenderConstrain:                storage.SenderConstrainDPoP,
		ClientAuthMethod:               storage.ClientAuthMethodPrivateKeyJWT,
	}, client.Dependencies{
		Sessions:   memstore.NewSessionStore(),
		Keys:       rpKeys,
		IssuerKeys: issuerKeys,
		HTTP:       transport,
		Clock:      client.SystemClock{},
		Random:     rand.Reader,
	})
	if err != nil {
		log.Fatal(err)
	}
	_ = c // see ExampleClient_BeginAuthorization
}

// BeginAuthorization pushes the authorization request and returns the
// session whose URL the browser goes to next. The session's handle ties
// the callback to this browser: sessioncookie seals it into a cookie,
// for ExampleClient_CompleteAuthorization to read. Begin only from a
// request the user made on purpose, protected against cross-site request
// forgery: here a POST behind net/http's CrossOriginProtection.
func ExampleClient_BeginAuthorization() {
	var c *client.Client                      // from client.NewFromDiscovery
	var browserSessions *sessioncookie.Cookie // from sessioncookie.New
	signIn := func(w http.ResponseWriter, r *http.Request) {
		session, err := c.BeginAuthorization(r.Context(), client.BeginAuthorizationRequest{
			Scope: []string{"openid", "accounts"},
		})
		if err != nil {
			http.Error(w, "couldn't start signing in", http.StatusBadGateway)
			return
		}
		if err := browserSessions.Set(w, session, "", time.Now()); err != nil {
			http.Error(w, "server error", http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, session.URL().String(), http.StatusSeeOther)
	}
	mux := http.NewServeMux()
	mux.Handle("POST /sign-in", http.NewCrossOriginProtection().Handler(http.HandlerFunc(signIn)))
}

// CompleteAuthorization validates the authorization response the
// browser brings back to the redirect URI and exchanges its code, in one
// call, for the session the browser's cookie names (see
// ExampleClient_BeginAuthorization). A response that is forged, replayed
// or for another browser's session is an error; one the authorization
// server or the user declined is a CompletionDenied.
func ExampleClient_CompleteAuthorization() {
	var c *client.Client                      // from client.NewFromDiscovery
	var browserSessions *sessioncookie.Cookie // from sessioncookie.New
	callback := func(w http.ResponseWriter, r *http.Request) {
		// The callback's query carries the code: keep it out of
		// Referer headers.
		w.Header().Set("Referrer-Policy", "no-referrer")
		handle, _, err := browserSessions.Read(r, time.Now())
		browserSessions.Clear(w)
		if err != nil {
			http.Error(w, "no sign-in was started in this browser", http.StatusBadRequest)
			return
		}
		result, err := c.CompleteAuthorization(r.Context(), client.AuthorizationCallback{
			RawQuery: r.URL.RawQuery,
			Session:  handle,
		})
		if err != nil {
			http.Error(w, "sign-in failed", http.StatusBadRequest)
			return
		}
		switch v := result.(type) {
		case client.CompletionSuccess:
			// Seal the tokens (client.TokenSetSealer) if you keep them
			// past this request; call APIs with c.ProtectedResource.
			exampleKeepTokens(w, v.Tokens)
			http.Redirect(w, r, "/", http.StatusSeeOther) // a clean URL, without the code
		case client.CompletionDenied:
			_ = v.Code // access_denied, say: the user or the server declined
			http.Error(w, "sign-in was declined", http.StatusForbidden)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /callback", callback)
}

// A wallet redeems an OpenID4VCI pre-authorized code with a
// PublicClient, at an authorization server that does so without client
// authentication (outside FAPI 2.0 and HAIP 1.0; a Client redeems one
// with a Wallet Attestation instead), then presents the DPoP-bound
// access token to the Credential Issuer.
//
// The DPoP key here comes from keys/ephemeral, accepted only under
// AssuranceDevelopment. Under AssuranceProduction the key must declare
// durable custody (keys.DeclareCustody), and stay as long as the tokens
// bound to it: see "A wallet redeeming pre-authorized codes" in
// docs/PRODUCTION_CHECKLIST.md.
func ExamplePublicClient() {
	ctx := context.Background()
	transport, err := fapihttp.NewHTTPClient(fapihttp.RecommendedTransportConfig())
	if err != nil {
		log.Fatal(err)
	}
	// The authorization server the Credential Issuer's metadata names
	// (authorization_servers), never one the offer alone suggests.
	issuer, err := fapi.ParseIssuerURL("https://as.example.com")
	if err != nil {
		log.Fatal(err)
	}
	tokenEndpoint, err := fapi.ParseEndpointURL("https://as.example.com/token")
	if err != nil {
		log.Fatal(err)
	}
	dpopKeys, err := ephemeral.NewKeyManager(map[keys.SigningPurpose]fapi.SignatureAlgorithm{
		keys.DPoPProofSigning: fapi.ES256,
	})
	if err != nil {
		log.Fatal(err)
	}
	wallet, err := client.NewPublicClient(client.PublicClientConfig{
		Issuer:       issuer,
		Endpoints:    client.Endpoints{Token: tokenEndpoint},
		Algorithms:   client.Algorithms{DPoP: fapi.ES256},
		BearerTokens: client.BearerTokensRefused,
		Limits:       client.RecommendedLimits(),
		Assurance:    client.AssuranceDevelopment,
	}, client.PublicClientDependencies{
		Keys:   dpopKeys,
		HTTP:   transport,
		Clock:  client.SystemClock{},
		Random: rand.Reader,
	})
	if err != nil {
		log.Fatal(err)
	}

	var (
		preAuthorizedCode string // the Credential Offer's pre-authorized_code
		hasTxCode         bool   // whether the offer carried a tx_code
		txCode            string // the transaction code the holder entered
		credentialRequest []byte // the Credential Request, with its key proof
	)
	tokens, err := wallet.ExchangePreAuthorizedCode(ctx, client.PreAuthorizedCodeRequest{
		PreAuthorizedCode: fapi.NewSecret(preAuthorizedCode),
		HasTxCode:         hasTxCode,
		TxCode:            fapi.NewSecret(txCode),
		Resource:          []string{"https://issuer.example.com"}, // the Credential Issuer
	})
	if err != nil {
		log.Fatal(err) // a wrong transaction code: invalid_grant, in the error's ServerResponse
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://issuer.example.com/credential",
		bytes.NewReader(credentialRequest))
	if err != nil {
		log.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := wallet.ProtectedResource(tokens).Do(ctx, req)
	if err != nil {
		log.Fatal(err)
	}
	defer res.Body.Close()
}

// An application presents an access token it stored, having kept the
// token, its type and its DPoP key, but not the configuration of the
// authorization server that issued it. Here a wallet that restarted polls
// for a deferred credential (OpenID4VCI 1.0 §9), which takes only the
// Credential Issuer. An application that can still build the Client or
// PublicClient that obtained the token uses its ProtectedResource
// instead, which also refuses another issuer's tokens.
func ExampleNewResourceClient() {
	var (
		accessToken      string        // stored sealed, along with the Credential Issuer it's for
		tokenType        string        // its TokenSet.TokenType
		dpopKey          crypto.Signer // the key the token is bound to, in the platform's key store
		deferredEndpoint string        // from that Credential Issuer's metadata
		deferredRequest  []byte        // the Deferred Credential Request
	)
	ctx := context.Background()
	transport, err := fapihttp.NewHTTPClient(fapihttp.RecommendedTransportConfig())
	if err != nil {
		log.Fatal(err)
	}
	walletKeys, err := keys.NewKeyManagerFromSigners([]keys.SignerSpec{
		{Purpose: keys.DPoPProofSigning, Algorithm: fapi.ES256, Signer: keys.HoldSigner(dpopKey)},
	}, keys.DeclareCustody(keys.KeyCustody{Durable: true}))
	if err != nil {
		log.Fatal(err)
	}
	rc, err := client.NewResourceClient(client.ResourceClientConfig{
		Algorithms:   client.Algorithms{DPoP: fapi.ES256},
		BearerTokens: client.BearerTokensRefused,
		Limits:       client.RecommendedLimits(),
		Assurance:    client.AssuranceProduction,
	}, client.ResourceClientDependencies{
		Keys:   walletKeys,
		HTTP:   transport,
		Clock:  client.SystemClock{},
		Random: rand.Reader,
	}, client.TokenSet{AccessToken: fapi.NewSecret(accessToken), TokenType: tokenType})
	if err != nil {
		log.Fatal(err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, deferredEndpoint, bytes.NewReader(deferredRequest))
	if err != nil {
		log.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := rc.Do(ctx, req)
	if err != nil {
		log.Fatal(err)
	}
	defer res.Body.Close()
}

// exampleKeepTokens stands in for the application's own session.
func exampleKeepTokens(http.ResponseWriter, client.TokenSet) {}

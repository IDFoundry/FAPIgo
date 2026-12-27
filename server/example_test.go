package server_test

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/keys/ephemeral"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/server/interactioncookie"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// WriteError writes any error a Server method returns as the OAuth
// error response (RFC 6749 §5.2) its *Error describes. An HTTP adapter
// uses NewError for a failure it detects itself, such as a grant_type
// it doesn't route; anything else becomes a generic 500.
func ExampleWriteError() {
	rec := httptest.NewRecorder()
	server.WriteError(rec, server.NewError(server.ErrorUnsupportedGrantType, http.StatusBadRequest, "grant_type must be authorization_code"))
	fmt.Println(rec.Code, rec.Header().Get("Content-Type"))
	fmt.Println(strings.TrimSpace(rec.Body.String()))

	rec = httptest.NewRecorder()
	server.WriteError(rec, errors.New("database unreachable"))
	fmt.Println(rec.Code)
	// Output:
	// 400 application/json
	// {"error":"unsupported_grant_type","error_description":"grant_type must be authorization_code"}
	// 500
}

// Metadata.WriteJSON serves the discovery document. Serve it at the
// issuer plus "/.well-known/openid-configuration", where client.Discover
// looks for it.
func ExampleMetadata_WriteJSON() {
	// In a handler: srv.Metadata(r.Context()).WriteJSON(w).
	var md server.Metadata
	md.ResponseTypesSupported = []string{"code"}

	rec := httptest.NewRecorder()
	md.WriteJSON(rec)
	fmt.Println(rec.Code, rec.Header().Get("Content-Type"))
	// Output:
	// 200 application/json
}

// Server.VerifyIDTokenHint reads an id_token_hint outside the
// authorization flow — here, an RP-Initiated Logout endpoint ending the
// hinted user's session. The hint may be expired, so the subject says
// whose session to end, never that anyone is logged in.
func ExampleServer_VerifyIDTokenHint() {
	var srv *server.Server // from server.New
	logout := func(w http.ResponseWriter, r *http.Request) {
		clientID := fapi.ClientID(r.FormValue("client_id"))
		if clientID == "" {
			http.Error(w, "client_id is required", http.StatusBadRequest)
			return
		}
		subject, err := srv.VerifyIDTokenHint(r.Context(), r.FormValue("id_token_hint"), clientID)
		if err != nil {
			server.WriteError(w, err)
			return
		}
		endSessionsOf(subject) // the application's own session store
		w.WriteHeader(http.StatusNoContent)
	}
	http.HandleFunc("/logout", logout)
}

// New takes every dependency explicitly, with no defaults. This is the
// development wiring GETTING_STARTED.md walks through: in-memory stores
// (storage/memstore) and generated signing keys (keys/ephemeral). New
// accepts those only under AssuranceDevelopment, which isn't FAPI 2.0
// conformant. A deployment sets AssuranceProduction and a Deployment,
// with durable stores (the sqlstore module), keys held in a KMS or HSM
// (keys.NewKeyManagerFromSigners with keys.DeclareCustody) and an audit
// sink: docs/PRODUCTION_CHECKLIST.md lists everything that changes.
func ExampleNew() {
	issuer, err := fapi.ParseIssuerURL("https://as.example.com")
	if err != nil {
		log.Fatal(err)
	}
	endpoint := func(path string) fapi.URL {
		u, err := fapi.ParseEndpointURL("https://as.example.com" + path)
		if err != nil {
			log.Fatal(err)
		}
		return u
	}
	cfg := server.Config{
		Issuer: issuer,
		Endpoints: server.Endpoints{
			Authorization:              endpoint("/authorize"),
			Token:                      endpoint("/token"),
			PushedAuthorizationRequest: endpoint("/par"),
			JWKS:                       endpoint("/jwks"),
		},
		Profile:    server.ProfileFAPISecurity,
		Algorithms: server.RecommendedAlgorithms(),
		Limits:     server.RecommendedLimits(),
		Assurance:  server.AssuranceDevelopment,
		Subjects:   server.PublicSubjects(),
	}

	registered, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID:                       "demo-client",
		RedirectURIs:             []fapi.RegisteredRedirectURI{"https://rp.example.com/callback"},
		ClientAssertionAlgorithm: fapi.ES256,
		AllowedScopes:            []string{"openid", "accounts"},
	})
	if err != nil {
		log.Fatal(err)
	}
	// Each client's public keys, as it registered them: a kid is only
	// ever looked up within the requesting client's own keys.
	clientKeys, err := keys.NewStaticClientKeys(map[fapi.ClientID]keys.ClientKeyMaterial{
		"demo-client": {JWKS: []byte(demoClientJWKS)},
	})
	if err != nil {
		log.Fatal(err)
	}
	keyManager, err := ephemeral.NewKeyManager(map[keys.SigningPurpose]fapi.SignatureAlgorithm{
		keys.AccessTokenSigning: fapi.ES256,
		keys.IDTokenSigning:     fapi.ES256,
	})
	if err != nil {
		log.Fatal(err)
	}
	// JWT access tokens (RFC 9068), which a resource server verifies
	// against this server's published keys.
	accessTokens, err := server.NewJWTAccessTokens(keyManager, fapi.ES256)
	if err != nil {
		log.Fatal(err)
	}

	transactions := memstore.NewTransactionStore()
	srv, err := server.New(cfg, server.Dependencies{
		Clients:      memstore.NewClientRepository([]storage.RegisteredClient{registered}),
		Transactions: transactions,
		// Read before the authorization endpoint writes anything, so an
		// unknown, expired, used or another client's request_uri leaves
		// no record in Replay (docs/guides/par.md).
		PushedRequestLookup: memstore.NewPushedRequestLookup(transactions),
		Grants:              memstore.NewGrantStore(),
		Replay:              memstore.NewReplayStore(),
		ClientKeys:          clientKeys,
		Keys:                keyManager,
		AccessTokens:        accessTokens,
		// What a reused authorization code, and RevokeGrant, revoke.
		Revocation: memstore.NewRevocationStore(),
		// No client authenticates with a CA-issued certificate.
		ClientCertificateTrust: server.NoPKIClientAuthentication{},
		// DPoP server nonces (RFC 9449 §8).
		Nonces: memstore.NewNonceStore(),
		Clock:  server.SystemClock{},
		Random: rand.Reader,
	})
	if err != nil {
		log.Fatal(err)
	}

	md := srv.Metadata(context.Background())
	fmt.Println(md.Issuer)
	fmt.Println(md.PushedAuthorizationRequestEndpoint)
	// Output:
	// https://as.example.com
	// https://as.example.com/par
}

// The pushed authorization request endpoint (RFC 9126), where every
// authorization starts. PushAuthorizationRequestFromHTTP reads the whole
// request: the form, the client's DPoP proof, attestation headers and
// TLS certificate. The result's WriteJSON answers 201 with the
// request_uri the client then sends the browser to the authorization
// endpoint with.
func ExampleServer_PushAuthorizationRequest() {
	var srv *server.Server // from server.New
	par := func(w http.ResponseWriter, r *http.Request) {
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
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /par", par)
}

// The authorization endpoint redeems the client's pushed request, then
// hands the interaction to the application's own sign-in and consent
// page. interactioncookie binds the interaction to this browser in an
// encrypted cookie, and returns the tag the page's form sends back to
// the handler in ExampleServer_CompleteAuthorization. Serve every page of
// the interaction with AuthorizationPageHeaders.
func ExampleServer_BeginAuthorization() {
	var srv *server.Server               // from server.New
	var cookie *interactioncookie.Cookie // from interactioncookie.New
	authorize := func(w http.ResponseWriter, r *http.Request) {
		req, err := server.BeginAuthorizationRequestFromHTTP(r)
		if err != nil {
			// A local page, never a redirect: nothing here says where to.
			http.Error(w, "invalid authorization request", http.StatusBadRequest)
			return
		}
		action, err := srv.BeginAuthorization(r.Context(), req)
		if err != nil {
			http.Error(w, "server error", http.StatusInternalServerError)
			return
		}
		switch a := action.(type) {
		case server.InteractionRequired:
			// The cookie expires with the handle: pass the time by the
			// server's own clock (Dependencies.Clock).
			tag, err := cookie.Set(w, a, time.Now())
			if err != nil {
				http.Error(w, "server error", http.StatusInternalServerError)
				return
			}
			// a.Interaction says which client asks for what; the page's
			// form carries tag as interactioncookie.FormField.
			exampleRenderSignIn(w, a.Interaction, tag)
		case server.LocalErrorResponse:
			// The code and public description only: Error() carries
			// internal causes.
			a.Error.WriteText(w)
		default:
			// An outcome a later release adds, for an option this
			// server hasn't turned on.
			http.Error(w, "server error", http.StatusInternalServerError)
		}
	}
	mux := http.NewServeMux()
	mux.Handle("GET /authorize", server.AuthorizationPageHeaders(http.HandlerFunc(authorize)))
}

// The sign-in form's handler completes the interaction
// ExampleServer_BeginAuthorization began. Authenticating the user is the
// application's own. Until they have, the only result is DenyLocally,
// which ends the interaction without sending the browser to the client
// (RFC 9700 §4.11.2). Once they have, it is Authorize, or Deny if they
// decline. A successful completion redirects with 303, never 307, so the
// browser doesn't resend the form to the client.
func ExampleServer_CompleteAuthorization() {
	var srv *server.Server               // from server.New
	var cookie *interactioncookie.Cookie // from interactioncookie.New
	decide := func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "malformed form", http.StatusBadRequest)
			return
		}
		handle, interaction, err := cookie.Read(r, time.Now(), r.PostForm.Get(interactioncookie.FormField))
		if errors.Is(err, interactioncookie.ErrNoInteraction) {
			http.Error(w, "no sign-in is in progress in this browser", http.StatusBadRequest)
			return
		}
		if err != nil {
			http.Error(w, "server error", http.StatusInternalServerError)
			return
		}

		result := server.DenyLocally("cancelled before signing in")
		// The application's own authentication. When
		// interaction.RequiredSubject names a user, it must be that one.
		userID, authenticatedAt, signedIn := exampleSignIn(r)
		switch {
		case signedIn && r.PostForm.Get("decision") == "approve":
			subjectID, err := server.NewSubjectID(userID) // a stable identifier, not an email address
			if err != nil {
				http.Error(w, "server error", http.StatusInternalServerError)
				return
			}
			subject, err := server.NewAuthenticatedSubject(subjectID)
			if err != nil {
				http.Error(w, "server error", http.StatusInternalServerError)
				return
			}
			// When the user actually authenticated, never time.Now() for
			// an existing session: the client's max_age is checked
			// against it.
			auth, err := server.NewAuthenticationContext(authenticatedAt, "", []string{"pwd"})
			if err != nil {
				http.Error(w, "server error", http.StatusInternalServerError)
				return
			}
			result = server.Authorize(subject, auth, server.GrantedAuthorization{
				Scope: interaction.Scope, // what the user approved: here, all the client asked for
			})
		case signedIn:
			result = server.Deny("the user declined")
		}

		cookie.Clear(w)
		outcome, err := srv.CompleteAuthorization(r.Context(), server.CompleteAuthorizationRequest{Handle: handle, Result: result})
		if err != nil {
			http.Error(w, "server error", http.StatusInternalServerError)
			return
		}
		switch o := outcome.(type) {
		case server.AuthorizationRedirect:
			http.Redirect(w, r, o.Destination().String(), http.StatusSeeOther)
		case server.AuthorizationLocalError:
			o.Error.WriteText(w)
		}
	}
	mux := http.NewServeMux()
	// The cookie binds the interaction to the browser; the form still
	// needs a CSRF defence of its own.
	mux.Handle("POST /authorize", server.AuthorizationPageHeaders(
		http.NewCrossOriginProtection().Handler(http.HandlerFunc(decide))))
}

// The token endpoint reads the request once, routes it by grant_type and
// writes the token response with the result's WriteJSON. Client
// authentication, the DPoP proof or certificate binding, and PKCE are
// all checked by the exchange itself.
func ExampleServer_ExchangeAuthorizationCode() {
	var srv *server.Server // from server.New
	token := func(w http.ResponseWriter, r *http.Request) {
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
		default:
			err = server.NewError(server.ErrorUnsupportedGrantType, http.StatusBadRequest, "")
		}
		if err != nil {
			server.WriteError(w, err)
			return
		}
		result.WriteJSON(w)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /token", token)
}

func endSessionsOf(string) {}

// The application's own sign-in page and authentication, for the
// examples above.
func exampleRenderSignIn(http.ResponseWriter, server.InteractionRequest, string) {}
func exampleSignIn(*http.Request) (userID string, authenticatedAt time.Time, ok bool) {
	return "", time.Time{}, false
}

// demoClientJWKS is the JWK Set demo-client registered: its public key
// only.
const demoClientJWKS = `{"keys":[{"kty":"EC","crv":"P-256","alg":"ES256","use":"sig","kid":"demo-client-1",` +
	`"x":"y987Q232lnUU7jCNCd8OLwvqgTV-lbqC6Y-TvP8Ci-4","y":"RzUV2qXs2QwMdmWdujVjFugdf2IXS-_azHD8tQ67LYo"}]}`

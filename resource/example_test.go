package resource_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"

	"go.idfoundry.dev/fapigo/resource"
)

// A resource server answers a request it refuses with the error's
// WriteJSON: the status, an RFC 6750 WWW-Authenticate challenge and the
// JSON body. Verify's own errors are already *Error values; NewError is
// for a refusal the resource server decides itself.
func ExampleNewError() {
	rec := httptest.NewRecorder()
	resource.NewError(resource.ErrorInvalidToken, http.StatusUnauthorized, "the access token has expired").WriteJSON(rec)
	fmt.Println(rec.Code)
	fmt.Println(rec.Header().Get("WWW-Authenticate"))
	fmt.Println(strings.TrimSpace(rec.Body.String()))
	// Output:
	// 401
	// Bearer error="invalid_token"
	// {"error":"invalid_token","error_description":"the access token has expired"}
}

// A protected API's handler verifies each request with Verify, which
// needs the whole request (its method, URL, Authorization and DPoP
// headers and TLS certificate) to check the token's sender constraint:
// VerifyRequestFromHTTP takes all of it from r. A refusal is written with
// WriteError, which sends the status and the WWW-Authenticate challenge
// the client needs. The API then authorizes the call itself, from what
// the token says.
func ExampleVerifier_Verify() {
	var verifier *resource.Verifier // from resource.NewVerifier, or serverresource.NewVerifier
	accounts := func(w http.ResponseWriter, r *http.Request) {
		authz, err := verifier.Verify(r.Context(), resource.VerifyRequestFromHTTP(r))
		if err != nil {
			resource.WriteError(w, err)
			return
		}
		// A client credentials token names no user: authorize anything
		// that belongs to one by EndUser, never by InternalSubject alone.
		user, ok := authz.EndUser()
		if !ok || !slices.Contains(authz.Scopes, "accounts") {
			resource.WriteError(w, resource.NewInsufficientScopeError(authz, "the access token doesn't grant this user's accounts"))
			return
		}
		authz.SetDPoPNonce(w.Header()) // the client's next DPoP proof carries it
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(exampleAccountsOf(user))
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /accounts", accounts)
}

// exampleAccountsOf stands in for the API's own data.
func exampleAccountsOf(string) []string { return nil }

package server_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.idfoundry.dev/fapigo/server"
)

// TestFromHTTPRefusesOtherMethods: the token, PAR, CIBA and revocation
// endpoints take a POST only, and a DPoP proof presented there is checked
// as a POST's whatever the request was, so every constructor reading
// those requests refuses another method.
// BeginAuthorizationRequestFromHTTP reads any other method's query
// instead.
func TestFromHTTPRefusesOtherMethods(t *testing.T) {
	for name, read := range formConstructors() {
		if name == "BeginAuthorizationRequestFromHTTP" {
			continue
		}
		for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodPatch, http.MethodDelete, "post"} {
			r := httptest.NewRequest(method, "https://as.example.com/token", strings.NewReader("grant_type=client_credentials"))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			checkServerError(t, read(r), server.ErrorInvalidRequest, http.StatusBadRequest)
		}
	}
}

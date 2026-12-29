package server

import (
	"encoding/json"
	"testing"
)

// TestRequestsAuthorizationDetails: a request carries authorization
// details when the parameter is an array of at least one, and not when
// it's absent, empty, null or anything else.
func TestRequestsAuthorizationDetails(t *testing.T) {
	for value, want := range map[string]bool{
		`[{"type":"payment"}]`: true,
		`[{},{}]`:              true,
		`[]`:                   false,
		`null`:                 false,
		`{"type":"payment"}`:   false,
		`"payment"`:            false,
		``:                     false,
	} {
		params := map[string]json.RawMessage{authorizationDetailsParameter: json.RawMessage(value)}
		if got := requestsAuthorizationDetails(params); got != want {
			t.Errorf("authorization_details %q: %t, want %t", value, got, want)
		}
	}
	if requestsAuthorizationDetails(map[string]json.RawMessage{"scope": json.RawMessage(`"accounts"`)}) {
		t.Error("a request without the parameter carries details")
	}
}

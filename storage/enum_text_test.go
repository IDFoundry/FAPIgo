package storage_test

import (
	"testing"

	"go.idfoundry.dev/fapigo/internal/enumtext/enumtexttest"
	"go.idfoundry.dev/fapigo/storage"
)

// TestEnumsAreWrittenByName: every enum of this package is written by
// name, as JSON, as a map key and as text, and is read back from its
// name and from the number a release before v0.103.0 wrote. The numbers
// are listed here so that reordering the constants fails: a store may
// hold them.
func TestEnumsAreWrittenByName(t *testing.T) {
	t.Run("ClientAuthMethod", func(t *testing.T) {
		enumtexttest.Check(t, []enumtexttest.Case[storage.ClientAuthMethod]{
			{Value: storage.ClientAuthMethodPrivateKeyJWT, Number: 0, Name: "private_key_jwt"},
			{Value: storage.ClientAuthMethodSelfSignedTLSClientAuth, Number: 1, Name: "self_signed_tls_client_auth"},
			{Value: storage.ClientAuthMethodTLSClientAuth, Number: 2, Name: "tls_client_auth"},
			{Value: storage.ClientAuthMethodTLSClientAuthSANDNS, Number: 3, Name: "tls_client_auth_san_dns"},
			{Value: storage.ClientAuthMethodTLSClientAuthSANURI, Number: 4, Name: "tls_client_auth_san_uri"},
			{Value: storage.ClientAuthMethodTLSClientAuthSANIP, Number: 5, Name: "tls_client_auth_san_ip"},
			{Value: storage.ClientAuthMethodTLSClientAuthSANEmail, Number: 6, Name: "tls_client_auth_san_email"},
			{Value: storage.ClientAuthMethodAttestation, Number: 7, Name: "attest_jwt_client_auth"},
		})
	})
	t.Run("SenderConstrain", func(t *testing.T) {
		enumtexttest.Check(t, []enumtexttest.Case[storage.SenderConstrain]{
			{Value: storage.SenderConstrainDPoP, Number: 0, Name: "dpop"}, {Value: storage.SenderConstrainMTLS, Number: 1, Name: "mtls"},
		})
	})
	t.Run("ApplicationType", func(t *testing.T) {
		enumtexttest.Check(t, []enumtexttest.Case[storage.ApplicationType]{
			{Value: storage.ApplicationTypeWeb, Number: 0, Name: "web"}, {Value: storage.ApplicationTypeNative, Number: 1, Name: "native"},
		})
	})
	t.Run("BackchannelTokenDeliveryMode", func(t *testing.T) {
		enumtexttest.Check(t, []enumtexttest.Case[storage.BackchannelTokenDeliveryMode]{
			{Value: storage.BackchannelTokenDeliveryModePoll, Number: 0, Name: "poll"}, {Value: storage.BackchannelTokenDeliveryModePing, Number: 1, Name: "ping"},
		})
	})
	t.Run("BackchannelAuthenticationStatus", func(t *testing.T) {
		enumtexttest.Check(t, []enumtexttest.Case[storage.BackchannelAuthenticationStatus]{
			{Value: storage.BackchannelAuthenticationPending, Number: 1, Name: "pending"},
			{Value: storage.BackchannelAuthenticationApproved, Number: 2, Name: "approved"},
			{Value: storage.BackchannelAuthenticationDenied, Number: 3, Name: "denied"},
			{Value: storage.BackchannelAuthenticationAuthenticationFailed, Number: 4, Name: "authentication_failed"},
		})
	})
}

// TestParseBackchannelAuthenticationStatus: a status is parsed from its
// exact name, and nothing else.
func TestParseBackchannelAuthenticationStatus(t *testing.T) {
	if got, err := storage.ParseBackchannelAuthenticationStatus("denied"); err != nil || got != storage.BackchannelAuthenticationDenied {
		t.Fatalf(`ParseBackchannelAuthenticationStatus("denied") = %v, %v`, got, err)
	}
	for _, name := range []string{"", "Denied", "denied ", "expired"} {
		if got, err := storage.ParseBackchannelAuthenticationStatus(name); err == nil {
			t.Errorf("ParseBackchannelAuthenticationStatus(%q) = %v, want an error", name, got)
		}
	}
}

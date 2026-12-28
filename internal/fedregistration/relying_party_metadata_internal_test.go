package fedregistration

import (
	"encoding/json"
	"go.idfoundry.dev/fapigo/federation"
	"reflect"
	"strings"
	"testing"
)

// TestOpenIDRelyingPartyMetadataHasEveryParameterAutomaticRegistrationReads
// keeps OpenIDRelyingPartyMetadata in step with automatic registration:
// a parameter it starts reading needs a field an RP can publish it with.
func TestOpenIDRelyingPartyMetadataHasEveryParameterAutomaticRegistrationReads(t *testing.T) {
	published := jsonNames(reflect.TypeFor[federation.OpenIDRelyingPartyMetadata]())
	for name := range jsonNames(reflect.TypeFor[relyingPartyMetadata]()) {
		if !published[name] {
			t.Errorf("automatic registration reads %s, which OpenIDRelyingPartyMetadata has no field for", name)
		}
	}
}

// jsonNames is the JSON name of each of struct type t's fields.
func jsonNames(t reflect.Type) map[string]bool {
	names := map[string]bool{}
	for i := range t.NumField() {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		if name != "" && name != "-" {
			names[name] = true
		}
	}
	return names
}

// TestOpenIDRelyingPartyMetadataReachesAutomaticRegistration checks that
// the parameters for scopes, mutual TLS, encryption, CIBA and sectors
// are read, with their values, by automatic registration.
func TestOpenIDRelyingPartyMetadataReachesAutomaticRegistration(t *testing.T) {
	raw, err := json.Marshal(federation.OpenIDRelyingPartyMetadata{
		Scope:                                      "openid accounts",
		AuthorizationDetailsTypes:                  []string{"payment_initiation"},
		TLSClientAuthSubjectDN:                     "CN=rp.example.org",
		TLSClientAuthSANDNS:                        "rp.example.org",
		TLSClientAuthSANURI:                        "https://rp.example.org",
		TLSClientAuthSANIP:                         "192.0.2.1",
		TLSClientAuthSANEmail:                      "rp@example.org",
		TLSClientCertificateBoundAccessTokens:      true,
		IDTokenEncryptedResponseAlg:                "RSA-OAEP-256",
		IDTokenEncryptedResponseEnc:                "A256GCM",
		UserInfoEncryptedResponseAlg:               "ECDH-ES",
		UserInfoEncryptedResponseEnc:               "A128GCM",
		BackchannelTokenDeliveryMode:               "ping",
		BackchannelClientNotificationEndpoint:      "https://rp.example.org/ciba",
		BackchannelAuthenticationRequestSigningAlg: "PS256",
		SectorIdentifierURI:                        "https://rp.example.org/sector.json",
	})
	if err != nil {
		t.Fatal(err)
	}
	var got relyingPartyMetadata
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	deref := func(s *string) any {
		if s == nil {
			return nil
		}
		return *s
	}
	for _, c := range []struct {
		name      string
		got, want any
	}{
		{"scope", deref(got.Scope), "openid accounts"},
		{"authorization_details_types", got.AuthorizationDetailsTypes, []string{"payment_initiation"}},
		{"tls_client_auth_subject_dn", got.TLSClientAuthSubjectDN, "CN=rp.example.org"},
		{"tls_client_auth_san_dns", got.TLSClientAuthSANDNS, "rp.example.org"},
		{"tls_client_auth_san_uri", got.TLSClientAuthSANURI, "https://rp.example.org"},
		{"tls_client_auth_san_ip", got.TLSClientAuthSANIP, "192.0.2.1"},
		{"tls_client_auth_san_email", got.TLSClientAuthSANEmail, "rp@example.org"},
		{"tls_client_certificate_bound_access_tokens", got.TLSClientCertificateBoundAccessTokens, true},
		{"id_token_encrypted_response_alg", deref(got.IDTokenEncryptedResponseAlg), "RSA-OAEP-256"},
		{"id_token_encrypted_response_enc", deref(got.IDTokenEncryptedResponseEnc), "A256GCM"},
		{"userinfo_encrypted_response_alg", deref(got.UserInfoEncryptedResponseAlg), "ECDH-ES"},
		{"userinfo_encrypted_response_enc", deref(got.UserInfoEncryptedResponseEnc), "A128GCM"},
		{"backchannel_token_delivery_mode", got.BackchannelTokenDeliveryMode, "ping"},
		{"backchannel_client_notification_endpoint", got.BackchannelClientNotificationEndpoint, "https://rp.example.org/ciba"},
		{"backchannel_authentication_request_signing_alg", got.BackchannelAuthenticationRequestSigningAlg, "PS256"},
		{"sector_identifier_uri", got.SectorIdentifierURI, "https://rp.example.org/sector.json"},
	} {
		if !reflect.DeepEqual(c.got, c.want) {
			t.Errorf("%s: automatic registration read %v, want %v", c.name, c.got, c.want)
		}
	}
}

// TestOpenIDRelyingPartyMetadataLeavesOutUnsetParameters checks that an
// RP setting none of the parameters automatic registration treats as
// present when empty (scope, and the encryption pairs) publishes none
// of them.
func TestOpenIDRelyingPartyMetadataLeavesOutUnsetParameters(t *testing.T) {
	raw, err := json.Marshal(federation.OpenIDRelyingPartyMetadata{RedirectURIs: []string{"https://rp.example.org/callback"}})
	if err != nil {
		t.Fatal(err)
	}
	var got relyingPartyMetadata
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.Scope != nil || got.IDTokenEncryptedResponseAlg != nil || got.IDTokenEncryptedResponseEnc != nil ||
		got.UserInfoEncryptedResponseAlg != nil || got.UserInfoEncryptedResponseEnc != nil || got.AuthorizationDetailsTypes != nil {
		t.Errorf("automatic registration read parameters the RP didn't set: %s", raw)
	}
}

// TestOpenIDRelyingPartyMetadataSigningAlgorithmsReachAutomaticRegistration
// checks that every signing algorithm an RP can publish through
// OpenIDRelyingPartyMetadata is read, under the same name, by
// automatic registration's algorithm choice.
func TestOpenIDRelyingPartyMetadataSigningAlgorithmsReachAutomaticRegistration(t *testing.T) {
	raw, err := json.Marshal(federation.OpenIDRelyingPartyMetadata{
		TokenEndpointAuthSigningAlg:                "ES256",
		TokenEndpointAuthSigningAlgValuesSupported: []string{"ES256", "PS256"},
		IDTokenSignedResponseAlg:                   "ES512",
		IDTokenSigningAlgValuesSupported:           []string{"ES256", "ES512"},
		AuthorizationSignedResponseAlg:             "PS256",
		AuthorizationSigningAlgValuesSupported:     []string{"PS256", "EdDSA"},
		UserInfoSignedResponseAlg:                  "EdDSA",
		UserInfoSigningAlgValuesSupported:          []string{"EdDSA"},
		RequestObjectSigningAlg:                    "ES384",
		RequestObjectSigningAlgValuesSupported:     []string{"ES384", "ES256"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var got relyingPartyMetadata
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name      string
		got, want any
	}{
		{"token_endpoint_auth_signing_alg", got.TokenEndpointAuthSigningAlg, "ES256"},
		{"token_endpoint_auth_signing_alg_values_supported", got.TokenEndpointAuthSigningAlgValuesSupported, []string{"ES256", "PS256"}},
		{"id_token_signed_response_alg", got.IDTokenSignedResponseAlg, "ES512"},
		{"id_token_signing_alg_values_supported", got.IDTokenSigningAlgValuesSupported, []string{"ES256", "ES512"}},
		{"authorization_signed_response_alg", got.AuthorizationSignedResponseAlg, "PS256"},
		{"authorization_signing_alg_values_supported", got.AuthorizationSigningAlgValuesSupported, []string{"PS256", "EdDSA"}},
		{"userinfo_signed_response_alg", got.UserInfoSignedResponseAlg, "EdDSA"},
		{"userinfo_signing_alg_values_supported", got.UserInfoSigningAlgValuesSupported, []string{"EdDSA"}},
		{"request_object_signing_alg", got.RequestObjectSigningAlg, "ES384"},
		{"request_object_signing_alg_values_supported", got.RequestObjectSigningAlgValuesSupported, []string{"ES384", "ES256"}},
	} {
		if !reflect.DeepEqual(c.got, c.want) {
			t.Errorf("%s: automatic registration read %v, want %v", c.name, c.got, c.want)
		}
	}
}

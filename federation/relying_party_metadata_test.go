package federation_test

import (
	"encoding/json"
	"testing"

	"go.idfoundry.dev/fapigo/federation"
)

func TestOpenIDRelyingPartyMetadataJSONTags(t *testing.T) {
	meta := federation.OpenIDRelyingPartyMetadata{
		ClientRegistrationTypes:                    []string{"automatic"},
		RedirectURIs:                               []string{"https://rp.example.org/callback"},
		ResponseTypes:                              []string{"code"},
		GrantTypes:                                 []string{"authorization_code"},
		ApplicationType:                            "web",
		TokenEndpointAuthMethod:                    "private_key_jwt",
		TokenEndpointAuthSigningAlg:                "ES256",
		JWKS:                                       json.RawMessage(`{"keys":[]}`),
		SignedJWKSURI:                              "https://rp.example.org/signed_jwks.jose",
		IDTokenSignedResponseAlg:                   "ES256",
		RequireSignedRequestObject:                 true,
		RequestObjectSigningAlg:                    "ES256",
		AuthorizationSignedResponseAlg:             "ES256",
		UserInfoSignedResponseAlg:                  "ES256",
		IDTokenSigningAlgValuesSupported:           []string{"ES256", "ES512"},
		AuthorizationSigningAlgValuesSupported:     []string{"ES256"},
		UserInfoSigningAlgValuesSupported:          []string{"ES256"},
		RequestObjectSigningAlgValuesSupported:     []string{"ES256", "PS256"},
		Scope:                                      "openid accounts",
		AuthorizationDetailsTypes:                  []string{"payment_initiation"},
		TLSClientAuthSubjectDN:                     "CN=rp.example.org",
		TLSClientCertificateBoundAccessTokens:      true,
		IDTokenEncryptedResponseAlg:                "RSA-OAEP-256",
		IDTokenEncryptedResponseEnc:                "A256GCM",
		UserInfoEncryptedResponseAlg:               "RSA-OAEP-256",
		UserInfoEncryptedResponseEnc:               "A256GCM",
		BackchannelTokenDeliveryMode:               "ping",
		BackchannelClientNotificationEndpoint:      "https://rp.example.org/ciba",
		BackchannelAuthenticationRequestSigningAlg: "ES256",
		SectorIdentifierURI:                        "https://rp.example.org/sector.json",
		OrganizationName:                           "Example Org",
		ClientName:                                 "Example RP",
		LogoURI:                                    "https://rp.example.org/logo.png",
		Contacts:                                   []string{"admin@example.org"},
	}

	raw, err := json.Marshal(meta)
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}

	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("Unmarshal() error = %v", err)
	}

	wantKeys := []string{
		"client_registration_types", "redirect_uris", "response_types", "grant_types",
		"application_type", "token_endpoint_auth_method", "token_endpoint_auth_signing_alg",
		"jwks", "signed_jwks_uri", "id_token_signed_response_alg", "request_object_signing_alg", "require_signed_request_object",
		"authorization_signed_response_alg", "userinfo_signed_response_alg",
		"id_token_signing_alg_values_supported", "authorization_signing_alg_values_supported",
		"userinfo_signing_alg_values_supported", "request_object_signing_alg_values_supported",
		"scope", "authorization_details_types", "tls_client_auth_subject_dn", "tls_client_certificate_bound_access_tokens",
		"id_token_encrypted_response_alg", "id_token_encrypted_response_enc",
		"userinfo_encrypted_response_alg", "userinfo_encrypted_response_enc",
		"backchannel_token_delivery_mode", "backchannel_client_notification_endpoint",
		"backchannel_authentication_request_signing_alg", "sector_identifier_uri",
		"organization_name", "client_name", "logo_uri", "contacts",
	}
	for _, k := range wantKeys {
		if _, ok := got[k]; !ok {
			t.Errorf("marshaled JSON missing key %q", k)
		}
	}
	if len(got) != len(wantKeys) {
		t.Errorf("marshaled JSON has %d keys, want %d (extra or missing fields): %v", len(got), len(wantKeys), got)
	}
}

func TestOpenIDRelyingPartyMetadataOmitsEmptyFields(t *testing.T) {
	raw, err := json.Marshal(federation.OpenIDRelyingPartyMetadata{
		ClientRegistrationTypes: []string{"automatic"},
	})
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("Unmarshal() error = %v", err)
	}
	if len(got) != 1 {
		t.Errorf("marshaled JSON = %v, want exactly one key (client_registration_types)", got)
	}
}

func TestOpenIDRelyingPartyMetadataJWKSAndJWKSURIRoundTrip(t *testing.T) {
	meta := federation.OpenIDRelyingPartyMetadata{JWKSURI: "https://rp.example.org/jwks.json"}
	raw, err := json.Marshal(meta)
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("Unmarshal() error = %v", err)
	}
	if _, ok := got["jwks"]; ok {
		t.Error("jwks present when only JWKSURI was set")
	}
	if got["jwks_uri"] != "https://rp.example.org/jwks.json" {
		t.Errorf("jwks_uri = %v, want the set URI", got["jwks_uri"])
	}
}

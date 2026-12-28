package fedregistration_test

import (
	"fmt"
	"testing"

	"go.idfoundry.dev/fapigo/internal/fedregistration"
)

// TestAutomaticRegistrationRefusalsNameTheMetadataParameter: each
// refusal storage.NewRegisteredClient makes of what an RP published
// reaches OnResolutionFailure with the metadata parameter after the
// storage.RegisteredClientConfig field it was read from, so an operator
// can tell the RP what to correct. A field's name inside a value the RP
// chose is left as the RP wrote it.
func TestAutomaticRegistrationRefusalsNameTheMetadataParameter(t *testing.T) {
	const cb = "https://rp.example.org/cb"
	for name, tc := range map[string]struct {
		cfg   fedregistration.AutomaticRegistrationConfig
		extra map[string]any
		want  string
	}{
		"redirect URI with a fragment": {
			cfg:   validAutomaticRegistrationConfig(),
			extra: map[string]any{"redirect_uris": []string{cb, "https://rp.example.org/RegisteredClientConfig.ExpectedSANIP#x"}},
			want:  `RegisteredClientConfig.RedirectURIs[1] (redirect_uris[1]) "https://rp.example.org/RegisteredClientConfig.ExpectedSANIP#x" has a fragment, which a redirect URI must not (RFC 6749 §3.1.2)`,
		},
		"redirect URI naming a response parameter": {
			cfg:   validAutomaticRegistrationConfig(),
			extra: map[string]any{"redirect_uris": []string{cb + "?state=x"}},
			want:  `RegisteredClientConfig.RedirectURIs[0] (redirect_uris[0]) "https://rp.example.org/cb?state=x": its query names "state", which the authorization response adds (RFC 6749 §3.1.2)`,
		},
		"redirect URI not written as sent": {
			cfg:   validAutomaticRegistrationConfig(),
			extra: map[string]any{"redirect_uris": []string{"https://RP.example.org/cb"}},
			want:  `RegisteredClientConfig.RedirectURIs[0] (redirect_uris[0]) "https://RP.example.org/cb": fapi: redirect URI must be written exactly as it is sent, "https://rp.example.org/cb": percent-encode any character RFC 3986 doesn't allow, and write the scheme and host in lowercase`,
		},
		"SAN IP that isn't an address": {
			cfg: validAutomaticRegistrationConfig(),
			extra: map[string]any{
				"token_endpoint_auth_method": "tls_client_auth_san_ip", "token_endpoint_auth_signing_alg": nil,
				"tls_client_auth_san_ip": "rp.example.org",
			},
			want: `RegisteredClientConfig.ExpectedSANIP (tls_client_auth_san_ip) "rp.example.org" is not an IP address`,
		},
		"signed request objects required with no algorithm": {
			cfg:   validAutomaticRegistrationConfig(),
			extra: map[string]any{"require_signed_request_object": true},
			want:  `RegisteredClientConfig.RequestObjectAlgorithm (request_object_signing_alg) is required when RegisteredClientConfig.RequireSignedRequestObject (require_signed_request_object) is set`,
		},
		"ping without a notification endpoint": {
			cfg:   grantsConfig(),
			extra: cibaMetadata(map[string]any{"backchannel_token_delivery_mode": "ping"}),
			want:  `RegisteredClientConfig.BackchannelClientNotificationEndpoint (backchannel_client_notification_endpoint) is required when RegisteredClientConfig.BackchannelTokenDeliveryMode (backchannel_token_delivery_mode) is BackchannelTokenDeliveryModePing`,
		},
		"poll with a notification endpoint": {
			cfg:   grantsConfig(),
			extra: cibaMetadata(map[string]any{"backchannel_client_notification_endpoint": "https://rp.example.org/notify"}),
			want:  `RegisteredClientConfig.BackchannelClientNotificationEndpoint (backchannel_client_notification_endpoint) must not be set when RegisteredClientConfig.BackchannelTokenDeliveryMode (backchannel_token_delivery_mode) is BackchannelTokenDeliveryModePoll`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := setupAutomaticRegistrationFixture(t, rpMetadataWith(t, tc.extra))
			_, failure := resolveWith(t, f, tc.cfg)
			want := fmt.Sprintf("federation: %q: storage: client %q: %s", f.rpID, f.rpID, tc.want)
			if failure == nil || failure.Error() != want {
				t.Errorf("registration failure = %v\nwant %s", failure, want)
			}
		})
	}
}

package storage

import (
	"strings"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
)

// TestNewRegisteredClientErrorsNameTheField: each of NewRegisteredClient's
// refusals names the field at fault by its Go path from
// RegisteredClientConfig, after the client's ID, and an element of a
// list by its index there.
func TestNewRegisteredClientErrorsNameTheField(t *testing.T) {
	notify, err := fapi.ParseEndpointURL("https://rp.example/notify")
	if err != nil {
		t.Fatal(err)
	}
	const client = `storage: client "rp": `
	for name, tc := range map[string]struct {
		mutate func(*RegisteredClientConfig)
		want   string
	}{
		"ID": {func(c *RegisteredClientConfig) { c.ID = "" }, "storage: RegisteredClientConfig.ID is required"},
		"RedirectURIs": {
			func(c *RegisteredClientConfig) { c.RedirectURIs = nil },
			client + "RegisteredClientConfig.RedirectURIs is required unless RegisteredClientConfig.BackchannelAuthenticationRequestAlgorithm (CIBA) or RegisteredClientConfig.AllowsClientCredentialsGrant is set",
		},
		"Display.Name": {
			func(c *RegisteredClientConfig) { c.Display.Name = "a\x00b" },
			client + "RegisteredClientConfig.Display.Name: client name contains control character",
		},
		"ClientAuthMethod not listed": {
			func(c *RegisteredClientConfig) {
				c.ClientAuthMethod = ClientAuthMethodTLSClientAuth
				c.ClientAuthMethods = []ClientAuthMethod{ClientAuthMethodPrivateKeyJWT}
			},
			client + "RegisteredClientConfig.ClientAuthMethod is not among RegisteredClientConfig.ClientAuthMethods",
		},
		"ClientAuthMethod invalid": {
			func(c *RegisteredClientConfig) { c.ClientAuthMethod = 99 },
			client + "RegisteredClientConfig.ClientAuthMethod is 99, not a ClientAuthMethod",
		},
		"ClientAuthMethods[2] invalid": {
			func(c *RegisteredClientConfig) {
				c.ClientAuthMethods = []ClientAuthMethod{ClientAuthMethodPrivateKeyJWT, ClientAuthMethodPrivateKeyJWT, 99}
			},
			client + "RegisteredClientConfig.ClientAuthMethods[2] is 99, not a ClientAuthMethod",
		},
		"ClientAssertionAlgorithm not listed": {
			func(c *RegisteredClientConfig) { c.ClientAssertionAlgorithms = []fapi.SignatureAlgorithm{fapi.PS256} },
			client + "RegisteredClientConfig.ClientAssertionAlgorithm is not among RegisteredClientConfig.ClientAssertionAlgorithms",
		},
		"no client assertion algorithm": {
			func(c *RegisteredClientConfig) { c.ClientAssertionAlgorithm = 0 },
			client + "RegisteredClientConfig.ClientAssertionAlgorithm or RegisteredClientConfig.ClientAssertionAlgorithms is required for private_key_jwt",
		},
		"ClientAssertionAlgorithm invalid": {
			func(c *RegisteredClientConfig) { c.ClientAssertionAlgorithm = 99 },
			client + "RegisteredClientConfig.ClientAssertionAlgorithm is 99, not a fapi.SignatureAlgorithm",
		},
		"ClientAssertionAlgorithms[2] invalid": {
			func(c *RegisteredClientConfig) {
				c.ClientAssertionAlgorithm = 0
				c.ClientAssertionAlgorithms = []fapi.SignatureAlgorithm{fapi.ES256, fapi.ES256, 99}
			},
			client + "RegisteredClientConfig.ClientAssertionAlgorithms[2] is 99, not a fapi.SignatureAlgorithm",
		},
		"ExpectedSubjectDN": {
			func(c *RegisteredClientConfig) { c.ClientAuthMethod = ClientAuthMethodTLSClientAuth },
			client + "RegisteredClientConfig.ExpectedSubjectDN is required for tls_client_auth",
		},
		"ExpectedSubjectDN invalid": {
			func(c *RegisteredClientConfig) {
				c.ClientAuthMethod = ClientAuthMethodTLSClientAuth
				c.ExpectedSubjectDN = "CN=client, O=Example"
			},
			client + `RegisteredClientConfig.ExpectedSubjectDN: there is a space beside the attribute type in " O": write none around ",", "+" or "="`,
		},
		"ExpectedSANIP required": {
			func(c *RegisteredClientConfig) { c.ClientAuthMethod = ClientAuthMethodTLSClientAuthSANIP },
			client + "RegisteredClientConfig.ExpectedSANIP is required for tls_client_auth_san_ip",
		},
		"ExpectedSANIP invalid": {
			func(c *RegisteredClientConfig) {
				c.ClientAuthMethod = ClientAuthMethodTLSClientAuthSANIP
				c.ExpectedSANIP = "not-an-ip"
			},
			client + `RegisteredClientConfig.ExpectedSANIP "not-an-ip" is not an IP address`,
		},
		"ExpectedAttesterIssuer": {
			func(c *RegisteredClientConfig) { c.ClientAuthMethod = ClientAuthMethodAttestation },
			client + "RegisteredClientConfig.ExpectedAttesterIssuer is required for attest_jwt_client_auth",
		},
		"ClientAttestationAlgorithm required": {
			func(c *RegisteredClientConfig) {
				c.ClientAuthMethod = ClientAuthMethodAttestation
				c.ExpectedAttesterIssuer = "https://attester.example"
			},
			client + "RegisteredClientConfig.ClientAttestationAlgorithm is required for attest_jwt_client_auth",
		},
		"ClientAttestationAlgorithm invalid": {
			func(c *RegisteredClientConfig) {
				c.ClientAuthMethod = ClientAuthMethodAttestation
				c.ExpectedAttesterIssuer = "https://attester.example"
				c.ClientAttestationAlgorithm = 99
			},
			client + "RegisteredClientConfig.ClientAttestationAlgorithm is 99, not a fapi.SignatureAlgorithm",
		},
		"RequestObjectAlgorithm required": {
			func(c *RegisteredClientConfig) { c.RequireSignedRequestObject = true },
			client + "RegisteredClientConfig.RequestObjectAlgorithm is required when RegisteredClientConfig.RequireSignedRequestObject is set",
		},
		"RequestObjectAlgorithm invalid": {
			func(c *RegisteredClientConfig) { c.RequestObjectAlgorithm = 99 },
			client + "RegisteredClientConfig.RequestObjectAlgorithm is 99, not a fapi.SignatureAlgorithm",
		},
		"SenderConstrain": {
			func(c *RegisteredClientConfig) { c.SenderConstrain = 9 },
			client + "RegisteredClientConfig.SenderConstrain is 9, not a SenderConstrain",
		},
		"BackchannelAuthenticationRequestAlgorithm": {
			func(c *RegisteredClientConfig) { c.BackchannelAuthenticationRequestAlgorithm = 99 },
			client + "RegisteredClientConfig.BackchannelAuthenticationRequestAlgorithm is 99, not a fapi.SignatureAlgorithm",
		},
		"BackchannelClientNotificationEndpoint for poll": {
			func(c *RegisteredClientConfig) { c.BackchannelClientNotificationEndpoint = notify },
			client + "RegisteredClientConfig.BackchannelClientNotificationEndpoint must not be set when RegisteredClientConfig.BackchannelTokenDeliveryMode is BackchannelTokenDeliveryModePoll",
		},
		"ping without CIBA": {
			func(c *RegisteredClientConfig) { c.BackchannelTokenDeliveryMode = BackchannelTokenDeliveryModePing },
			client + "RegisteredClientConfig.BackchannelAuthenticationRequestAlgorithm, which permits the client to use CIBA, is required when RegisteredClientConfig.BackchannelTokenDeliveryMode is BackchannelTokenDeliveryModePing",
		},
		"BackchannelClientNotificationEndpoint for ping": {
			func(c *RegisteredClientConfig) {
				c.BackchannelAuthenticationRequestAlgorithm = fapi.ES256
				c.BackchannelTokenDeliveryMode = BackchannelTokenDeliveryModePing
			},
			client + "RegisteredClientConfig.BackchannelClientNotificationEndpoint is required when RegisteredClientConfig.BackchannelTokenDeliveryMode is BackchannelTokenDeliveryModePing",
		},
		"BackchannelTokenDeliveryMode": {
			func(c *RegisteredClientConfig) { c.BackchannelTokenDeliveryMode = 9 },
			client + "RegisteredClientConfig.BackchannelTokenDeliveryMode is 9, not a BackchannelTokenDeliveryMode",
		},
		"IDTokenEncryption pair": {
			func(c *RegisteredClientConfig) { c.IDTokenEncryptionKeyManagement = fapi.ECDHESA256KW },
			client + "RegisteredClientConfig.IDTokenEncryptionKeyManagement and RegisteredClientConfig.IDTokenEncryptionContentEncryption must both be set, or both left zero",
		},
		"IDTokenEncryptionKeyManagement": {
			func(c *RegisteredClientConfig) {
				c.IDTokenEncryptionKeyManagement, c.IDTokenEncryptionContentEncryption = 99, fapi.A256GCM
			},
			client + "RegisteredClientConfig.IDTokenEncryptionKeyManagement is 99, not a fapi.KeyManagementAlgorithm",
		},
		"IDTokenEncryptionContentEncryption": {
			func(c *RegisteredClientConfig) {
				c.IDTokenEncryptionKeyManagement, c.IDTokenEncryptionContentEncryption = fapi.ECDHESA256KW, 99
			},
			client + "RegisteredClientConfig.IDTokenEncryptionContentEncryption is 99, not a fapi.ContentEncryptionAlgorithm",
		},
		"UserInfoEncryption pair": {
			func(c *RegisteredClientConfig) { c.UserInfoEncryptionContentEncryption = fapi.A256GCM },
			client + "RegisteredClientConfig.UserInfoEncryptionKeyManagement and RegisteredClientConfig.UserInfoEncryptionContentEncryption must both be set, or both left zero",
		},
		"UserInfoEncryptionKeyManagement": {
			func(c *RegisteredClientConfig) {
				c.UserInfoEncryptionKeyManagement, c.UserInfoEncryptionContentEncryption = 99, fapi.A256GCM
			},
			client + "RegisteredClientConfig.UserInfoEncryptionKeyManagement is 99, not a fapi.KeyManagementAlgorithm",
		},
		"UserInfoEncryptionContentEncryption": {
			func(c *RegisteredClientConfig) {
				c.UserInfoEncryptionKeyManagement, c.UserInfoEncryptionContentEncryption = fapi.ECDHESA256KW, 99
			},
			client + "RegisteredClientConfig.UserInfoEncryptionContentEncryption is 99, not a fapi.ContentEncryptionAlgorithm",
		},
		"RedirectURIs[1] fragment": {
			func(c *RegisteredClientConfig) { c.RedirectURIs = append(c.RedirectURIs, "https://rp.example/cb#") },
			client + `RegisteredClientConfig.RedirectURIs[1] "https://rp.example/cb#" has a fragment, which a redirect URI must not (RFC 6749 §3.1.2)`,
		},
		"RedirectURIs[1] query": {
			func(c *RegisteredClientConfig) {
				c.RedirectURIs = append(c.RedirectURIs, "https://rp.example/cb?state=x")
			},
			client + `RegisteredClientConfig.RedirectURIs[1] "https://rp.example/cb?state=x": its query names "state", which the authorization response adds (RFC 6749 §3.1.2)`,
		},
		"RedirectURIs[1] form": {
			func(c *RegisteredClientConfig) { c.RedirectURIs = append(c.RedirectURIs, "https://RP.example/cb") },
			client + `RegisteredClientConfig.RedirectURIs[1] "https://RP.example/cb": fapi: redirect URI must be written exactly as it is sent`,
		},
		"ApplicationType": {
			func(c *RegisteredClientConfig) { c.ApplicationType = 9 },
			client + "RegisteredClientConfig.ApplicationType is 9, not an ApplicationType",
		},
		"RedirectURIs[1] not native": {
			func(c *RegisteredClientConfig) {
				c.ApplicationType = ApplicationTypeNative
				c.RedirectURIs = append(c.RedirectURIs, "http://rp.example/cb")
			},
			client + `RegisteredClientConfig.RedirectURIs[1] "http://rp.example/cb" is not a native app's redirect URI: fapi: parse redirect URL: `,
		},
		"RedirectURIs[1] native loopback name": {
			func(c *RegisteredClientConfig) {
				c.ApplicationType = ApplicationTypeNative
				c.RedirectURIs = append(c.RedirectURIs, "http://localhost/cb")
			},
			client + `RegisteredClientConfig.RedirectURIs[1] "http://localhost/cb": a native app's loopback redirect URI uses the IP literal 127.0.0.1 or [::1] (RFC 8252 §8.3)`,
		},
		"AllowedScopes[1]": {
			func(c *RegisteredClientConfig) { c.AllowedScopes = []string{"openid", ""} },
			client + "RegisteredClientConfig.AllowedScopes[1] is empty",
		},
		"AuthorizationDetailsTypes[0]": {
			func(c *RegisteredClientConfig) { c.AuthorizationDetailsTypes = []string{""} },
			client + "RegisteredClientConfig.AuthorizationDetailsTypes[0] is empty",
		},
		"AllowedResources[1]": {
			func(c *RegisteredClientConfig) { c.AllowedResources = []string{"https://rs.example/", "rs.example"} },
			client + `RegisteredClientConfig.AllowedResources[1] "rs.example": `,
		},
		"SubjectType": {
			func(c *RegisteredClientConfig) { c.SubjectType = 9 },
			client + "RegisteredClientConfig.SubjectType is 9, not a fapi.SubjectType",
		},
		"Sector length": {
			func(c *RegisteredClientConfig) { c.Sector = strings.Repeat("a", maxSectorLength+1) },
			client + "RegisteredClientConfig.Sector is 256 bytes, more than 255",
		},
		"Sector byte": {
			func(c *RegisteredClientConfig) { c.Sector = "rp.example/x" },
			client + `RegisteredClientConfig.Sector has a byte ('/' at 10) that can't be in a host name`,
		},
		"Sector label": {
			func(c *RegisteredClientConfig) { c.Sector = "rp..example" },
			client + `RegisteredClientConfig.Sector "rp..example" has an empty label`,
		},
		"pairwise without a sector": {
			func(c *RegisteredClientConfig) {
				c.SubjectType = fapi.SubjectTypePairwise
				c.RedirectURIs = append(c.RedirectURIs, "https://other.example/cb")
			},
			client + "RegisteredClientConfig.Sector is required when RegisteredClientConfig.SubjectType is fapi.SubjectTypePairwise",
		},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := RegisteredClientConfig{
				ID: "rp", RedirectURIs: []fapi.RegisteredRedirectURI{"https://rp.example/cb"},
				ClientAssertionAlgorithm: fapi.ES256,
			}
			tc.mutate(&cfg)
			_, err := NewRegisteredClient(cfg)
			if err == nil || !strings.HasPrefix(err.Error(), tc.want) {
				t.Errorf("NewRegisteredClient = %v, want an error starting %q", err, tc.want)
			}
		})
	}
}

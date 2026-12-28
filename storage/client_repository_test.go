package storage

import (
	"slices"
	"strings"
	"testing"
	"unsafe"

	fapi "go.idfoundry.dev/fapigo"
)

func TestNewRegisteredClient(t *testing.T) {
	c, err := NewRegisteredClient(RegisteredClientConfig{
		ID:                       "client-123",
		RedirectURIs:             []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
		ClientAssertionAlgorithm: fapi.ES256,
		RequestObjectAlgorithm:   fapi.ES256,
		AllowedScopes:            []string{"openid", "accounts"},
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	if c.ID() != "client-123" {
		t.Fatalf("ID() = %q, want %q", c.ID(), "client-123")
	}
	if !c.HasRedirectURI("https://rp.example/callback") {
		t.Fatalf("HasRedirectURI(registered) = false, want true")
	}
	if c.HasRedirectURI("https://rp.example/callback/") {
		t.Fatalf("HasRedirectURI(trailing slash) = true, want false")
	}
	if !c.AllowsScope("openid") {
		t.Fatalf("AllowsScope(openid) = false, want true")
	}
	if c.AllowsScope("payments") {
		t.Fatalf("AllowsScope(payments) = true, want false")
	}
	alg, ok := c.RequestObjectAlgorithm()
	if !ok || alg != fapi.ES256 {
		t.Fatalf("RequestObjectAlgorithm() = (%v, %v), want (ES256, true)", alg, ok)
	}
	if got := c.ClientAssertionAlgorithms(); !slices.Equal(got, []fapi.SignatureAlgorithm{fapi.ES256}) {
		t.Fatalf("ClientAssertionAlgorithms() = %v, want only ES256", got)
	}
	if c.AllowsClientCredentialsGrant() {
		t.Fatalf("AllowsClientCredentialsGrant() = true, want false (not set)")
	}
	if c.AutomaticFederationRegistration() {
		t.Fatalf("AutomaticFederationRegistration() = true, want false (not set)")
	}
}

// TestNewRegisteredClientCopiesItsID: the client's ID shares no memory
// with the one it was built from, which a repository may have cut out
// of a request, so a client kept in a cache doesn't keep the request.
func TestNewRegisteredClientCopiesItsID(t *testing.T) {
	request := "client_id=client-123&pad=" + strings.Repeat("a", 1<<16)
	id, _, _ := strings.Cut(strings.TrimPrefix(request, "client_id="), "&")
	c, err := NewRegisteredClient(RegisteredClientConfig{
		ID:                       fapi.ClientID(id),
		RedirectURIs:             []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
		ClientAssertionAlgorithm: fapi.ES256,
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	if c.ID() != "client-123" {
		t.Fatalf("ID() = %q, want %q", c.ID(), "client-123")
	}
	start := uintptr(unsafe.Pointer(unsafe.StringData(request)))
	if got := uintptr(unsafe.Pointer(unsafe.StringData(c.ID().String()))); got >= start && got < start+uintptr(len(request)) {
		t.Fatal("ID() shares the request's memory, want a copy")
	}
}

func TestNewRegisteredClientAutomaticFederationRegistration(t *testing.T) {
	c, err := NewRegisteredClient(RegisteredClientConfig{
		ID:                              "client-123",
		RedirectURIs:                    []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
		ClientAssertionAlgorithm:        fapi.ES256,
		AllowedScopes:                   []string{"accounts"},
		AutomaticFederationRegistration: true,
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	if !c.AutomaticFederationRegistration() {
		t.Fatalf("AutomaticFederationRegistration() = false, want true")
	}
}

func TestNewRegisteredClientAllowsClientCredentialsGrant(t *testing.T) {
	c, err := NewRegisteredClient(RegisteredClientConfig{
		ID:                           "client-123",
		RedirectURIs:                 []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
		ClientAssertionAlgorithm:     fapi.ES256,
		AllowedScopes:                []string{"accounts"},
		AllowsClientCredentialsGrant: true,
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	if !c.AllowsClientCredentialsGrant() {
		t.Fatalf("AllowsClientCredentialsGrant() = false, want true")
	}
}

func TestNewRegisteredClientRequestObjectAlgorithmOptional(t *testing.T) {
	c, err := NewRegisteredClient(RegisteredClientConfig{
		ID:                       "client-123",
		RedirectURIs:             []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
		ClientAssertionAlgorithm: fapi.ES256,
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	_, ok := c.RequestObjectAlgorithm()
	if ok {
		t.Fatalf("RequestObjectAlgorithm() permitted = true, want false")
	}
}

func TestNewRegisteredClientBackchannelAuthenticationRequestAlgorithmOptional(t *testing.T) {
	c, err := NewRegisteredClient(RegisteredClientConfig{
		ID:                       "client-123",
		RedirectURIs:             []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
		ClientAssertionAlgorithm: fapi.ES256,
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	_, ok := c.BackchannelAuthenticationRequestAlgorithm()
	if ok {
		t.Fatalf("BackchannelAuthenticationRequestAlgorithm() permitted = true, want false")
	}
}

func TestNewRegisteredClientBackchannelAuthenticationRequestAlgorithmConfigured(t *testing.T) {
	c, err := NewRegisteredClient(RegisteredClientConfig{
		ID:                       "client-123",
		RedirectURIs:             []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
		ClientAssertionAlgorithm: fapi.ES256,
		BackchannelAuthenticationRequestAlgorithm: fapi.ES256,
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	alg, ok := c.BackchannelAuthenticationRequestAlgorithm()
	if !ok || alg != fapi.ES256 {
		t.Fatalf("BackchannelAuthenticationRequestAlgorithm() = (%v, %v), want (ES256, true)", alg, ok)
	}
}

func TestRegisteredClientConfigNeedsJWKS(t *testing.T) {
	tests := []struct {
		name string
		cfg  RegisteredClientConfig
		want bool
	}{
		{
			name: "private_key_jwt (default) needs JWKS",
			cfg:  RegisteredClientConfig{},
			want: true,
		},
		{
			name: "certificate-based auth, no request object or CIBA signing, needs no JWKS",
			cfg:  RegisteredClientConfig{ClientAuthMethod: ClientAuthMethodSelfSignedTLSClientAuth},
			want: false,
		},
		{
			name: "certificate-based auth with a signed request object still needs JWKS",
			cfg:  RegisteredClientConfig{ClientAuthMethod: ClientAuthMethodTLSClientAuth, RequestObjectAlgorithm: fapi.ES256},
			want: true,
		},
		{
			name: "certificate-based auth with signed CIBA requests still needs JWKS",
			cfg: RegisteredClientConfig{
				ClientAuthMethod: ClientAuthMethodSelfSignedTLSClientAuth,
				BackchannelAuthenticationRequestAlgorithm: fapi.ES256,
			},
			want: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.cfg.NeedsJWKS(); got != tt.want {
				t.Fatalf("NeedsJWKS() = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestNewRegisteredClientSenderConstrainDefaultsToDPoP confirms the
// zero value keeps every client config that predates this field
// behaving exactly as before.
func TestNewRegisteredClientSenderConstrainDefaultsToDPoP(t *testing.T) {
	c, err := NewRegisteredClient(RegisteredClientConfig{
		ID:                       "client-123",
		RedirectURIs:             []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
		ClientAssertionAlgorithm: fapi.ES256,
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	if c.SenderConstrain() != SenderConstrainDPoP {
		t.Fatalf("SenderConstrain() = %v, want SenderConstrainDPoP", c.SenderConstrain())
	}
}

func TestNewRegisteredClientSenderConstrainMTLS(t *testing.T) {
	c, err := NewRegisteredClient(RegisteredClientConfig{
		ID:                       "client-123",
		RedirectURIs:             []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
		ClientAssertionAlgorithm: fapi.ES256,
		SenderConstrain:          SenderConstrainMTLS,
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	if c.SenderConstrain() != SenderConstrainMTLS {
		t.Fatalf("SenderConstrain() = %v, want SenderConstrainMTLS", c.SenderConstrain())
	}
}

// TestNewRegisteredClientAuthMethodDefaultsToPrivateKeyJWT confirms the
// zero value keeps every client config that predates this field
// behaving exactly as before.
func TestNewRegisteredClientAuthMethodDefaultsToPrivateKeyJWT(t *testing.T) {
	c, err := NewRegisteredClient(RegisteredClientConfig{
		ID:                       "client-123",
		RedirectURIs:             []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
		ClientAssertionAlgorithm: fapi.ES256,
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	if got := c.ClientAuthMethods(); !slices.Equal(got, []ClientAuthMethod{ClientAuthMethodPrivateKeyJWT}) {
		t.Fatalf("ClientAuthMethods() = %v, want only ClientAuthMethodPrivateKeyJWT", got)
	}
}

func TestNewRegisteredClientAuthMethodSelfSignedTLSClientAuth(t *testing.T) {
	c, err := NewRegisteredClient(RegisteredClientConfig{
		ID:                            "client-123",
		RedirectURIs:                  []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
		ClientAuthMethod:              ClientAuthMethodSelfSignedTLSClientAuth,
		ExpectedCertificateThumbprint: "thumbprint-value",
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	if got := c.ClientAuthMethods(); !slices.Equal(got, []ClientAuthMethod{ClientAuthMethodSelfSignedTLSClientAuth}) {
		t.Fatalf("ClientAuthMethods() = %v, want only ClientAuthMethodSelfSignedTLSClientAuth", got)
	}
	if got := c.ExpectedCertificateThumbprints(); !slices.Equal(got, []string{"thumbprint-value"}) {
		t.Fatalf("ExpectedCertificateThumbprints() = %q, want only %q", got, "thumbprint-value")
	}
}

func TestNewRegisteredClientAuthMethodAttestation(t *testing.T) {
	c, err := NewRegisteredClient(RegisteredClientConfig{
		ID:                         "client-123",
		RedirectURIs:               []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
		ClientAuthMethod:           ClientAuthMethodAttestation,
		ExpectedAttesterIssuer:     "https://attester.example.com",
		ClientAttestationAlgorithm: fapi.ES256,
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	if got := c.ClientAuthMethods(); !slices.Equal(got, []ClientAuthMethod{ClientAuthMethodAttestation}) {
		t.Fatalf("ClientAuthMethods() = %v, want only ClientAuthMethodAttestation", got)
	}
	if c.ExpectedAttesterIssuer() != "https://attester.example.com" {
		t.Fatalf("ExpectedAttesterIssuer() = %q, want %q", c.ExpectedAttesterIssuer(), "https://attester.example.com")
	}
	if c.ClientAttestationAlgorithm() != fapi.ES256 {
		t.Fatalf("ClientAttestationAlgorithm() = %v, want ES256", c.ClientAttestationAlgorithm())
	}
}

func TestNewRegisteredClientAuthMethodAttestation_RequiresFields(t *testing.T) {
	base := RegisteredClientConfig{
		ID:               "client-123",
		RedirectURIs:     []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
		ClientAuthMethod: ClientAuthMethodAttestation,
	}

	missingIssuer := base
	missingIssuer.ClientAttestationAlgorithm = fapi.ES256
	if _, err := NewRegisteredClient(missingIssuer); err == nil {
		t.Fatalf("NewRegisteredClient accepted ClientAuthMethodAttestation with no ExpectedAttesterIssuer")
	}

	missingAlg := base
	missingAlg.ExpectedAttesterIssuer = "https://attester.example.com"
	if _, err := NewRegisteredClient(missingAlg); err == nil {
		t.Fatalf("NewRegisteredClient accepted ClientAuthMethodAttestation with no ClientAttestationAlgorithm")
	}
}

func TestNewRegisteredClientAuthMethodTLSClientAuth(t *testing.T) {
	c, err := NewRegisteredClient(RegisteredClientConfig{
		ID:                "client-123",
		RedirectURIs:      []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
		ClientAuthMethod:  ClientAuthMethodTLSClientAuth,
		ExpectedSubjectDN: "CN=client-123",
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	if got := c.ClientAuthMethods(); !slices.Equal(got, []ClientAuthMethod{ClientAuthMethodTLSClientAuth}) {
		t.Fatalf("ClientAuthMethods() = %v, want only ClientAuthMethodTLSClientAuth", got)
	}
	if c.ExpectedSubjectDN() != "CN=client-123" {
		t.Fatalf("ExpectedSubjectDN() = %q, want %q", c.ExpectedSubjectDN(), "CN=client-123")
	}
}

func TestNewRegisteredClientAuthMethodTLSClientAuthSAN(t *testing.T) {
	cases := []struct {
		name     string
		method   ClientAuthMethod
		cfg      RegisteredClientConfig
		accessor func(RegisteredClient) string
	}{
		{
			name: "SANDNS", method: ClientAuthMethodTLSClientAuthSANDNS,
			cfg:      RegisteredClientConfig{ExpectedSANDNS: "client.example.com"},
			accessor: RegisteredClient.ExpectedSANDNS,
		},
		{
			name: "SANURI", method: ClientAuthMethodTLSClientAuthSANURI,
			cfg:      RegisteredClientConfig{ExpectedSANURI: "https://client.example.com/id"},
			accessor: RegisteredClient.ExpectedSANURI,
		},
		{
			name: "SANIP", method: ClientAuthMethodTLSClientAuthSANIP,
			cfg:      RegisteredClientConfig{ExpectedSANIP: "203.0.113.5"},
			accessor: RegisteredClient.ExpectedSANIP,
		},
		{
			name: "SANEmail", method: ClientAuthMethodTLSClientAuthSANEmail,
			cfg:      RegisteredClientConfig{ExpectedSANEmail: "client@example.com"},
			accessor: RegisteredClient.ExpectedSANEmail,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.cfg
			cfg.ID = "client-123"
			cfg.RedirectURIs = []fapi.RegisteredRedirectURI{"https://rp.example/callback"}
			cfg.ClientAuthMethod = tc.method
			c, err := NewRegisteredClient(cfg)
			if err != nil {
				t.Fatalf("NewRegisteredClient: %v", err)
			}
			if got := c.ClientAuthMethods(); !slices.Equal(got, []ClientAuthMethod{tc.method}) {
				t.Fatalf("ClientAuthMethods() = %v, want only %v", got, tc.method)
			}
			if tc.accessor(c) == "" {
				t.Fatalf("accessor returned empty string")
			}
		})
	}
}

func TestNewRegisteredClientRejectsInvalid(t *testing.T) {
	cases := []RegisteredClientConfig{
		{RedirectURIs: []fapi.RegisteredRedirectURI{"https://rp.example/callback"}, ClientAssertionAlgorithm: fapi.ES256},
		{ID: "client-123", ClientAssertionAlgorithm: fapi.ES256},
		{ID: "client-123", RedirectURIs: []fapi.RegisteredRedirectURI{"https://rp.example/callback"}},
		{
			ID: "client-123", RedirectURIs: []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
			ClientAssertionAlgorithm: fapi.ES256, AllowedScopes: []string{""},
		},
		{
			ID: "client-123", RedirectURIs: []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
			ClientAssertionAlgorithm: fapi.ES256, RequestObjectAlgorithm: fapi.SignatureAlgorithm(99),
		},
		{
			ID: "client-123", RedirectURIs: []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
			ClientAssertionAlgorithm: fapi.ES256, IDTokenEncryptionKeyManagement: fapi.RSAOAEP256,
		},
		{
			ID: "client-123", RedirectURIs: []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
			ClientAssertionAlgorithm: fapi.ES256, IDTokenEncryptionContentEncryption: fapi.A256GCM,
		},
		{
			ID: "client-123", RedirectURIs: []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
			ClientAssertionAlgorithm:           fapi.ES256,
			IDTokenEncryptionKeyManagement:     fapi.KeyManagementAlgorithm(99),
			IDTokenEncryptionContentEncryption: fapi.A256GCM,
		},
		{
			ID: "client-123", RedirectURIs: []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
			ClientAssertionAlgorithm:           fapi.ES256,
			IDTokenEncryptionKeyManagement:     fapi.RSAOAEP256,
			IDTokenEncryptionContentEncryption: fapi.ContentEncryptionAlgorithm(99),
		},
		{
			ID: "client-123", RedirectURIs: []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
			ClientAssertionAlgorithm: fapi.ES256, UserInfoEncryptionKeyManagement: fapi.RSAOAEP256,
		},
		{
			ID: "client-123", RedirectURIs: []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
			ClientAssertionAlgorithm: fapi.ES256, UserInfoEncryptionContentEncryption: fapi.A256GCM,
		},
		{
			ID: "client-123", RedirectURIs: []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
			ClientAssertionAlgorithm:            fapi.ES256,
			UserInfoEncryptionKeyManagement:     fapi.KeyManagementAlgorithm(99),
			UserInfoEncryptionContentEncryption: fapi.A256GCM,
		},
		{
			ID: "client-123", RedirectURIs: []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
			ClientAssertionAlgorithm:            fapi.ES256,
			UserInfoEncryptionKeyManagement:     fapi.RSAOAEP256,
			UserInfoEncryptionContentEncryption: fapi.ContentEncryptionAlgorithm(99),
		},
		{
			ID: "client-123", RedirectURIs: []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
			ClientAssertionAlgorithm: fapi.ES256, BackchannelAuthenticationRequestAlgorithm: fapi.SignatureAlgorithm(99),
		},
		{
			ID: "client-123", RedirectURIs: []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
			ClientAssertionAlgorithm: fapi.ES256, SenderConstrain: SenderConstrain(99),
		},
		{
			ID: "client-123", RedirectURIs: []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
			ClientAuthMethod: ClientAuthMethod(99),
		},
		{
			// ClientAuthMethodSelfSignedTLSClientAuth without ExpectedCertificateThumbprint.
			ID: "client-123", RedirectURIs: []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
			ClientAuthMethod: ClientAuthMethodSelfSignedTLSClientAuth,
		},
		{
			// ClientAuthMethodTLSClientAuth without ExpectedSubjectDN.
			ID: "client-123", RedirectURIs: []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
			ClientAuthMethod: ClientAuthMethodTLSClientAuth,
		},
		{
			// ClientAuthMethodTLSClientAuthSANDNS without ExpectedSANDNS.
			ID: "client-123", RedirectURIs: []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
			ClientAuthMethod: ClientAuthMethodTLSClientAuthSANDNS,
		},
		{
			// ClientAuthMethodTLSClientAuthSANURI without ExpectedSANURI.
			ID: "client-123", RedirectURIs: []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
			ClientAuthMethod: ClientAuthMethodTLSClientAuthSANURI,
		},
		{
			// ClientAuthMethodTLSClientAuthSANIP without ExpectedSANIP.
			ID: "client-123", RedirectURIs: []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
			ClientAuthMethod: ClientAuthMethodTLSClientAuthSANIP,
		},
		{
			// ClientAuthMethodTLSClientAuthSANIP with an unparseable ExpectedSANIP.
			ID: "client-123", RedirectURIs: []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
			ClientAuthMethod: ClientAuthMethodTLSClientAuthSANIP, ExpectedSANIP: "not-an-ip",
		},
		{
			// ClientAuthMethodTLSClientAuthSANEmail without ExpectedSANEmail.
			ID: "client-123", RedirectURIs: []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
			ClientAuthMethod: ClientAuthMethodTLSClientAuthSANEmail,
		},
	}
	for i, c := range cases {
		if _, err := NewRegisteredClient(c); err == nil {
			t.Fatalf("case %d: NewRegisteredClient(%+v) = nil error, want error", i, c)
		}
	}
}

func TestNewRegisteredClientIDTokenEncryptionOptional(t *testing.T) {
	c, err := NewRegisteredClient(RegisteredClientConfig{
		ID:                       "client-123",
		RedirectURIs:             []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
		ClientAssertionAlgorithm: fapi.ES256,
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	keyMgmt, contentEnc, enabled := c.IDTokenEncryption()
	if enabled {
		t.Fatalf("IDTokenEncryption() enabled = true, want false")
	}
	if keyMgmt != 0 || contentEnc != 0 {
		t.Fatalf("IDTokenEncryption() = (%v, %v), want (0, 0)", keyMgmt, contentEnc)
	}
}

func TestNewRegisteredClientIDTokenEncryptionConfigured(t *testing.T) {
	c, err := NewRegisteredClient(RegisteredClientConfig{
		ID:                                 "client-123",
		RedirectURIs:                       []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
		ClientAssertionAlgorithm:           fapi.ES256,
		IDTokenEncryptionKeyManagement:     fapi.RSAOAEP256,
		IDTokenEncryptionContentEncryption: fapi.A256GCM,
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	keyMgmt, contentEnc, enabled := c.IDTokenEncryption()
	if !enabled {
		t.Fatalf("IDTokenEncryption() enabled = false, want true")
	}
	if keyMgmt != fapi.RSAOAEP256 || contentEnc != fapi.A256GCM {
		t.Fatalf("IDTokenEncryption() = (%v, %v), want (RSAOAEP256, A256GCM)", keyMgmt, contentEnc)
	}
}

// TestNewRegisteredClientUserInfoEncryptionOptional and
// TestNewRegisteredClientUserInfoEncryptionConfigured mirror the
// IDTokenEncryption pair above, confirming UserInfoEncryption is a real,
// independent field pair — not a reuse of the ID token one.
func TestNewRegisteredClientUserInfoEncryptionOptional(t *testing.T) {
	c, err := NewRegisteredClient(RegisteredClientConfig{
		ID:                       "client-123",
		RedirectURIs:             []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
		ClientAssertionAlgorithm: fapi.ES256,
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	keyMgmt, contentEnc, enabled := c.UserInfoEncryption()
	if enabled {
		t.Fatalf("UserInfoEncryption() enabled = true, want false")
	}
	if keyMgmt != 0 || contentEnc != 0 {
		t.Fatalf("UserInfoEncryption() = (%v, %v), want (0, 0)", keyMgmt, contentEnc)
	}
}

func TestNewRegisteredClientUserInfoEncryptionConfigured(t *testing.T) {
	c, err := NewRegisteredClient(RegisteredClientConfig{
		ID:                                  "client-123",
		RedirectURIs:                        []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
		ClientAssertionAlgorithm:            fapi.ES256,
		UserInfoEncryptionKeyManagement:     fapi.RSAOAEP256,
		UserInfoEncryptionContentEncryption: fapi.A256GCM,
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	keyMgmt, contentEnc, enabled := c.UserInfoEncryption()
	if !enabled {
		t.Fatalf("UserInfoEncryption() enabled = false, want true")
	}
	if keyMgmt != fapi.RSAOAEP256 || contentEnc != fapi.A256GCM {
		t.Fatalf("UserInfoEncryption() = (%v, %v), want (RSAOAEP256, A256GCM)", keyMgmt, contentEnc)
	}
	// IDTokenEncryption is unaffected — the two field pairs are
	// independent.
	idKeyMgmt, idContentEnc, idEnabled := c.IDTokenEncryption()
	if idEnabled || idKeyMgmt != 0 || idContentEnc != 0 {
		t.Fatalf("IDTokenEncryption() = (%v, %v, %v), want (0, 0, false)", idKeyMgmt, idContentEnc, idEnabled)
	}
}

// TestNewRegisteredClientBackchannelTokenDeliveryModeDefaultsToPoll
// confirms the zero value keeps every client config that predates this
// field behaving exactly as before.
func TestNewRegisteredClientBackchannelTokenDeliveryModeDefaultsToPoll(t *testing.T) {
	c, err := NewRegisteredClient(RegisteredClientConfig{
		ID:                       "client-123",
		RedirectURIs:             []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
		ClientAssertionAlgorithm: fapi.ES256,
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	if c.BackchannelTokenDeliveryMode() != BackchannelTokenDeliveryModePoll {
		t.Fatalf("BackchannelTokenDeliveryMode() = %v, want BackchannelTokenDeliveryModePoll", c.BackchannelTokenDeliveryMode())
	}
	if !c.BackchannelClientNotificationEndpoint().IsZero() {
		t.Fatalf("BackchannelClientNotificationEndpoint() = %v, want zero", c.BackchannelClientNotificationEndpoint())
	}
}

func TestNewRegisteredClientBackchannelTokenDeliveryModePollRejectsNotificationEndpoint(t *testing.T) {
	endpoint, err := fapi.ParseEndpointURL("https://rp.example/ciba/notify")
	if err != nil {
		t.Fatalf("ParseEndpointURL: %v", err)
	}
	_, err = NewRegisteredClient(RegisteredClientConfig{
		ID:                                    "client-123",
		RedirectURIs:                          []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
		ClientAssertionAlgorithm:              fapi.ES256,
		BackchannelClientNotificationEndpoint: endpoint,
	})
	if err == nil {
		t.Fatalf("NewRegisteredClient(poll mode with notification endpoint) = nil error, want error")
	}
}

func TestNewRegisteredClientBackchannelTokenDeliveryModePingConfigured(t *testing.T) {
	endpoint, err := fapi.ParseEndpointURL("https://rp.example/ciba/notify")
	if err != nil {
		t.Fatalf("ParseEndpointURL: %v", err)
	}
	c, err := NewRegisteredClient(RegisteredClientConfig{
		ID:                       "client-123",
		RedirectURIs:             []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
		ClientAssertionAlgorithm: fapi.ES256,
		BackchannelAuthenticationRequestAlgorithm: fapi.ES256,
		BackchannelTokenDeliveryMode:              BackchannelTokenDeliveryModePing,
		BackchannelClientNotificationEndpoint:     endpoint,
	})
	if err != nil {
		t.Fatalf("NewRegisteredClient: %v", err)
	}
	if c.BackchannelTokenDeliveryMode() != BackchannelTokenDeliveryModePing {
		t.Fatalf("BackchannelTokenDeliveryMode() = %v, want BackchannelTokenDeliveryModePing", c.BackchannelTokenDeliveryMode())
	}
	if c.BackchannelClientNotificationEndpoint().String() != endpoint.String() {
		t.Fatalf("BackchannelClientNotificationEndpoint() = %v, want %v", c.BackchannelClientNotificationEndpoint(), endpoint)
	}
}

func TestNewRegisteredClientBackchannelTokenDeliveryModePingRequiresNotificationEndpoint(t *testing.T) {
	_, err := NewRegisteredClient(RegisteredClientConfig{
		ID:                       "client-123",
		RedirectURIs:             []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
		ClientAssertionAlgorithm: fapi.ES256,
		BackchannelAuthenticationRequestAlgorithm: fapi.ES256,
		BackchannelTokenDeliveryMode:              BackchannelTokenDeliveryModePing,
	})
	if err == nil {
		t.Fatalf("NewRegisteredClient(ping mode with no notification endpoint) = nil error, want error")
	}
}

func TestNewRegisteredClientBackchannelTokenDeliveryModePingRequiresCIBAPermitted(t *testing.T) {
	endpoint, err := fapi.ParseEndpointURL("https://rp.example/ciba/notify")
	if err != nil {
		t.Fatalf("ParseEndpointURL: %v", err)
	}
	_, err = NewRegisteredClient(RegisteredClientConfig{
		ID:                                    "client-123",
		RedirectURIs:                          []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
		ClientAssertionAlgorithm:              fapi.ES256,
		BackchannelTokenDeliveryMode:          BackchannelTokenDeliveryModePing,
		BackchannelClientNotificationEndpoint: endpoint,
	})
	if err == nil {
		t.Fatalf("NewRegisteredClient(ping mode, no CIBA opt-in) = nil error, want error")
	}
}

func TestNewRegisteredClientRejectsInvalidBackchannelTokenDeliveryMode(t *testing.T) {
	_, err := NewRegisteredClient(RegisteredClientConfig{
		ID:                           "client-123",
		RedirectURIs:                 []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
		ClientAssertionAlgorithm:     fapi.ES256,
		BackchannelTokenDeliveryMode: BackchannelTokenDeliveryMode(99),
	})
	if err == nil {
		t.Fatalf("NewRegisteredClient(invalid backchannel token delivery mode) = nil error, want error")
	}
}

func TestNewRegisteredClientAuthorizationDetailsTypes(t *testing.T) {
	base := RegisteredClientConfig{
		ID: "c", RedirectURIs: []fapi.RegisteredRedirectURI{"https://rp.example/cb"}, ClientAssertionAlgorithm: fapi.ES256,
	}
	none, err := NewRegisteredClient(base)
	if err != nil {
		t.Fatal(err)
	}
	if none.AllowsAuthorizationDetailsType("payment") {
		t.Error("a client registered for no types allows payment")
	}
	base.AuthorizationDetailsTypes = []string{"payment"}
	some, err := NewRegisteredClient(base)
	if err != nil {
		t.Fatal(err)
	}
	if !some.AllowsAuthorizationDetailsType("payment") || some.AllowsAuthorizationDetailsType("account_information") {
		t.Error("AllowsAuthorizationDetailsType doesn't follow the registered list")
	}
	base.AuthorizationDetailsTypes = []string{"payment", "account_information"}
	two, err := NewRegisteredClient(base)
	if err != nil {
		t.Fatal(err)
	}
	if got := two.AuthorizationDetailsTypes(); !slices.Equal(got, []string{"account_information", "payment"}) {
		t.Errorf("AuthorizationDetailsTypes() = %v, want both, sorted", got)
	}
	if got := none.AuthorizationDetailsTypes(); len(got) != 0 {
		t.Errorf("AuthorizationDetailsTypes() = %v for a client registered for none", got)
	}
	base.AuthorizationDetailsTypes = []string{"payment", ""}
	if _, err := NewRegisteredClient(base); err == nil {
		t.Error("NewRegisteredClient accepted an empty authorization details type")
	}
}

func TestNewRegisteredClientAllowedResources(t *testing.T) {
	base := RegisteredClientConfig{
		ID: "c", RedirectURIs: []fapi.RegisteredRedirectURI{"https://rp.example/cb"}, ClientAssertionAlgorithm: fapi.ES256,
	}
	unrestricted, err := NewRegisteredClient(base)
	if err != nil {
		t.Fatal(err)
	}
	if !unrestricted.AllowsResource("https://rs.example") {
		t.Error("a client registered with no AllowedResources refuses a resource")
	}
	if unrestricted.AllowedResources() != nil {
		t.Errorf("AllowedResources() = %q, want nil", unrestricted.AllowedResources())
	}
	base.AllowedResources = []string{"https://rs.example", "urn:example:rs"}
	some, err := NewRegisteredClient(base)
	if err != nil {
		t.Fatal(err)
	}
	if !some.AllowsResource("urn:example:rs") || some.AllowsResource("https://other.example") || some.AllowsResource("https://rs.example/") {
		t.Error("AllowsResource doesn't follow the registered list exactly")
	}
	if got, want := some.AllowedResources(), []string{"https://rs.example", "urn:example:rs"}; !slices.Equal(got, want) {
		t.Errorf("AllowedResources() = %q, want %q", got, want)
	}
	for _, bad := range []string{"", "/relative", "https://rs.example#frag"} {
		base.AllowedResources = []string{"https://rs.example", bad}
		if _, err := NewRegisteredClient(base); err == nil {
			t.Errorf("NewRegisteredClient accepted allowed resource %q", bad)
		}
	}
}

// TestRegisteredClientAllowedScopesLength: AllowedScopesLength is the
// length of the client's allowed scopes, each counted once, joined with
// single spaces, and 0 when it has none.
func TestRegisteredClientAllowedScopesLength(t *testing.T) {
	for name, tc := range map[string]struct {
		scopes []string
		want   int
	}{
		"none":       {nil, 0},
		"empty list": {[]string{}, 0},
		"one":        {[]string{"accounts"}, len("accounts")},
		"several":    {[]string{"openid", "accounts", "payments"}, len("openid accounts payments")},
		"repeats":    {[]string{"openid", "accounts", "openid"}, len("openid accounts")},
	} {
		t.Run(name, func(t *testing.T) {
			c, err := NewRegisteredClient(RegisteredClientConfig{
				ID:                           "client-123",
				ClientAssertionAlgorithm:     fapi.ES256,
				AllowsClientCredentialsGrant: true,
				AllowedScopes:                tc.scopes,
			})
			if err != nil {
				t.Fatalf("NewRegisteredClient: %v", err)
			}
			if got := c.AllowedScopesLength(); got != tc.want {
				t.Fatalf("AllowedScopesLength() = %d, want %d", got, tc.want)
			}
		})
	}
}

// TestNewRegisteredClientResponseSigningAlgorithms: each of the three
// response signing algorithms a client may choose is kept as given, zero
// (none chosen) included, and one that isn't a valid algorithm is
// refused, naming which.
func TestNewRegisteredClientResponseSigningAlgorithms(t *testing.T) {
	base := func() RegisteredClientConfig {
		return RegisteredClientConfig{
			ID: "client-123", RedirectURIs: []fapi.RegisteredRedirectURI{"https://rp.example/callback"},
			ClientAssertionAlgorithm: fapi.ES256,
		}
	}
	fields := []struct {
		name     string
		set      func(*RegisteredClientConfig, fapi.SignatureAlgorithm)
		accessor func(RegisteredClient) fapi.SignatureAlgorithm
	}{
		{
			name:     "IDTokenSigningAlgorithm",
			set:      func(c *RegisteredClientConfig, a fapi.SignatureAlgorithm) { c.IDTokenSigningAlgorithm = a },
			accessor: RegisteredClient.IDTokenSigningAlgorithm,
		},
		{
			name: "AuthorizationResponseSigningAlgorithm",
			set: func(c *RegisteredClientConfig, a fapi.SignatureAlgorithm) {
				c.AuthorizationResponseSigningAlgorithm = a
			},
			accessor: RegisteredClient.AuthorizationResponseSigningAlgorithm,
		},
		{
			name:     "UserInfoSigningAlgorithm",
			set:      func(c *RegisteredClientConfig, a fapi.SignatureAlgorithm) { c.UserInfoSigningAlgorithm = a },
			accessor: RegisteredClient.UserInfoSigningAlgorithm,
		},
	}
	for _, field := range fields {
		t.Run(field.name, func(t *testing.T) {
			for _, alg := range []fapi.SignatureAlgorithm{0, fapi.ES256, fapi.PS256, fapi.EdDSA} {
				cfg := base()
				field.set(&cfg, alg)
				c, err := NewRegisteredClient(cfg)
				if err != nil {
					t.Fatalf("NewRegisteredClient(%v) = %v", alg, err)
				}
				if got := field.accessor(c); got != alg {
					t.Errorf("%s() = %v, want %v", field.name, got, alg)
				}
			}
			cfg := base()
			field.set(&cfg, fapi.SignatureAlgorithm(99))
			if _, err := NewRegisteredClient(cfg); err == nil || !strings.Contains(err.Error(), "RegisteredClientConfig."+field.name+" is 99") {
				t.Fatalf("NewRegisteredClient(invalid %s) = %v, want an error naming RegisteredClientConfig.%s and its value", field.name, err, field.name)
			}
		})
	}
}

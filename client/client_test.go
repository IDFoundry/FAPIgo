package client_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/storage"
)

const (
	testIssuer   = "https://as.example.com"
	testClientID = "test-client"
	testRedirect = "https://rp.example.com/callback"
)

// fakeKeyManager backs client's own signing purposes with real ECDSA
// keys, so signatures it produces can be verified with ordinary
// crypto/ecdsa — matching internal/jose's ASN.1 DER expectation for
// crypto.Signer.Sign.
type fakeKeyManager struct {
	mu   sync.Mutex
	keys map[keys.SigningPurpose]*ecdsa.PrivateKey
}

// KeyCustody is a test-only assertion, so production-assurance tests
// exercise the check they target rather than failing on key custody.
func (m *fakeKeyManager) KeyCustody() keys.KeyCustody {
	return keys.KeyCustody{Durable: true}
}

func newFakeKeyManager(t *testing.T, purposes ...keys.SigningPurpose) *fakeKeyManager {
	t.Helper()
	m := &fakeKeyManager{keys: map[keys.SigningPurpose]*ecdsa.PrivateKey{}}
	for _, p := range purposes {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate key for purpose %v: %v", p, err)
		}
		m.keys[p] = priv
	}
	return m
}

func (m *fakeKeyManager) keyID(purpose keys.SigningPurpose) string {
	return fmt.Sprintf("client-kid-%d", purpose)
}

func (m *fakeKeyManager) Sign(ctx context.Context, req keys.SigningRequest) (keys.Signature, error) {
	m.mu.Lock()
	priv, ok := m.keys[req.Purpose]
	m.mu.Unlock()
	if !ok {
		return keys.Signature{}, fmt.Errorf("fakeKeyManager: no key for purpose %v", req.Purpose)
	}
	sig, err := ecdsa.SignASN1(rand.Reader, priv, req.Digest)
	if err != nil {
		return keys.Signature{}, err
	}
	return keys.Signature{KeyID: m.keyID(req.Purpose), Value: sig}, nil
}

func (m *fakeKeyManager) PublicKey(ctx context.Context, purpose keys.SigningPurpose, algorithm fapi.SignatureAlgorithm) (keys.PublicKeyInfo, error) {
	m.mu.Lock()
	priv, ok := m.keys[purpose]
	m.mu.Unlock()
	if !ok {
		return keys.PublicKeyInfo{}, fmt.Errorf("fakeKeyManager: no key for purpose %v", purpose)
	}
	return keys.PublicKeyInfo{KeyID: m.keyID(purpose), PublicKey: &priv.PublicKey}, nil
}

// fakeIssuerKeySource stands in for the authorization server's own
// published verification keys. Declares keys.KeySourceAssurance with
// LiveFetchHardened true — it performs no live fetch at all (a plain
// in-memory map), so it's honestly safe under AssuranceProduction, and
// every other test in this package that doesn't care about assurance
// at all (the overwhelming majority) should keep passing under either
// AssuranceLevel without having to know this gate exists.
type fakeIssuerKeySource struct {
	keys map[keys.IssuerVerificationPurpose]crypto.PublicKey
}

func (f *fakeIssuerKeySource) ResolveIssuerKeys(ctx context.Context, req keys.IssuerKeyRequest) (keys.IssuerKeySet, error) {
	pub, ok := f.keys[req.Purpose]
	if !ok {
		return keys.IssuerKeySet{}, fmt.Errorf("fakeIssuerKeySource: no key for purpose %v", req.Purpose)
	}
	return keys.IssuerKeySet{Keys: []keys.IssuerKey{{KeyID: "as-kid", Algorithm: fapi.ES256, PublicKey: pub}}}, nil
}

func (f *fakeIssuerKeySource) KeySourceCapabilities() keys.KeySourceCapabilities {
	return keys.KeySourceCapabilities{LiveFetchHardened: true}
}

// emptyIssuerKeySource simulates keys.IssuerKeySource.ResolveIssuerKeys
// returning zero keys with a nil error — reachable in practice through
// keys.JWKSIssuerKeySource's rate-limited unknown-kid path — so a
// verification path's own explicit empty-keyset guard can be exercised
// directly, rather than relying on some downstream check to catch the
// resulting empty candidate set.
type emptyIssuerKeySource struct{}

func (emptyIssuerKeySource) ResolveIssuerKeys(context.Context, keys.IssuerKeyRequest) (keys.IssuerKeySet, error) {
	return keys.IssuerKeySet{}, nil
}

// fakeSessionStore is an in-memory storage.SessionStore.
type fakeSessionStore struct {
	mu       sync.Mutex
	sessions map[string]storage.NewSession
}

func newFakeSessionStore() *fakeSessionStore {
	return &fakeSessionStore{sessions: map[string]storage.NewSession{}}
}

func (f *fakeSessionStore) Create(ctx context.Context, s storage.NewSession) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sessions[s.State] = s
	return nil
}

func (f *fakeSessionStore) Consume(ctx context.Context, c storage.SessionConsumption) (storage.ConsumedSession, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.sessions[c.State]
	if !ok {
		return storage.ConsumedSession{}, fmt.Errorf("fakeSessionStore: unknown state")
	}
	delete(f.sessions, c.State)
	return storage.ConsumedSession{Record: s.Record, ExpiresAt: s.ExpiresAt}, nil
}

func mustParseEndpointURL(t *testing.T, raw string) fapi.URL {
	t.Helper()
	u, err := fapi.ParseEndpointURL(raw)
	if err != nil {
		t.Fatalf("ParseEndpointURL(%q): %v", raw, err)
	}
	return u
}

func validConfig(t *testing.T) client.Config {
	t.Helper()
	issuer, err := fapi.ParseIssuerURL(testIssuer)
	if err != nil {
		t.Fatalf("ParseIssuerURL: %v", err)
	}
	authz, err := fapi.ParseEndpointURL(testIssuer + "/authorize")
	if err != nil {
		t.Fatalf("ParseEndpointURL(authorize): %v", err)
	}
	tok, err := fapi.ParseEndpointURL(testIssuer + "/token")
	if err != nil {
		t.Fatalf("ParseEndpointURL(token): %v", err)
	}
	par, err := fapi.ParseEndpointURL(testIssuer + "/par")
	if err != nil {
		t.Fatalf("ParseEndpointURL(par): %v", err)
	}
	return client.Config{
		Issuer:                         issuer,
		ClientID:                       testClientID,
		RedirectURI:                    testRedirect,
		Endpoints:                      client.Endpoints{Authorization: authz, Token: tok, PushedAuthorizationRequest: par},
		Profile:                        client.ProfileFAPISecurity,
		Assurance:                      client.AssuranceDevelopment,
		AuthorizationResponseIssPolicy: client.TolerateAbsentAuthorizationResponseIss,
		Algorithms: client.Algorithms{
			ClientAuthentication: fapi.ES256,
			DPoP:                 fapi.ES256,
			IDToken:              fapi.ES256,
		},
		Limits: client.Limits{
			ClientAssertionLifetime: time.Minute,
			SessionLifetime:         5 * time.Minute,
			MaxIDTokenLifetime:      5 * time.Minute,
			MaxClockSkew:            5 * time.Second,
			HTTPTimeout:             5 * time.Second,
			MaxHTTPResponseBytes:    1 << 16,
			MaxJOSECompactBytes:     16 * 1024,
		},
	}
}

func validDependencies(t *testing.T) client.Dependencies {
	t.Helper()
	return client.Dependencies{
		Sessions: newFakeSessionStore(),
		Keys: newFakeKeyManager(t,
			keys.ClientAuthentication, keys.RequestObjectSigning, keys.DPoPProofSigning,
			keys.ClientAttestationPoPSigning, keys.BackchannelAuthenticationRequestSigning,
			keys.FederationEntitySigning),
		IssuerKeys: &fakeIssuerKeySource{keys: map[keys.IssuerVerificationPurpose]crypto.PublicKey{}},
		HTTP:       noopHTTPClient{},
		// A live clock, not a value frozen at this call's return time:
		// newTestClient's fake AS builds JARM/ID token responses using
		// real time.Now() later, once the test flow actually reaches it
		// — always strictly after this function returns. A clock frozen
		// here would then validate those responses' exp against a "now"
		// from before they were even issued, leaving the JARM check in
		// particular (whose margin — MaxJARMResponseLifetime, typically
		// exactly the response's own Lifetime — is razor-thin) to fail
		// intermittently depending on how much real time elapsed in
		// between. See TestCompleteAuthorizationHappyPathMessageSigning's
		// prior flakiness.
		Clock:  client.SystemClock{},
		Random: rand.Reader,
	}
}

type noopHTTPClient struct{}

func (noopHTTPClient) Do(*http.Request) (*http.Response, error) {
	return nil, fmt.Errorf("noopHTTPClient: not implemented")
}

func TestNewAcceptsValidConfig(t *testing.T) {
	if _, err := client.New(validConfig(t), validDependencies(t)); err != nil {
		t.Fatalf("New: %v", err)
	}
}

// A Config that never mentions PARDPoPBinding at all must build
// successfully and behave as PARDPoPBindingProof — RFC 9449 §10.1's
// recommended mechanism is the zero-value default, not a validation
// error, unlike Profile/Algorithms/Limits.
func TestNewAcceptsZeroValuePARDPoPBinding(t *testing.T) {
	cfg := validConfig(t)
	if cfg.PARDPoPBinding != client.PARDPoPBindingProof {
		t.Fatalf("validConfig's zero-value PARDPoPBinding = %v, want PARDPoPBindingProof", cfg.PARDPoPBinding)
	}
	if _, err := client.New(cfg, validDependencies(t)); err != nil {
		t.Fatalf("New: %v", err)
	}
}

// TestNewAcceptsSenderConstrainMTLSWithoutDPoPAlgorithm confirms
// Algorithms.DPoP becomes optional under SenderConstrainMTLS — an
// mTLS-sender-constrained client never builds a DPoP proof at all, so
// it has no reason to configure a DPoP signing algorithm.
func TestNewAcceptsSenderConstrainMTLSWithoutDPoPAlgorithm(t *testing.T) {
	cfg := validConfig(t)
	cfg.SenderConstrain = storage.SenderConstrainMTLS
	cfg.Algorithms.DPoP = 0
	if _, err := client.New(cfg, validDependencies(t)); err != nil {
		t.Fatalf("New(SenderConstrainMTLS, no DPoP algorithm): %v", err)
	}
}

// TestNewAcceptsClientAuthMethodSelfSignedTLSClientAuthWithoutClientAuthenticationAlgorithm
// confirms Algorithms.ClientAuthentication and
// Limits.ClientAssertionLifetime both become optional under
// ClientAuthMethodSelfSignedTLSClientAuth — this client never builds a
// client_assertion at all, so it has no reason to configure a signing
// algorithm or an assertion lifetime.
func TestNewAcceptsClientAuthMethodSelfSignedTLSClientAuthWithoutClientAuthenticationAlgorithm(t *testing.T) {
	cfg := validConfig(t)
	cfg.ClientAuthMethod = storage.ClientAuthMethodSelfSignedTLSClientAuth
	cfg.Algorithms.ClientAuthentication = 0
	cfg.Limits.ClientAssertionLifetime = 0
	if _, err := client.New(cfg, validDependencies(t)); err != nil {
		t.Fatalf("New(ClientAuthMethodSelfSignedTLSClientAuth, no client authentication algorithm): %v", err)
	}
}

func TestNewAcceptsClientAuthMethodTLSClientAuthWithoutClientAuthenticationAlgorithm(t *testing.T) {
	cfg := validConfig(t)
	cfg.ClientAuthMethod = storage.ClientAuthMethodTLSClientAuth
	cfg.Algorithms.ClientAuthentication = 0
	cfg.Limits.ClientAssertionLifetime = 0
	if _, err := client.New(cfg, validDependencies(t)); err != nil {
		t.Fatalf("New(ClientAuthMethodTLSClientAuth, no client authentication algorithm): %v", err)
	}
}

func TestNewAcceptsClientAuthMethodTLSClientAuthSANVariantsWithoutClientAuthenticationAlgorithm(t *testing.T) {
	methods := map[string]storage.ClientAuthMethod{
		"SANDNS":   storage.ClientAuthMethodTLSClientAuthSANDNS,
		"SANURI":   storage.ClientAuthMethodTLSClientAuthSANURI,
		"SANIP":    storage.ClientAuthMethodTLSClientAuthSANIP,
		"SANEmail": storage.ClientAuthMethodTLSClientAuthSANEmail,
	}
	for name, method := range methods {
		t.Run(name, func(t *testing.T) {
			cfg := validConfig(t)
			cfg.ClientAuthMethod = method
			cfg.Algorithms.ClientAuthentication = 0
			cfg.Limits.ClientAssertionLifetime = 0
			if _, err := client.New(cfg, validDependencies(t)); err != nil {
				t.Fatalf("New(%v, no client authentication algorithm): %v", method, err)
			}
		})
	}
}

func TestNewRejectsInvalidConfig(t *testing.T) {
	cases := map[string]func(*client.Config){
		"zero issuer":                 func(c *client.Config) { c.Issuer = fapi.URL{} },
		"empty client id":             func(c *client.Config) { c.ClientID = "" },
		"empty redirect uri":          func(c *client.Config) { c.RedirectURI = "" },
		"zero authorization ep":       func(c *client.Config) { c.Endpoints.Authorization = fapi.URL{} },
		"zero token ep":               func(c *client.Config) { c.Endpoints.Token = fapi.URL{} },
		"zero par ep":                 func(c *client.Config) { c.Endpoints.PushedAuthorizationRequest = fapi.URL{} },
		"invalid profile":             func(c *client.Config) { c.Profile = 0 },
		"invalid assurance":           func(c *client.Config) { c.Assurance = client.AssuranceLevel(99) },
		"invalid client auth alg":     func(c *client.Config) { c.Algorithms.ClientAuthentication = 0 },
		"invalid dpop alg":            func(c *client.Config) { c.Algorithms.DPoP = 0 },
		"invalid id token alg":        func(c *client.Config) { c.Algorithms.IDToken = 0 },
		"zero assertion lifetime":     func(c *client.Config) { c.Limits.ClientAssertionLifetime = 0 },
		"zero session lifetime":       func(c *client.Config) { c.Limits.SessionLifetime = 0 },
		"zero max id token life":      func(c *client.Config) { c.Limits.MaxIDTokenLifetime = 0 },
		"negative clock skew":         func(c *client.Config) { c.Limits.MaxClockSkew = -time.Second },
		"zero http timeout":           func(c *client.Config) { c.Limits.HTTPTimeout = 0 },
		"zero max response bytes":     func(c *client.Config) { c.Limits.MaxHTTPResponseBytes = 0 },
		"zero max jose compact bytes": func(c *client.Config) { c.Limits.MaxJOSECompactBytes = 0 },
		"invalid par dpop binding":    func(c *client.Config) { c.PARDPoPBinding = client.PARDPoPBinding(99) },
		"invalid authorization response iss policy": func(c *client.Config) {
			c.AuthorizationResponseIssPolicy = client.AuthorizationResponseIssPolicy(99)
		},
		"zero authorization response iss policy": func(c *client.Config) {
			c.AuthorizationResponseIssPolicy = 0
		},
		"invalid sender constrain":   func(c *client.Config) { c.SenderConstrain = storage.SenderConstrain(99) },
		"invalid client auth method": func(c *client.Config) { c.ClientAuthMethod = storage.ClientAuthMethod(99) },
		"invalid backchannel token delivery mode": func(c *client.Config) {
			c.BackchannelTokenDeliveryMode = storage.BackchannelTokenDeliveryMode(99)
		},
		"id_token key management set without content encryption": func(c *client.Config) {
			c.Algorithms.IDTokenKeyManagement = fapi.RSAOAEP256
		},
		"id_token content encryption set without key management": func(c *client.Config) {
			c.Algorithms.IDTokenContentEncryption = fapi.A256GCM
		},
		"userinfo key management set without content encryption": func(c *client.Config) {
			c.Algorithms.UserInfoKeyManagement = fapi.RSAOAEP256
		},
		"userinfo content encryption set without key management": func(c *client.Config) {
			c.Algorithms.UserInfoContentEncryption = fapi.A256GCM
		},
		"backchannel authentication endpoint set without algorithm": func(c *client.Config) {
			c.Endpoints.BackchannelAuthentication = mustParseEndpointURL(t, testIssuer+"/backchannel-authenticate")
			c.Limits.BackchannelAuthenticationRequestLifetime = time.Minute
		},
		"backchannel authentication endpoint set without lifetime": func(c *client.Config) {
			c.Endpoints.BackchannelAuthentication = mustParseEndpointURL(t, testIssuer+"/backchannel-authenticate")
			c.Algorithms.BackchannelAuthenticationRequest = fapi.ES256
		},
		"userinfo algorithm set without endpoint": func(c *client.Config) {
			c.Algorithms.UserInfo = fapi.ES256
		},
		"userinfo key management set without endpoint": func(c *client.Config) {
			c.Algorithms.UserInfoKeyManagement = fapi.RSAOAEP256
			c.Algorithms.UserInfoContentEncryption = fapi.A256GCM
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := validConfig(t)
			mutate(&cfg)
			if _, err := client.New(cfg, validDependencies(t)); err == nil {
				t.Fatalf("New(%s) = nil error, want error", name)
			}
		})
	}
}

func TestNewRequiresMessageSigningConfigUnderThatProfile(t *testing.T) {
	cfg := validConfig(t)
	cfg.Profile = client.ProfileFAPISecurityWithMessageSigning
	deps := validDependencies(t)

	if _, err := client.New(cfg, deps); err == nil {
		t.Fatalf("New(message signing, unconfigured) = nil error, want error")
	}

	cfg.Algorithms.RequestObject = fapi.ES256
	cfg.Algorithms.JARM = fapi.ES256
	cfg.Limits.RequestObjectLifetime = time.Minute
	cfg.Limits.MaxJARMResponseLifetime = time.Minute
	if _, err := client.New(cfg, deps); err != nil {
		t.Fatalf("New(message signing, fully configured): %v", err)
	}
}

// TestNewNamesEachEncryptionAndMessageSigningRefusal: each of these
// fields, set to something invalid on an otherwise valid
// message-signing config, is refused with its own error — a 60-minute
// request object lifetime is FAPI 2.0 Message Signing §5.3.2 item 4's
// limit, and accepted.
func TestNewNamesEachEncryptionAndMessageSigningRefusal(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate  func(*client.Config)
		wantErr string
	}{
		"invalid id_token key management": {func(c *client.Config) {
			c.Algorithms.IDTokenKeyManagement = fapi.KeyManagementAlgorithm(99)
			c.Algorithms.IDTokenContentEncryption = fapi.A256GCM
		}, "Config.Algorithms.IDTokenKeyManagement is invalid"},
		"invalid id_token content encryption": {func(c *client.Config) {
			c.Algorithms.IDTokenKeyManagement = fapi.RSAOAEP256
			c.Algorithms.IDTokenContentEncryption = fapi.ContentEncryptionAlgorithm(99)
		}, "Config.Algorithms.IDTokenContentEncryption is invalid"},
		"invalid userinfo key management": {func(c *client.Config) {
			c.Algorithms.UserInfoKeyManagement = fapi.KeyManagementAlgorithm(99)
			c.Algorithms.UserInfoContentEncryption = fapi.A256GCM
		}, "Config.Algorithms.UserInfoKeyManagement is invalid"},
		"invalid userinfo content encryption": {func(c *client.Config) {
			c.Algorithms.UserInfoKeyManagement = fapi.RSAOAEP256
			c.Algorithms.UserInfoContentEncryption = fapi.ContentEncryptionAlgorithm(99)
		}, "Config.Algorithms.UserInfoContentEncryption is invalid"},
		"no jarm algorithm": {func(c *client.Config) { c.Algorithms.JARM = 0 },
			"Config.Algorithms.JARM is required under ProfileFAPISecurityWithMessageSigning"},
		"zero request object lifetime": {func(c *client.Config) { c.Limits.RequestObjectLifetime = 0 },
			"Config.Limits.RequestObjectLifetime must be positive under ProfileFAPISecurityWithMessageSigning"},
		"request object lifetime over 60 minutes": {func(c *client.Config) { c.Limits.RequestObjectLifetime = 60*time.Minute + time.Second },
			"Config.Limits.RequestObjectLifetime must be at most 60 minutes"},
		"request object lifetime of 60 minutes": {func(c *client.Config) { c.Limits.RequestObjectLifetime = 60 * time.Minute }, ""},
		"zero max jarm response lifetime": {func(c *client.Config) { c.Limits.MaxJARMResponseLifetime = 0 },
			"Config.Limits.MaxJARMResponseLifetime must be positive under ProfileFAPISecurityWithMessageSigning"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := validConfig(t)
			cfg.Profile = client.ProfileFAPISecurityWithMessageSigning
			cfg.Algorithms.RequestObject = fapi.ES256
			cfg.Algorithms.JARM = fapi.ES256
			cfg.Limits.RequestObjectLifetime = time.Minute
			cfg.Limits.MaxJARMResponseLifetime = time.Minute
			tc.mutate(&cfg)
			_, err := client.New(cfg, validDependencies(t))
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("New: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("New error = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

// PushedRequestEncodingRequestObject needs the request-object half of
// the message-signing configuration, but never JARM's.
func TestNewRequiresRequestObjectConfigUnderRequestObjectEncoding(t *testing.T) {
	cfg := validConfig(t)
	cfg.PushedRequestEncoding = client.PushedRequestEncodingRequestObject
	deps := validDependencies(t)

	if _, err := client.New(cfg, deps); err == nil {
		t.Fatalf("New(request object encoding, unconfigured) = nil error, want error")
	}
	cfg.Algorithms.RequestObject = fapi.ES256
	if _, err := client.New(cfg, deps); err == nil {
		t.Fatalf("New(request object encoding, no lifetime) = nil error, want error")
	}
	cfg.Limits.RequestObjectLifetime = time.Minute
	if _, err := client.New(cfg, deps); err != nil {
		t.Fatalf("New(request object encoding, configured without JARM): %v", err)
	}
}

func TestNewRejectsInvalidPushedRequestEncoding(t *testing.T) {
	cfg := validConfig(t)
	cfg.PushedRequestEncoding = client.PushedRequestEncoding(255)
	if _, err := client.New(cfg, validDependencies(t)); err == nil {
		t.Fatalf("New(invalid pushed_request_encoding) = nil error, want error")
	}
}

// TestNewAcceptsCIBAOnlyConfig covers a client that only ever uses CIBA
// — no browser flow at all, mirroring a CIBA-only authorization
// server's own discovery document (see
// TestDiscoverAcceptsMissingAuthorizationAndPAREndpoints). Leaving
// Endpoints.Authorization/PushedAuthorizationRequest/RedirectURI all
// zero must be accepted, not rejected, as long as
// Endpoints.BackchannelAuthentication (and its own required algorithm/
// lifetime) is configured instead.
func TestNewAcceptsCIBAOnlyConfig(t *testing.T) {
	cfg := validConfig(t)
	cfg.Endpoints.Authorization = fapi.URL{}
	cfg.Endpoints.PushedAuthorizationRequest = fapi.URL{}
	cfg.RedirectURI = ""
	cfg.Endpoints.BackchannelAuthentication = mustParseEndpointURL(t, testIssuer+"/backchannel-authenticate")
	cfg.Algorithms.BackchannelAuthenticationRequest = fapi.ES256
	cfg.Limits.BackchannelAuthenticationRequestLifetime = time.Minute

	if _, err := client.New(cfg, validDependencies(t)); err != nil {
		t.Fatalf("New(CIBA-only config): %v", err)
	}
}

// TestNewAcceptsClientCredentialsOnlyConfig covers the case neither
// TestNewAcceptsCIBAOnlyConfig nor validConfig's own browser-flow shape
// represents: a client with no browser flow and no CIBA configured at
// all, relying solely on RequestClientCredentialsToken. This used to be
// rejected outright ("at least one flow must be configured") before that
// grant had a client-side driver; now it's a legitimate shape, and
// Algorithms.IDToken — meaningless for a grant that never returns an ID
// token — isn't required for it either.
func TestNewAcceptsClientCredentialsOnlyConfig(t *testing.T) {
	cfg := validConfig(t)
	cfg.Endpoints.Authorization = fapi.URL{}
	cfg.Endpoints.PushedAuthorizationRequest = fapi.URL{}
	cfg.RedirectURI = ""
	cfg.Algorithms.IDToken = 0

	deps := validDependencies(t)
	deps.Sessions = nil

	if _, err := client.New(cfg, deps); err != nil {
		t.Fatalf("New(client_credentials-only config): %v", err)
	}
}

func TestNewRequiresCIBAConfigWhenEndpointSet(t *testing.T) {
	cfg := validConfig(t)
	cfg.Endpoints.BackchannelAuthentication = mustParseEndpointURL(t, testIssuer+"/backchannel-authenticate")
	deps := validDependencies(t)

	if _, err := client.New(cfg, deps); err == nil {
		t.Fatalf("New(backchannel endpoint set, unconfigured) = nil error, want error")
	}

	cfg.Algorithms.BackchannelAuthenticationRequest = fapi.ES256
	cfg.Limits.BackchannelAuthenticationRequestLifetime = time.Minute
	if _, err := client.New(cfg, deps); err != nil {
		t.Fatalf("New(backchannel endpoint fully configured): %v", err)
	}
}

// fakeDecrypter is a minimal keys.Decrypter — TestNewRequiresDecryptionDependencyWhenIDTokenEncryptionConfigured
// only needs Dependencies.Decryption to be non-nil to satisfy New's
// cross-field check; it never actually decrypts anything.
type fakeDecrypter struct{}

func (fakeDecrypter) UnwrapContentEncryptionKey(context.Context, keys.UnwrapRequest) ([]byte, error) {
	return nil, fmt.Errorf("fakeDecrypter: not implemented")
}

// EncryptionPublicKey returns fakeDecrypterKey: New resolves each
// decryption key the configuration calls for.
func (fakeDecrypter) EncryptionPublicKey(context.Context, keys.DecryptionPurpose, fapi.KeyManagementAlgorithm) (keys.PublicKeyInfo, error) {
	return keys.PublicKeyInfo{KeyID: "client-enc-1", PublicKey: &fakeDecrypterKey.PublicKey}, nil
}

var fakeDecrypterKey = func() *rsa.PrivateKey {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return key
}()

func TestNewRequiresDecryptionDependencyWhenIDTokenEncryptionConfigured(t *testing.T) {
	cfg := validConfig(t)
	cfg.Algorithms.IDTokenKeyManagement = fapi.RSAOAEP256
	cfg.Algorithms.IDTokenContentEncryption = fapi.A256GCM

	deps := validDependencies(t)
	if _, err := client.New(cfg, deps); err == nil {
		t.Fatalf("New(id_token encryption configured, no Decryption dependency) = nil error, want error")
	}

	deps.Decryption = fakeDecrypter{}
	if _, err := client.New(cfg, deps); err != nil {
		t.Fatalf("New(id_token encryption fully configured): %v", err)
	}
}

func TestNewRequiresDecryptionDependencyWhenUserInfoEncryptionConfigured(t *testing.T) {
	userInfoURL, err := fapi.ParseEndpointURL("https://as.example.com/userinfo")
	if err != nil {
		t.Fatalf("ParseEndpointURL: %v", err)
	}
	cfg := validConfig(t)
	cfg.Endpoints.UserInfo = userInfoURL
	cfg.Algorithms.UserInfoKeyManagement = fapi.RSAOAEP256
	cfg.Algorithms.UserInfoContentEncryption = fapi.A256GCM

	deps := validDependencies(t)
	if _, err := client.New(cfg, deps); err == nil {
		t.Fatalf("New(userinfo encryption configured, no Decryption dependency) = nil error, want error")
	}

	deps.Decryption = fakeDecrypter{}
	if _, err := client.New(cfg, deps); err != nil {
		t.Fatalf("New(userinfo encryption fully configured): %v", err)
	}
}

func TestNewRejectsMissingDependencies(t *testing.T) {
	cases := map[string]func(*client.Dependencies){
		"nil sessions":    func(d *client.Dependencies) { d.Sessions = nil },
		"nil keys":        func(d *client.Dependencies) { d.Keys = nil },
		"nil issuer keys": func(d *client.Dependencies) { d.IssuerKeys = nil },
		"nil http":        func(d *client.Dependencies) { d.HTTP = nil },
		"nil clock":       func(d *client.Dependencies) { d.Clock = nil },
		"nil random":      func(d *client.Dependencies) { d.Random = nil },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			deps := validDependencies(t)
			mutate(&deps)
			if _, err := client.New(validConfig(t), deps); err == nil {
				t.Fatalf("New(%s) = nil error, want error", name)
			}
		})
	}
}

// TestErrorAccessors verifies client.Error's own public contract —
// Code, PublicDescription, Error and Unwrap (client.Error has no
// HTTPStatus — it doesn't speak HTTP status codes the way server's and
// resource's Error types do) — which had no direct test of its own. A
// malformed callback query is the simplest trigger that carries a real
// underlying cause, exercising Unwrap for real rather than against a
// nil cause.
func TestErrorAccessors(t *testing.T) {
	c, err := client.New(validConfig(t), validDependencies(t))
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}

	_, err = c.CompleteAuthorization(context.Background(), client.AuthorizationCallback{RawQuery: "%zz"})
	if err == nil {
		t.Fatalf("CompleteAuthorization(malformed query) = nil error, want error")
	}
	cerr, ok := err.(*client.Error)
	if !ok {
		t.Fatalf("error type = %T, want *client.Error", err)
	}
	if cerr.Code() != client.ErrorInvalidRequest {
		t.Fatalf("Code() = %q, want %q", cerr.Code(), client.ErrorInvalidRequest)
	}
	if cerr.PublicDescription() != "callback query is malformed or contains a duplicated parameter" {
		t.Fatalf("PublicDescription() = %q, want %q", cerr.PublicDescription(), "callback query is malformed or contains a duplicated parameter")
	}
	if !strings.Contains(cerr.Error(), cerr.PublicDescription()) {
		t.Fatalf("Error() = %q, want it to include PublicDescription() %q", cerr.Error(), cerr.PublicDescription())
	}
	if cerr.Unwrap() == nil {
		t.Fatalf("Unwrap() = nil, want the underlying query-parse error")
	}
}

// TestErrorAccessorsWithoutCause covers Error()'s other format branch —
// TestErrorAccessors above only ever exercises the with-cause branch.
// A callback missing "state" entirely is the simplest trigger for a
// client.Error that carries no underlying cause.
func TestErrorAccessorsWithoutCause(t *testing.T) {
	c, err := client.New(validConfig(t), validDependencies(t))
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}

	_, err = c.CompleteAuthorization(context.Background(), client.AuthorizationCallback{RawQuery: "code=abc"})
	if err == nil {
		t.Fatalf("CompleteAuthorization(missing state) = nil error, want error")
	}
	cerr, ok := err.(*client.Error)
	if !ok {
		t.Fatalf("error type = %T, want *client.Error", err)
	}
	if cerr.Unwrap() != nil {
		t.Fatalf("Unwrap() = %v, want nil", cerr.Unwrap())
	}
	if cerr.Error() != "client: invalid_request: callback is missing state" {
		t.Fatalf("Error() = %q, want %q", cerr.Error(), "client: invalid_request: callback is missing state")
	}
}

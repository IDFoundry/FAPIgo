package client_test

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/storage"
)

// withBackchannelEndpoint gives cfg a backchannel authentication
// endpoint, which makes the client sign CIBA authentication requests.
func withBackchannelEndpoint(t *testing.T, cfg client.Config) client.Config {
	t.Helper()
	cfg.Endpoints.BackchannelAuthentication = mustParseEndpointURL(t, testIssuer+"/backchannel-authenticate")
	cfg.Algorithms.BackchannelAuthenticationRequest = fapi.ES256
	cfg.Limits.BackchannelAuthenticationRequestLifetime = time.Minute
	return cfg
}

// withMessageSigning puts cfg under the message signing profile, which
// makes the client sign its pushed request objects.
func withMessageSigning(cfg client.Config) client.Config {
	cfg.Profile = client.ProfileFAPISecurityWithMessageSigning
	cfg.Algorithms.RequestObject = fapi.ES256
	cfg.Algorithms.JARM = fapi.ES256
	cfg.Limits.RequestObjectLifetime = time.Minute
	cfg.Limits.MaxJARMResponseLifetime = time.Minute
	return cfg
}

// publishedKeyIDs is the kid of each key in set, sorted.
func publishedKeyIDs(set client.PublicKeySet) []string {
	ids := make([]string, 0, len(set.Keys))
	for _, k := range set.Keys {
		ids = append(ids, k.KeyID())
	}
	slices.Sort(ids)
	return ids
}

// keyIDs is km's kid for each of purposes, sorted.
func keyIDs(km *fakeKeyManager, purposes ...keys.SigningPurpose) []string {
	ids := make([]string, 0, len(purposes))
	for _, p := range purposes {
		ids = append(ids, km.keyID(p))
	}
	slices.Sort(ids)
	return ids
}

// TestPublicJWKSIncludesBackchannelAuthenticationRequestKey confirms a
// client configured for CIBA publishes the key it signs its
// authentication requests with. The server verifies every one of them
// against the client's registered keys, so a client whose published set
// lacks that key has each request refused, unless the key is also one
// it publishes for another purpose.
func TestPublicJWKSIncludesBackchannelAuthenticationRequestKey(t *testing.T) {
	deps := validDependencies(t)
	km := deps.Keys.(*fakeKeyManager)

	c, err := client.New(withBackchannelEndpoint(t, validConfig(t)), deps)
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	set, err := c.PublicJWKS(context.Background())
	if err != nil {
		t.Fatalf("PublicJWKS: %v", err)
	}
	want := keyIDs(km, keys.ClientAuthentication, keys.BackchannelAuthenticationRequestSigning)
	if got := publishedKeyIDs(set); !slices.Equal(got, want) {
		t.Fatalf("published kids = %v, want %v (the client assertion key and the CIBA request key)", got, want)
	}
}

// aliasingKeyManager answers for each purpose in alias with the key of
// the purpose it maps to, as a deployment does that signs under two
// purposes with one key.
type aliasingKeyManager struct {
	*fakeKeyManager
	alias map[keys.SigningPurpose]keys.SigningPurpose
}

func (m aliasingKeyManager) purpose(p keys.SigningPurpose) keys.SigningPurpose {
	if to, ok := m.alias[p]; ok {
		return to
	}
	return p
}

func (m aliasingKeyManager) Sign(ctx context.Context, req keys.SigningRequest) (keys.Signature, error) {
	req.Purpose = m.purpose(req.Purpose)
	return m.fakeKeyManager.Sign(ctx, req)
}

func (m aliasingKeyManager) PublicKey(ctx context.Context, purpose keys.SigningPurpose, algorithm fapi.SignatureAlgorithm) (keys.PublicKeyInfo, error) {
	return m.fakeKeyManager.PublicKey(ctx, m.purpose(purpose), algorithm)
}

// TestPublicJWKSPublishesASharedBackchannelKeyOnce confirms a client
// that signs its CIBA requests with its client assertion key publishes
// that key once, as it did before PublicJWKS covered CIBA.
func TestPublicJWKSPublishesASharedBackchannelKeyOnce(t *testing.T) {
	deps := validDependencies(t)
	km := deps.Keys.(*fakeKeyManager)
	deps.Keys = aliasingKeyManager{fakeKeyManager: km, alias: map[keys.SigningPurpose]keys.SigningPurpose{
		keys.BackchannelAuthenticationRequestSigning: keys.ClientAuthentication,
	}}

	c, err := client.New(withBackchannelEndpoint(t, validConfig(t)), deps)
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	set, err := c.PublicJWKS(context.Background())
	if err != nil {
		t.Fatalf("PublicJWKS: %v", err)
	}
	if got, want := publishedKeyIDs(set), keyIDs(km, keys.ClientAuthentication); !slices.Equal(got, want) {
		t.Fatalf("published kids = %v, want %v (one key, signing under both purposes)", got, want)
	}
}

// kidlessKeyManager reports no kid for purpose's key.
type kidlessKeyManager struct {
	*fakeKeyManager
	purpose keys.SigningPurpose
}

func (m kidlessKeyManager) PublicKey(ctx context.Context, purpose keys.SigningPurpose, algorithm fapi.SignatureAlgorithm) (keys.PublicKeyInfo, error) {
	info, err := m.fakeKeyManager.PublicKey(ctx, purpose, algorithm)
	if purpose == m.purpose {
		info.KeyID = ""
	}
	return info, err
}

// TestPublicJWKSRefusesABackchannelKeyWithoutAKeyID confirms the CIBA
// request key is held to the rule every published key is: a server
// selects a client's key by kid, so PublicJWKS refuses to publish one
// without. New accepts such a key (only the federation key must carry a
// kid there), so this is where a deployment finds out.
func TestPublicJWKSRefusesABackchannelKeyWithoutAKeyID(t *testing.T) {
	deps := validDependencies(t)
	deps.Keys = kidlessKeyManager{fakeKeyManager: deps.Keys.(*fakeKeyManager), purpose: keys.BackchannelAuthenticationRequestSigning}

	c, err := client.New(withBackchannelEndpoint(t, validConfig(t)), deps)
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	set, err := c.PublicJWKS(context.Background())
	if err == nil || !strings.Contains(err.Error(), "empty kid") {
		t.Fatalf("PublicJWKS = %v, %v; want an error naming the empty kid", publishedKeyIDs(set), err)
	}
}

// purposeRecorder records the signing purposes whose public key was
// asked for.
type purposeRecorder struct {
	*fakeKeyManager

	mu       sync.Mutex
	resolved map[keys.SigningPurpose]bool
}

func (m *purposeRecorder) PublicKey(ctx context.Context, purpose keys.SigningPurpose, algorithm fapi.SignatureAlgorithm) (keys.PublicKeyInfo, error) {
	m.mu.Lock()
	m.resolved[purpose] = true
	m.mu.Unlock()
	return m.fakeKeyManager.PublicKey(ctx, purpose, algorithm)
}

func (m *purposeRecorder) purposes() []keys.SigningPurpose {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []keys.SigningPurpose
	for p := range m.resolved {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}

// neverInAJWKSet are the signing keys a server never looks for in a
// client's JWK Set: the DPoP key (in each proof's header), the Client
// Instance Key (in the Client Attestation's cnf claim) and the
// federation key (in the Entity Configuration).
var neverInAJWKSet = []keys.SigningPurpose{keys.DPoPProofSigning, keys.ClientAttestationPoPSigning, keys.FederationEntitySigning}

// publishedKeysCase is a client configuration and the signing keys its
// client publishes.
type publishedKeysCase struct {
	cfg       func(t *testing.T) client.Config
	deps      func(deps *client.Dependencies)
	published []keys.SigningPurpose
}

// TestPublicJWKSPublishesEverySigningKeyNewResolves ties PublicJWKS to
// the keys New checks at startup, which are the keys the configuration
// makes this client sign with. A server verifies what each signs against
// the client's registered keys, so PublicJWKS must publish every one of
// them, except those in neverInAJWKSet. A signing purpose New starts
// resolving fails here until it is published or added to those.
func TestPublicJWKSPublishesEverySigningKeyNewResolves(t *testing.T) {
	for name, tc := range map[string]publishedKeysCase{
		"private_key_jwt": {
			cfg:       validConfig,
			published: []keys.SigningPurpose{keys.ClientAuthentication},
		},
		"self-signed certificate": {
			cfg: func(t *testing.T) client.Config {
				cfg := validConfig(t)
				cfg.ClientAuthMethod = storage.ClientAuthMethodSelfSignedTLSClientAuth
				cfg.Algorithms.ClientAuthentication = 0
				cfg.Limits.ClientAssertionLifetime = 0
				return cfg
			},
		},
		"attestation": {
			cfg: func(t *testing.T) client.Config {
				cfg := validConfig(t)
				cfg.ClientAuthMethod = storage.ClientAuthMethodAttestation
				cfg.Algorithms.ClientAuthentication = 0
				cfg.Limits.ClientAssertionLifetime = 0
				cfg.Algorithms.ClientAttestationPoP = fapi.ES256
				return cfg
			},
			deps: func(deps *client.Dependencies) {
				deps.Attestation = fakeAttestationSource{attestation: testAttestationJWT}
			},
		},
		"message signing": {
			cfg:       func(t *testing.T) client.Config { return withMessageSigning(validConfig(t)) },
			published: []keys.SigningPurpose{keys.ClientAuthentication, keys.RequestObjectSigning},
		},
		"CIBA": {
			cfg:       func(t *testing.T) client.Config { return withBackchannelEndpoint(t, validConfig(t)) },
			published: []keys.SigningPurpose{keys.ClientAuthentication, keys.BackchannelAuthenticationRequestSigning},
		},
		"federation": {
			cfg:       federationConfiguredConfig,
			published: []keys.SigningPurpose{keys.ClientAuthentication},
		},
		"message signing, CIBA and federation": {
			cfg: func(t *testing.T) client.Config {
				return withBackchannelEndpoint(t, withMessageSigning(federationConfiguredConfig(t)))
			},
			published: []keys.SigningPurpose{keys.ClientAuthentication, keys.RequestObjectSigning, keys.BackchannelAuthenticationRequestSigning},
		},
	} {
		t.Run(name, tc.check)
	}
}

// check builds tc's client and compares the signing keys New resolved,
// and the keys PublicJWKS returns, with those tc publishes.
func (tc publishedKeysCase) check(t *testing.T) {
	deps := validDependencies(t)
	if tc.deps != nil {
		tc.deps(&deps)
	}
	km := deps.Keys.(*fakeKeyManager)
	recorder := &purposeRecorder{fakeKeyManager: km, resolved: map[keys.SigningPurpose]bool{}}
	deps.Keys = recorder

	c, err := client.New(tc.cfg(t), deps)
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	tc.checkResolved(t, recorder.purposes())

	set, err := c.PublicJWKS(context.Background())
	if err != nil {
		t.Fatalf("PublicJWKS: %v", err)
	}
	if got, want := publishedKeyIDs(set), keyIDs(km, tc.published...); !slices.Equal(got, want) {
		t.Errorf("published kids = %v, want %v", got, want)
	}
}

// checkResolved checks that every signing key New resolved is one tc
// publishes or one of neverInAJWKSet, and that New resolved every key
// tc publishes.
func (tc publishedKeysCase) checkResolved(t *testing.T, resolved []keys.SigningPurpose) {
	t.Helper()
	for _, purpose := range resolved {
		if !slices.Contains(tc.published, purpose) && !slices.Contains(neverInAJWKSet, purpose) {
			t.Errorf("New resolves the %v key, which PublicJWKS doesn't publish: publish it, or list it with the keys a server never looks for in a JWK Set", purpose)
		}
	}
	for _, purpose := range tc.published {
		if !slices.Contains(resolved, purpose) {
			t.Errorf("PublicJWKS publishes the %v key, which New doesn't resolve", purpose)
		}
	}
}

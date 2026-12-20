package server_test

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/clientassertion"
	"go.idfoundry.dev/fapigo/internal/dpop"
	"go.idfoundry.dev/fapigo/keys/ephemeral"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// dpopProofSignedWith returns a DPoP proof for POST endpoint, signed
// with a fresh key for alg.
func dpopProofSignedWith(t *testing.T, alg fapi.SignatureAlgorithm, endpoint string, now time.Time) string {
	t.Helper()
	var signer crypto.Signer
	switch alg {
	case fapi.ES256:
		signer = generateKey(t)
	case fapi.ES384, fapi.ES512:
		key, err := ephemeral.GenerateSigner(alg)
		if err != nil {
			t.Fatalf("GenerateSigner(%v): %v", alg, err)
		}
		signer = key
	case fapi.PS256:
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatalf("rsa.GenerateKey: %v", err)
		}
		signer = key
	case fapi.EdDSA, fapi.Ed25519:
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("ed25519.GenerateKey: %v", err)
		}
		signer = key
	default:
		t.Fatalf("no test key for %v", alg)
	}
	target, err := url.Parse(endpoint)
	if err != nil {
		t.Fatalf("url.Parse: %v", err)
	}
	proof, err := dpop.CreateProof(dpop.ProofRequest{Signer: signer, Algorithm: alg, Method: "POST", URL: target, Now: now})
	if err != nil {
		t.Fatalf("CreateProof(%v): %v", alg, err)
	}
	return proof
}

// dpopAlgorithmCases are the guard cases every DPoP verifier must meet:
// the empty policy accepts ES256, PS256 and EdDSA but not Ed25519, ES384
// or ES512, which the type gained after that default was fixed, and a
// set policy refuses whatever it leaves out — EdDSA and Ed25519
// included, though they name the same signature. ES384 and ES512 are
// refused with the config's ExtensionAlgorithms off, and with it on
// unless the policy lists them; extensions is that switch, and is on
// for every case whose policy lists one, which New would refuse
// otherwise.
var dpopAlgorithmCases = []struct {
	name       string
	policy     []fapi.SignatureAlgorithm
	alg        fapi.SignatureAlgorithm
	extensions bool
	accepted   bool
}{
	{"default accepts ES256", nil, fapi.ES256, false, true},
	{"default accepts PS256", nil, fapi.PS256, false, true},
	{"default accepts EdDSA", nil, fapi.EdDSA, false, true},
	{"listed EdDSA", []fapi.SignatureAlgorithm{fapi.EdDSA}, fapi.EdDSA, false, true},
	{"unlisted ES256", []fapi.SignatureAlgorithm{fapi.EdDSA}, fapi.ES256, false, false},
	{"unlisted PS256", []fapi.SignatureAlgorithm{fapi.ES256, fapi.EdDSA}, fapi.PS256, false, false},
	{"unlisted EdDSA", []fapi.SignatureAlgorithm{fapi.ES256}, fapi.EdDSA, false, false},
	{"default refuses Ed25519", nil, fapi.Ed25519, false, false},
	{"listed Ed25519", []fapi.SignatureAlgorithm{fapi.Ed25519}, fapi.Ed25519, false, true},
	{"Ed25519 with only EdDSA listed", []fapi.SignatureAlgorithm{fapi.ES256, fapi.EdDSA}, fapi.Ed25519, false, false},
	{"EdDSA with only Ed25519 listed", []fapi.SignatureAlgorithm{fapi.ES256, fapi.Ed25519}, fapi.EdDSA, false, false},
	{"default refuses ES384", nil, fapi.ES384, false, false},
	{"default refuses ES512", nil, fapi.ES512, false, false},
	{"extensions on, default refuses ES384", nil, fapi.ES384, true, false},
	{"extensions on, default refuses ES512", nil, fapi.ES512, true, false},
	{"listed ES384", []fapi.SignatureAlgorithm{fapi.ES256, fapi.ES384}, fapi.ES384, true, true},
	{"listed ES512", []fapi.SignatureAlgorithm{fapi.ES512}, fapi.ES512, true, true},
	{"ES384 with only ES512 listed", []fapi.SignatureAlgorithm{fapi.ES256, fapi.ES512}, fapi.ES384, true, false},
	{"ES512 with only ES384 listed", []fapi.SignatureAlgorithm{fapi.ES256, fapi.ES384}, fapi.ES512, true, false},
}

func newHarnessWithDPoPProofAlgorithms(t *testing.T, policy []fapi.SignatureAlgorithm, extensions bool) harness {
	t.Helper()
	return newHarnessWithBackchannelConfig(t, memstore.NewBackchannelAuthenticationStore(), func(c *server.Config) {
		c.Algorithms.DPoPProof = policy
		c.ExtensionAlgorithms = extensions
	})
}

func TestDPoPProofAlgorithmsAtBackchannelAuthentication(t *testing.T) {
	for _, tc := range dpopAlgorithmCases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarnessWithDPoPProofAlgorithms(t, tc.policy, tc.extensions)
			action, err := h.server.BeginBackchannelAuthentication(context.Background(), server.BeginBackchannelAuthenticationRequest{
				HTTP:       server.FormRequest{Parameters: backchannelFormParams(h.clientAssertion(t), h.backchannelRequestObject(t, standardBackchannelParams(t)))},
				DPoPProofs: []string{dpopProofSignedWith(t, tc.alg, testBackchannelAuthenticationEndpoint, h.now)},
			})
			if err != nil {
				t.Fatalf("BeginBackchannelAuthentication: %v", err)
			}
			localErr, refused := action.(server.BackchannelAuthenticationLocalError)
			switch {
			case tc.accepted && refused:
				t.Fatalf("refused with %v, want the proof accepted", localErr.Error)
			case !tc.accepted && !refused:
				t.Fatalf("action = %T, want BackchannelAuthenticationLocalError", action)
			case !tc.accepted && localErr.Error.Code() != server.ErrorInvalidDPoPProof:
				t.Fatalf("error code = %q, want %q", localErr.Error.Code(), server.ErrorInvalidDPoPProof)
			}
		})
	}
}

func TestDPoPProofAlgorithmsAtTokenEndpoint(t *testing.T) {
	for _, tc := range dpopAlgorithmCases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarnessWithDPoPProofAlgorithms(t, tc.policy, tc.extensions)
			required := beginBackchannel(t, h, standardBackchannelParams(t))
			approveBackchannel(t, h, required.Handle)
			_, err := h.server.ExchangeBackchannelAuthentication(context.Background(), server.BackchannelTokenExchangeRequest{
				HTTP: server.FormRequest{Parameters: []server.FormParameter{
					formParam("client_assertion", h.clientAssertion(t)),
					formParam("client_assertion_type", clientassertion.AssertionType),
					formParam("grant_type", server.CIBAGrantType),
					formParam("auth_req_id", required.AuthReqID.String()),
				}},
				DPoPProofs: []string{dpopProofSignedWith(t, tc.alg, testTokenEndpoint, h.now)},
			})
			checkDPoPAlgorithmOutcome(t, err, tc.accepted)
		})
	}
}

func checkDPoPAlgorithmOutcome(t *testing.T, err error, accepted bool) {
	t.Helper()
	if accepted {
		if err != nil {
			t.Fatalf("err = %v, want the proof accepted", err)
		}
		return
	}
	if code := serverErrorCode(t, err); code != server.ErrorInvalidDPoPProof {
		t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidDPoPProof)
	}
}

func TestMetadataListsDPoPProofAlgorithms(t *testing.T) {
	for name, tc := range map[string]struct {
		policy server.AlgorithmSet
		want   []string
	}{
		"default":    {nil, []string{"ES256", "PS256", "EdDSA"}},
		"configured": {server.AlgorithmSet{fapi.EdDSA, fapi.ES256}, []string{"EdDSA", "ES256"}},
		"Ed25519":    {server.AlgorithmSet{fapi.Ed25519, fapi.ES256}, []string{"Ed25519", "ES256"}},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := validConfig(t)
			cfg.Algorithms.DPoPProof = tc.policy
			srv, err := server.New(cfg, validDependencies())
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			if got := srv.Metadata(context.Background()).DPoPSigningAlgValuesSupported; !slices.Equal(got, tc.want) {
				t.Fatalf("DPoPSigningAlgValuesSupported = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestNewRefusesInvalidDPoPProofAlgorithm(t *testing.T) {
	cfg := validConfig(t)
	cfg.Algorithms.DPoPProof = server.AlgorithmSet{fapi.ES256, fapi.SignatureAlgorithm(200)}
	_, err := server.New(cfg, validDependencies())
	if err == nil || !strings.Contains(err.Error(), "Config.Algorithms.DPoPProof") {
		t.Fatalf("New = %v, want a Config.Algorithms.DPoPProof error", err)
	}
}

// TestNewWiresAutomaticRegistrationFederationAlgorithms proves server.New
// passes AutomaticRegistrationConfig.FederationAlgorithms through to the
// resolver: the fixture's Trust Chain is signed with ES256, so a set
// leaving ES256 out makes the RP unresolvable and its PAR request fails
// client authentication, while one listing it resolves.
func TestNewWiresAutomaticRegistrationFederationAlgorithms(t *testing.T) {
	for name, tc := range map[string]struct {
		algorithms server.AlgorithmSet
		wantCode   server.ErrorCode
	}{
		"listed":   {server.AlgorithmSet{fapi.PS256, fapi.ES256}, ""},
		"unlisted": {server.AlgorithmSet{fapi.PS256, fapi.EdDSA}, server.ErrorInvalidClient},
	} {
		t.Run(name, func(t *testing.T) {
			f := setupAutomaticRegistrationFixture(t, testRedirectURI)
			srv := newAutomaticRegistrationTestServer(t, f, func(cfg *server.Config, _ *server.Dependencies) {
				cfg.AutomaticRegistration.FederationAlgorithms = tc.algorithms
			})
			assertion, err := clientassertion.CreateAssertion(clientassertion.AssertionRequest{
				Signer: f.rpOIDCKey, Algorithm: fapi.ES256, KeyID: "rp-oidc",
				ClientID: f.rpID, Audience: testIssuer,
				Now: f.now, Lifetime: 30 * time.Second,
			})
			if err != nil {
				t.Fatalf("CreateAssertion: %v", err)
			}
			_, err = srv.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
				HTTP: server.FormRequest{Parameters: plainFormParameters(t, assertion, nil)},
			})
			if tc.wantCode == "" {
				if err != nil {
					t.Fatalf("PushAuthorizationRequest: %v", err)
				}
				return
			}
			if code := serverErrorCode(t, err); code != tc.wantCode {
				t.Fatalf("error code = %q, want %q", code, tc.wantCode)
			}
		})
	}
}

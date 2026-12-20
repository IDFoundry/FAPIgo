package server_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/clientassertion"
	"go.idfoundry.dev/fapigo/internal/clientattestation"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
)

// floorTestFloor is the Limits.MinRSAModulusBits these tests raise the
// floor to, above the 2048-bit keys they present.
const floorTestFloor = 3072

var rsaTestKeys = struct {
	sync.Mutex
	bySize map[int]*rsa.PrivateKey
}{bySize: map[int]*rsa.PrivateKey{}}

// rsaTestKey returns an RSA key of bits, generated once per test binary:
// a 3072-bit key takes a noticeable part of a second.
func rsaTestKey(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	rsaTestKeys.Lock()
	defer rsaTestKeys.Unlock()
	if key, ok := rsaTestKeys.bySize[bits]; ok {
		return key
	}
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("rsa.GenerateKey(%d): %v", bits, err)
	}
	rsaTestKeys.bySize[bits] = key
	return key
}

// withMinRSAModulusBits rebuilds h's server with
// Limits.MinRSAModulusBits set to bits.
func withMinRSAModulusBits(t *testing.T, h harness, bits int) harness {
	t.Helper()
	cfg := h.cfg
	cfg.Limits.MinRSAModulusBits = bits
	srv, err := server.New(cfg, h.deps)
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	h.server, h.cfg = srv, cfg
	return h
}

// wantRSAKeyTooSmall fails t unless err is code, caused by an RSA key
// under the floor, and was never a signature check's.
func wantRSAKeyTooSmall(t *testing.T, err error, code server.ErrorCode) {
	t.Helper()
	if got := serverErrorCode(t, err); got != code {
		t.Fatalf("error code = %q, want %q (err %v)", got, code, err)
	}
	if !errors.Is(err, jose.ErrRSAKeyTooSmall) || errors.Is(err, jose.ErrInvalidSignature) {
		t.Fatalf("err = %v, want it caused by jose.ErrRSAKeyTooSmall before any signature check", err)
	}
}

func TestNewChecksMinRSAModulusBits(t *testing.T) {
	for _, tc := range []struct {
		bits int
		ok   bool
	}{
		{0, true}, {2048, true}, {3072, true}, {4096, true},
		{-1, false}, {1, false}, {2047, false}, {4097, false}, {8192, false},
	} {
		cfg := validConfig(t)
		cfg.Limits.MinRSAModulusBits = tc.bits
		_, err := server.New(cfg, validDependencies())
		if tc.ok && err != nil {
			t.Errorf("MinRSAModulusBits %d: New = %v, want accepted", tc.bits, err)
		}
		if !tc.ok && (err == nil || !strings.Contains(err.Error(), "Config.Limits.MinRSAModulusBits")) {
			t.Errorf("MinRSAModulusBits %d: New = %v, want it refused", tc.bits, err)
		}
	}
}

// TestDPoPProofRSAKeyUnderFloor: a DPoP proof whose "jwk" is an RSA key
// under Limits.MinRSAModulusBits is invalid_dpop_proof before its
// signature is checked; one at the floor reaches the signature check
// (and fails it: the proof's signature is junk).
func TestDPoPProofRSAKeyUnderFloor(t *testing.T) {
	for _, tc := range []struct {
		name  string
		floor int
		bits  int
		want  error
	}{
		{"2048-bit key, default floor", 0, 2048, jose.ErrInvalidSignature},
		{"2048-bit key, 3072-bit floor", floorTestFloor, 2048, jose.ErrRSAKeyTooSmall},
		{"3072-bit key, 3072-bit floor", floorTestFloor, 3072, jose.ErrInvalidSignature},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := withMinRSAModulusBits(t, newHarness(t, server.ProfileFAPISecurity, true), tc.floor)
			_, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
				HTTP:       server.FormRequest{Parameters: plainFormParameters(t, h.clientAssertion(t), nil)},
				DPoPProofs: []string{expensiveRSADPoPProof(tc.bits, 65537, h.now, testPAREndpoint)},
			})
			if code := serverErrorCode(t, err); code != server.ErrorInvalidDPoPProof {
				t.Fatalf("error code = %q, want %q", code, server.ErrorInvalidDPoPProof)
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want it caused by %v", err, tc.want)
			}
		})
	}
}

// TestClientAssertionRSAKeyUnderFloor: a client's PS256 key under
// Limits.MinRSAModulusBits verifies no client assertion: it is passed
// over before any signature check, so the client is invalid_client.
func TestClientAssertionRSAKeyUnderFloor(t *testing.T) {
	key := rsaTestKey(t, 2048)
	h := newHarness(t, server.ProfileFAPISecurity, true)
	h.cfg.Algorithms.ClientAssertion = server.AlgorithmSet{fapi.ES256, fapi.PS256}
	registerTestClient(t, h, func(c *storage.RegisteredClientConfig) { c.ClientAssertionAlgorithm = fapi.PS256 })
	h.deps.ClientKeys.(*fakeClientKeySource).keysByClient[testClientID] = []keys.VerificationKey{{Algorithm: fapi.PS256, PublicKey: &key.PublicKey}}
	push := func(h harness) error {
		assertion, err := clientassertion.CreateAssertion(clientassertion.AssertionRequest{
			Signer: key, Algorithm: fapi.PS256, ClientID: testClientID.String(), Audience: testIssuer,
			Now: h.now, Lifetime: 30 * time.Second,
		})
		if err != nil {
			t.Fatalf("CreateAssertion: %v", err)
		}
		_, err = h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
			HTTP:       server.FormRequest{Parameters: plainFormParameters(t, assertion, nil)},
			DPoPProofs: []string{createDPoPProofForPAR(t, generateKey(t), h.now)},
		})
		return err
	}
	if err := push(withMinRSAModulusBits(t, h, 0)); err != nil {
		t.Fatalf("2048-bit key, default floor: %v, want accepted", err)
	}
	wantRSAKeyTooSmall(t, push(withMinRSAModulusBits(t, h, floorTestFloor)), server.ErrorInvalidClient)
}

// TestNewRefusesOwnRSASigningKeyUnderFloor: New refuses a signing key of
// the server's own under Limits.MinRSAModulusBits.
func TestNewRefusesOwnRSASigningKeyUnderFloor(t *testing.T) {
	cfg := validConfig(t)
	cfg.Algorithms.IDToken = server.AlgorithmSet{fapi.ES256, fapi.PS256}
	deps := validDependencies()
	deps.Keys = newRSKeyManager(t, fapi.ES256, fapi.PS256) // a 2048-bit PS256 key
	if _, err := server.New(cfg, deps); err != nil {
		t.Fatalf("default floor: New = %v, want accepted", err)
	}
	cfg.Limits.MinRSAModulusBits = floorTestFloor
	_, err := server.New(cfg, deps)
	if err == nil || !strings.Contains(err.Error(), "under Config.Limits.MinRSAModulusBits") || !errors.Is(err, jose.ErrRSAKeyTooSmall) {
		t.Fatalf("3072-bit floor: New = %v, want the 2048-bit PS256 key refused", err)
	}
}

// TestIDTokenEncryptionKeyUnderFloor: the server encrypts an ID token to
// none of a client's RSA-OAEP-256 keys under Limits.MinRSAModulusBits:
// it passes over them to a longer one, and fails with server_error when
// there is none.
func TestIDTokenEncryptionKeyUnderFloor(t *testing.T) {
	short, long := rsaTestKey(t, 2048), rsaTestKey(t, floorTestFloor)
	exchange := func(encryptionKeys []keys.ClientEncryptionKey) (server.TokenResult, error) {
		h := newHarnessWithIDTokenEncryption(t,
			server.KeyManagementAlgorithmSet{fapi.RSAOAEP256}, server.ContentEncryptionAlgorithmSet{fapi.A256GCM},
			&fakeClientEncryptionKeys{keysByClient: map[fapi.ClientID][]keys.ClientEncryptionKey{testClientID: encryptionKeys}},
			func(c *server.Config) { c.Limits.MinRSAModulusBits = floorTestFloor },
		)
		code := completeSuccessfulAuthorization(t, h, []string{"openid", "accounts"})
		return h.server.ExchangeAuthorizationCode(context.Background(), server.AuthorizationCodeExchangeRequest{
			HTTP:       server.FormRequest{Parameters: exchangeFormParams(h.clientAssertion(t), code, testRedirectURI, testCodeVerifier)},
			DPoPProofs: []string{createDPoPProof(t, generateKey(t), h.now)},
		})
	}
	result, err := exchange([]keys.ClientEncryptionKey{
		{KeyID: "short", Algorithm: fapi.RSAOAEP256, PublicKey: &short.PublicKey},
		{KeyID: "long", Algorithm: fapi.RSAOAEP256, PublicKey: &long.PublicKey},
	})
	if err != nil {
		t.Fatalf("with a 3072-bit key after the 2048-bit one: %v", err)
	}
	if kid := jweKeyID(t, result.IDToken.Reveal()); kid != "long" {
		t.Fatalf("ID token encrypted to %q, want the 3072-bit key", kid)
	}
	_, err = exchange([]keys.ClientEncryptionKey{{KeyID: "short", Algorithm: fapi.RSAOAEP256, PublicKey: &short.PublicKey}})
	if code := serverErrorCode(t, err); code != server.ErrorServerError || !errors.Is(err, jose.ErrRSAKeyTooSmall) {
		t.Fatalf("with only the 2048-bit key: err = %v, want server_error caused by jose.ErrRSAKeyTooSmall", err)
	}
}

// jweKeyID returns the "kid" of compact's JWE header.
func jweKeyID(t *testing.T, compact string) string {
	t.Helper()
	header, _, _ := strings.Cut(compact, ".")
	var h struct {
		KeyID string `json:"kid"`
	}
	raw, err := base64.RawURLEncoding.DecodeString(header)
	if err != nil {
		t.Fatalf("decode JWE header: %v", err)
	}
	if err := json.Unmarshal(raw, &h); err != nil {
		t.Fatalf("decode JWE header: %v", err)
	}
	return h.KeyID
}

// rsaAttestationHarness is an attestation harness whose client and
// server use PS256 for the Client Attestation and its PoP, with trust as
// the server's AttesterTrust and Limits.MinRSAModulusBits floor.
func rsaAttestationHarness(t *testing.T, trust server.AttesterTrust, floor int) harness {
	t.Helper()
	return newAttestationHarness(t, time.Now(), nil, trust, func(cfg *server.Config, client *storage.RegisteredClientConfig) {
		cfg.Algorithms.ClientAttestation = server.AlgorithmSet{fapi.PS256}
		cfg.Algorithms.ClientAttestationPoP = server.AlgorithmSet{fapi.ES256, fapi.PS256}
		cfg.Limits.MinRSAModulusBits = floor
		client.ClientAttestationAlgorithm = fapi.PS256
	})
}

// requestWithSignedAttestation runs a client_credentials request with a
// Client Attestation signed by attester under PS256 (carrying x5c, if
// set), binding instance, and a PoP signed by instance under
// instanceAlg.
func requestWithSignedAttestation(t *testing.T, h harness, attester crypto.Signer, x5c json.RawMessage, instance crypto.Signer, instanceAlg fapi.SignatureAlgorithm) error {
	t.Helper()
	jwk, err := jose.NewJWK(instance.Public(), instanceAlg)
	if err != nil {
		t.Fatalf("NewJWK: %v", err)
	}
	jwkJSON, err := jwk.MarshalJSON()
	if err != nil {
		t.Fatalf("MarshalJSON: %v", err)
	}
	sign := func(signer crypto.Signer, header jose.Header, claims map[string]any) string {
		payload, err := json.Marshal(claims)
		if err != nil {
			t.Fatalf("marshal claims: %v", err)
		}
		compact, err := jose.Sign(signer, header, payload)
		if err != nil {
			t.Fatalf("jose.Sign: %v", err)
		}
		return compact
	}
	attestation := sign(attester, jose.Header{Algorithm: fapi.PS256, Type: clientattestation.TypHeader, X5C: x5c}, map[string]any{
		"iss": testAttesterIssuer, "sub": testClientID.String(),
		"iat": h.now.Unix(), "exp": h.now.Add(time.Hour).Unix(),
		"cnf": map[string]any{"jwk": json.RawMessage(jwkJSON)},
	})
	pop := sign(instance, jose.Header{Algorithm: instanceAlg, Type: clientattestation.PoPTypHeader}, map[string]any{
		"iss": testClientID.String(), "aud": testIssuer, "jti": "jti-rsa-floor", "iat": h.now.Unix(),
	})
	_, err = h.server.RequestClientCredentialsToken(context.Background(), server.ClientCredentialsTokenRequest{
		HTTP:                  server.FormRequest{Parameters: attestationClientCredentialsFormParams("accounts")},
		ClientAttestations:    []string{attestation},
		ClientAttestationPoPs: []string{pop},
		DPoPProofs:            []string{createDPoPProof(t, generateKey(t), h.now)},
	})
	return err
}

// TestRegisteredAttesterRSAKeyUnderFloor: a registered attester key under
// Limits.MinRSAModulusBits verifies no Client Attestation.
func TestRegisteredAttesterRSAKeyUnderFloor(t *testing.T) {
	attester := rsaTestKey(t, 2048)
	trust := registeredAttesterTrust(fapi.PS256, &attester.PublicKey)
	if err := requestWithSignedAttestation(t, rsaAttestationHarness(t, trust, 0), attester, nil, generateKey(t), fapi.ES256); err != nil {
		t.Fatalf("default floor: %v, want accepted", err)
	}
	err := requestWithSignedAttestation(t, rsaAttestationHarness(t, trust, floorTestFloor), attester, nil, generateKey(t), fapi.ES256)
	wantRSAKeyTooSmall(t, err, server.ErrorInvalidClient)
}

// TestX5CAttesterRSALeafUnderFloor: an attester certificate whose RSA key
// is under Limits.MinRSAModulusBits establishes no attester key.
func TestX5CAttesterRSALeafUnderFloor(t *testing.T) {
	root := newTestCert(t, "root", certOptions{isCA: true})
	attester := rsaTestKey(t, 2048)
	leaf := newTestCert(t, "rsa attester", certOptions{parent: &root, key: attester})
	trust := server.X5CAttesterChain{
		Revocation:    server.NoClientCertificateRevocationCheck{},
		TrustAnchors:  server.StaticAttesterTrustAnchors{Roots: poolOf(root)},
		IssuerBinding: server.AttesterIssuerByTrustAnchors,
	}
	if err := requestWithSignedAttestation(t, rsaAttestationHarness(t, trust, 0), attester, x5cOf(leaf), generateKey(t), fapi.ES256); err != nil {
		t.Fatalf("default floor: %v, want accepted", err)
	}
	err := requestWithSignedAttestation(t, rsaAttestationHarness(t, trust, floorTestFloor), attester, x5cOf(leaf), generateKey(t), fapi.ES256)
	wantRSAKeyTooSmall(t, err, server.ErrorInvalidClient)
}

// TestAttestationInstanceRSAKeyUnderFloor: a Client Instance Key under
// Limits.MinRSAModulusBits verifies no Client Attestation PoP, even
// though the attestation binding it verified.
func TestAttestationInstanceRSAKeyUnderFloor(t *testing.T) {
	attester, instance := rsaTestKey(t, floorTestFloor), rsaTestKey(t, 2048)
	trust := registeredAttesterTrust(fapi.PS256, &attester.PublicKey)
	if err := requestWithSignedAttestation(t, rsaAttestationHarness(t, trust, 0), attester, nil, instance, fapi.PS256); err != nil {
		t.Fatalf("default floor: %v, want accepted", err)
	}
	err := requestWithSignedAttestation(t, rsaAttestationHarness(t, trust, floorTestFloor), attester, nil, instance, fapi.PS256)
	wantRSAKeyTooSmall(t, err, server.ErrorInvalidClient)
}

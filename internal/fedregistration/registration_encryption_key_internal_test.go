package fedregistration

import (
	"crypto"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/jose"
)

// encryptionEntry is pub's JWK Set entry as a key to encrypt to with
// alg, with changes applied to its members (nil removes one).
func encryptionEntry(t *testing.T, pub crypto.PublicKey, alg fapi.KeyManagementAlgorithm, changes map[string]any) json.RawMessage {
	t.Helper()
	jwk, err := jose.NewEncryptionJWK(pub, alg)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := jwk.WithKeyID("enc").MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	var members map[string]any
	if err := json.Unmarshal(raw, &members); err != nil {
		t.Fatal(err)
	}
	for name, value := range changes {
		if value == nil {
			delete(members, name)
			continue
		}
		members[name] = value
	}
	if raw, err = json.Marshal(members); err != nil {
		t.Fatal(err)
	}
	return raw
}

// ecEncryptionEntry is a new key's JWK Set entry, for ECDH-ES+A256KW.
func ecEncryptionEntry(t *testing.T) json.RawMessage {
	t.Helper()
	key, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return encryptionEntry(t, key.PublicKey(), fapi.ECDHESA256KW, nil)
}

// rpJWKSWith is testRPJWKS with entries after its own.
func rpJWKSWith(t *testing.T, entries ...json.RawMessage) string {
	t.Helper()
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal([]byte(testRPJWKS), &set); err != nil {
		t.Fatal(err)
	}
	set.Keys = append(set.Keys, entries...)
	jwks, err := json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	return string(jwks)
}

// rsaEncryptionEntry is a new RSA key's JWK Set entry, for RSA-OAEP-256.
func rsaEncryptionEntry(t *testing.T, bits int) json.RawMessage {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return encryptionEntry(t, &key.PublicKey, fapi.RSAOAEP256, nil)
}

// The two ways a Relying Party's JWK Set can lack a key to encrypt to,
// as registration reports them.
const (
	noEncryptionKey       = "JWK Set holds no key to encrypt"
	encryptionKeyTooShort = "JWK Set is long enough to encrypt"
)

// TestRegistrationRequiresAnEncryptionKey: a Relying Party asking for ID
// tokens or UserInfo responses encrypted with a pair the OP offers
// registers only when its JWK Set holds a key the OP would encrypt them
// to: for the key management algorithm it names, meant for encryption,
// and no shorter than MinRSAModulusBits. The error names the parameter.
func TestRegistrationRequiresAnEncryptionKey(t *testing.T) {
	ec, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, shortKey, longKey := ecEncryptionEntry(t), rsaEncryptionEntry(t, 2048), rsaEncryptionEntry(t, 3072)
	for _, tc := range []struct {
		name, alg string
		keys      []json.RawMessage
		want      string // "" when the Relying Party registers
	}{
		{"its algorithm's key", "ECDH-ES+A256KW", []json.RawMessage{longKey, ecKey}, ""},
		{"a key marked for encryption alone", "ECDH-ES+A256KW", []json.RawMessage{encryptionEntry(t, ec.PublicKey(), fapi.ECDHESA256KW, map[string]any{"alg": nil})}, ""},
		{"a long enough RSA key after a short one", "RSA-OAEP-256", []json.RawMessage{shortKey, longKey}, ""},
		{"a short RSA key after a long enough one", "RSA-OAEP-256", []json.RawMessage{longKey, shortKey}, ""},
		{"no encryption key", "ECDH-ES+A256KW", nil, noEncryptionKey},
		{"another algorithm's key", "ECDH-ES+A256KW", []json.RawMessage{longKey}, noEncryptionKey},
		{"a key marked for signatures", "ECDH-ES+A256KW", []json.RawMessage{encryptionEntry(t, ec.PublicKey(), fapi.ECDHESA256KW, map[string]any{"use": "sig"})}, noEncryptionKey},
		{"only a short RSA key", "RSA-OAEP-256", []json.RawMessage{ecKey, shortKey}, encryptionKeyTooShort},
	} {
		jwks := rpJWKSWith(t, tc.keys...)
		for param, what := range map[string]string{"id_token": "ID tokens", "userinfo": "UserInfo responses"} {
			t.Run(tc.name+", "+param, func(t *testing.T) {
				want := ""
				if tc.want != "" {
					want = tc.want + " " + what + " to"
				}
				checkRegistrationForEncryption(t, param, tc.alg, jwks, want)
			})
		}
	}
}

// checkRegistrationForEncryption registers a Relying Party with jwks that
// asks for param's responses encrypted with alg, at an OP that encrypts
// to RSA keys of at least 3072 bits, and fails t unless it registers when
// want is "", or is refused with an error naming the parameter and
// containing want.
func checkRegistrationForEncryption(t *testing.T, param, alg, jwks, want string) {
	t.Helper()
	cfg := encryptingOPConfig()
	cfg.IDTokenEncryptionKeyManagementAlgorithms = []fapi.KeyManagementAlgorithm{fapi.ECDHESA256KW, fapi.RSAOAEP256}
	cfg.UserInfoEncryptionKeyManagementAlgorithms = cfg.IDTokenEncryptionKeyManagementAlgorithms
	cfg.MinRSAModulusBits = 3072
	_, _, err := call(t, newTestAutomaticClientRepository(cfg), `{
		"redirect_uris": ["https://rp.example.org/cb"],
		"token_endpoint_auth_method": "private_key_jwt",
		"token_endpoint_auth_signing_alg": "ES256",
		"`+param+`_encrypted_response_alg": "`+alg+`",
		"`+param+`_encrypted_response_enc": "A256GCM",
		"jwks": `+jwks+`
	}`)
	if want == "" {
		if err != nil {
			t.Fatalf("registeredClientConfigFromMetadata: %v", err)
		}
		return
	}
	if err == nil || !strings.Contains(err.Error(), param+"_encrypted_response_alg "+alg+": ") || !strings.Contains(err.Error(), want) {
		t.Fatalf("registeredClientConfigFromMetadata = %v, want an error naming %s and containing %q", err, param, want)
	}
	if small := errors.Is(err, jose.ErrRSAKeyTooSmall); small != strings.HasPrefix(want, encryptionKeyTooShort) {
		t.Errorf("errors.Is(err, ErrRSAKeyTooSmall) = %v", small)
	}
}

// TestAutomaticRegistrationConfigMinRSAModulusBits: zero and 2048 to
// 4096 bits are accepted, as Limits.MinRSAModulusBits accepts them;
// anything else is refused, naming the field.
func TestAutomaticRegistrationConfigMinRSAModulusBits(t *testing.T) {
	for bits, ok := range map[int]bool{0: true, 2048: true, 4096: true, 2047: false, 4097: false, -1: false} {
		cfg := encryptingOPConfig()
		cfg.MaxCacheAge, cfg.MinRSAModulusBits = 1, bits
		err := cfg.validate()
		if ok && err != nil {
			t.Errorf("validate with MinRSAModulusBits %d: %v", bits, err)
		}
		if !ok && (err == nil || !strings.Contains(err.Error(), "federation: AutomaticRegistrationConfig.MinRSAModulusBits must be")) {
			t.Errorf("validate with MinRSAModulusBits %d = %v, want an error naming the field", bits, err)
		}
	}
}

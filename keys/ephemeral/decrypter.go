package ephemeral

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/rsa"
	"fmt"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/jwe"
	"go.idfoundry.dev/fapigo/keys"
)

// decryptionKeys holds this KeyManager's decryption-purpose keys,
// separate from the signing-purpose map NewKeyManager populates —
// decryption support is opt-in via NewKeyManagerWithDecryption, so a
// plain NewKeyManager (the common case) never allocates it.
type decryptionKeys struct {
	keys       map[keys.DecryptionPurpose]crypto.PrivateKey
	kid        map[keys.DecryptionPurpose]string
	algorithms map[keys.DecryptionPurpose]fapi.KeyManagementAlgorithm
}

// NewKeyManagerWithDecryption is NewKeyManager plus one decryption key
// per purpose in decryptionPurposes, sized for the paired algorithm
// (RSA-2048 for RSAOAEP256, ECDH P-256 for ECDHESA256KW — the only two
// algorithms this module supports). The returned *KeyManager implements
// both keys.KeyManager and keys.Decrypter. Like its signing keys, a
// decryption key answers for its purpose under the paired algorithm
// only.
func NewKeyManagerWithDecryption(
	signingPurposes map[keys.SigningPurpose]fapi.SignatureAlgorithm,
	decryptionPurposes map[keys.DecryptionPurpose]fapi.KeyManagementAlgorithm,
) (*KeyManager, error) {
	m, err := newKeyManager("NewKeyManagerWithDecryption", "signingPurposes", signingPurposes)
	if err != nil {
		return nil, err
	}
	dk := &decryptionKeys{
		keys:       make(map[keys.DecryptionPurpose]crypto.PrivateKey, len(decryptionPurposes)),
		kid:        make(map[keys.DecryptionPurpose]string, len(decryptionPurposes)),
		algorithms: make(map[keys.DecryptionPurpose]fapi.KeyManagementAlgorithm, len(decryptionPurposes)),
	}
	for purpose, alg := range decryptionPurposes {
		priv, err := generateDecryptionKey(fmt.Sprintf("decryptionPurposes[%v]", purpose), alg)
		if err != nil {
			return nil, err
		}
		dk.keys[purpose] = priv
		dk.kid[purpose] = fmt.Sprintf("ephemeral-dec-%d-%s", purpose, alg.String())
		dk.algorithms[purpose] = alg
	}
	m.decryption = dk
	return m, nil
}

// generateDecryptionKey generates a key for alg, which name names as
// NewKeyManagerWithDecryption's argument.
func generateDecryptionKey(name string, alg fapi.KeyManagementAlgorithm) (crypto.PrivateKey, error) {
	switch alg {
	case fapi.RSAOAEP256:
		return rsa.GenerateKey(rand.Reader, 2048)
	case fapi.ECDHESA256KW:
		return ecdh.P256().GenerateKey(rand.Reader)
	default:
		return nil, fmt.Errorf("ephemeral: NewKeyManagerWithDecryption: %s is %q, which isn't a supported algorithm", name, alg.String())
	}
}

func publicKeyOf(priv crypto.PrivateKey) (crypto.PublicKey, error) {
	switch key := priv.(type) {
	case *rsa.PrivateKey:
		return &key.PublicKey, nil
	case *ecdh.PrivateKey:
		return key.PublicKey(), nil
	default:
		return nil, fmt.Errorf("ephemeral: unsupported decryption key type %T", priv)
	}
}

// UnwrapContentEncryptionKey implements keys.Decrypter. The private key
// never leaves this method — UnwrapCEK performs the RSA-OAEP-256 or
// ECDH-ES+A256KW recovery internally and returns only the resulting CEK
// bytes, the same "never hand back the private key" contract Sign
// already honors for signing purposes.
func (m *KeyManager) UnwrapContentEncryptionKey(_ context.Context, req keys.UnwrapRequest) ([]byte, error) {
	priv, _, err := m.heldDecryption(req.Purpose, req.Algorithm)
	if err != nil {
		return nil, err
	}
	return jwe.UnwrapCEK(jwe.Header{
		Algorithm: req.Algorithm, KeyID: req.KeyID, EphemeralPublicKey: req.EphemeralPublicKey,
		AgreementPartyUInfo: req.AgreementPartyUInfo, AgreementPartyVInfo: req.AgreementPartyVInfo,
	}, priv, req.EncryptedKey)
}

// heldDecryption is the key m generated for the decryption purpose,
// and its kid. It is an error when m has no decryption keys, none for
// purpose, or one that isn't for algorithm (see held).
func (m *KeyManager) heldDecryption(purpose keys.DecryptionPurpose, algorithm fapi.KeyManagementAlgorithm) (crypto.PrivateKey, string, error) {
	if m.decryption == nil {
		return nil, "", fmt.Errorf("ephemeral: no decryption keys configured")
	}
	m.mu.Lock()
	priv, ok := m.decryption.keys[purpose]
	kid := m.decryption.kid[purpose]
	held := m.decryption.algorithms[purpose]
	m.mu.Unlock()
	if !ok {
		return nil, "", fmt.Errorf("ephemeral: no key for decryption purpose %v", purpose)
	}
	if held != algorithm {
		return nil, "", fmt.Errorf("ephemeral: the key for decryption purpose %v is for %v, not %v", purpose, held, algorithm)
	}
	return priv, kid, nil
}

// EncryptionPublicKey implements keys.Decrypter.
func (m *KeyManager) EncryptionPublicKey(_ context.Context, purpose keys.DecryptionPurpose, algorithm fapi.KeyManagementAlgorithm) (keys.PublicKeyInfo, error) {
	priv, kid, err := m.heldDecryption(purpose, algorithm)
	if err != nil {
		return keys.PublicKeyInfo{}, err
	}
	pub, err := publicKeyOf(priv)
	if err != nil {
		return keys.PublicKeyInfo{}, err
	}
	return keys.PublicKeyInfo{KeyID: kid, PublicKey: pub}, nil
}

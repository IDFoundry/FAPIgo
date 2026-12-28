package ephemeral

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"sync"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/keys"
)

// KeyManager is a keys.KeyManager backed by fresh in-memory keys
// generated once at construction, one per active signing purpose. See
// the package doc comment for why this is development/testing only.
//
// It also implements keys.Decrypter when constructed via
// NewKeyManagerWithDecryption (see decrypter.go) — decryption is opt-in
// since most callers never need it, and decryption is not merely an
// addition to keys.KeyManager (the underlying key types and use cases
// differ), so plain NewKeyManager leaves the decryption field nil.
//
// A KeyManager prints [REDACTED] for its keys, under every fmt verb and
// in log/slog (see render.go).
type KeyManager struct {
	mu         sync.Mutex
	keys       map[keys.SigningPurpose]*signingKey
	kid        map[keys.SigningPurpose]string
	decryption *decryptionKeys
}

// signingKey holds one purpose's signer behind a pointer, so fmt's
// reflection fallback, which calls no Format method (%w outside Errorf,
// say), prints an address where the key is, not the bytes of an
// ed25519.PrivateKey. algorithm is the one the key was generated for,
// and the only one it answers for.
type signingKey struct {
	signer    crypto.Signer
	algorithm fapi.SignatureAlgorithm
}

// NewKeyManager generates one key per purpose in purposes, sized for
// the paired algorithm (see GenerateSigner). Sign and PublicKey answer
// for a purpose under that algorithm only: asked for another, they
// return an error, as a manager from keys.NewKeyManagerFromSigners
// does, and never the key of the algorithm the purpose was given.
func NewKeyManager(purposes map[keys.SigningPurpose]fapi.SignatureAlgorithm) (*KeyManager, error) {
	return newKeyManager("NewKeyManager", "purposes", purposes)
}

// newKeyManager is NewKeyManager, fn and param naming the constructor
// and the argument purposes is, as its errors do.
func newKeyManager(fn, param string, purposes map[keys.SigningPurpose]fapi.SignatureAlgorithm) (*KeyManager, error) {
	m := &KeyManager{
		keys: make(map[keys.SigningPurpose]*signingKey, len(purposes)),
		kid:  make(map[keys.SigningPurpose]string, len(purposes)),
	}
	for purpose, alg := range purposes {
		signer, err := generateSigner(fn, fmt.Sprintf("%s[%v]", param, purpose), alg)
		if err != nil {
			return nil, err
		}
		m.keys[purpose] = &signingKey{signer: signer, algorithm: alg}
		m.kid[purpose] = fmt.Sprintf("ephemeral-%d-%s", purpose, alg.String())
	}
	return m, nil
}

// GenerateSigner generates a fresh crypto.Signer sized for alg: ECDSA
// P-256 for ES256, P-384 for ES384 and P-521 for ES512, RSA-2048 for
// PS256, an Ed25519 key for EdDSA and Ed25519, and an ML-DSA-65 or
// ML-DSA-87 key for ML-DSA-65 or ML-DSA-87 — every algorithm this module
// supports. Exported so a caller
// needing an ephemeral key without a full KeyManager around it (e.g. a
// conformance-testing driver generating one-off keys per run) doesn't
// have to duplicate this switch itself.
func GenerateSigner(alg fapi.SignatureAlgorithm) (crypto.Signer, error) {
	return generateSigner("GenerateSigner", "alg", alg)
}

// generateSigner is GenerateSigner, fn and name naming the function and
// the argument alg is, as its errors do.
func generateSigner(fn, name string, alg fapi.SignatureAlgorithm) (crypto.Signer, error) {
	switch alg {
	case fapi.ES256:
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case fapi.ES384:
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case fapi.ES512:
		return ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case fapi.PS256:
		return rsa.GenerateKey(rand.Reader, 2048)
	case fapi.EdDSA, fapi.Ed25519:
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		return priv, err
	case fapi.MLDSA65:
		return mldsa.GenerateKey(mldsa.MLDSA65())
	case fapi.MLDSA87:
		return mldsa.GenerateKey(mldsa.MLDSA87())
	default:
		return nil, fmt.Errorf("ephemeral: %s: %s is %q, which isn't a supported algorithm", fn, name, alg.String())
	}
}

// held is the signer m generated for purpose, and its kid. It is an
// error when m has no key for purpose, and when that key isn't for
// algorithm: a caller asking for ES384 must not be answered with, or
// have its ES384 token signed by, the purpose's ES256 key.
func (m *KeyManager) held(purpose keys.SigningPurpose, algorithm fapi.SignatureAlgorithm) (crypto.Signer, string, error) {
	m.mu.Lock()
	key, ok := m.keys[purpose]
	kid := m.kid[purpose]
	m.mu.Unlock()
	if !ok {
		return nil, "", fmt.Errorf("ephemeral: no key for purpose %v", purpose)
	}
	if key.algorithm != algorithm {
		return nil, "", fmt.Errorf("ephemeral: the key for purpose %v is for %v, not %v", purpose, key.algorithm, algorithm)
	}
	return key.signer, kid, nil
}

// Sign implements keys.KeyManager.
func (m *KeyManager) Sign(_ context.Context, req keys.SigningRequest) (keys.Signature, error) {
	signer, kid, err := m.held(req.Purpose, req.Algorithm)
	if err != nil {
		return keys.Signature{}, err
	}

	switch key := signer.(type) {
	case *ecdsa.PrivateKey:
		sig, err := ecdsa.SignASN1(rand.Reader, key, req.Digest)
		if err != nil {
			return keys.Signature{}, err
		}
		return keys.Signature{KeyID: kid, Value: sig}, nil
	case *rsa.PrivateKey:
		sig, err := rsa.SignPSS(rand.Reader, key, crypto.SHA256, req.Digest, &rsa.PSSOptions{
			SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256,
		})
		if err != nil {
			return keys.Signature{}, err
		}
		return keys.Signature{KeyID: kid, Value: sig}, nil
	case ed25519.PrivateKey:
		// req.SigningInput, not req.Digest: EdDSA and Ed25519 sign the
		// raw message (RFC 8037 §3.1), never a pre-hashed digest — see
		// keys.SigningRequest's own doc comment.
		sig := ed25519.Sign(key, req.SigningInput)
		return keys.Signature{KeyID: kid, Value: sig}, nil
	case *mldsa.PrivateKey:
		// Pure ML-DSA over req.SigningInput, with an empty context
		// (RFC 9964 §5).
		sig, err := key.Sign(rand.Reader, req.SigningInput, nil)
		if err != nil {
			return keys.Signature{}, err
		}
		return keys.Signature{KeyID: kid, Value: sig}, nil
	default:
		return keys.Signature{}, fmt.Errorf("ephemeral: unsupported key type %T", signer)
	}
}

// PublicKey implements keys.KeyManager.
func (m *KeyManager) PublicKey(_ context.Context, purpose keys.SigningPurpose, algorithm fapi.SignatureAlgorithm) (keys.PublicKeyInfo, error) {
	signer, kid, err := m.held(purpose, algorithm)
	if err != nil {
		return keys.PublicKeyInfo{}, err
	}
	return keys.PublicKeyInfo{KeyID: kid, PublicKey: signer.Public()}, nil
}

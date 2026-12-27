package keys

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"io"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/depcheck"
	"go.idfoundry.dev/fapigo/internal/jose"
)

// SignerSpec is one signing purpose's key for one algorithm, for
// NewKeyManagerFromSigners: the purpose, the algorithm it signs with,
// the crypto.Signer that holds the key, and its kid — one value for
// all four, so a purpose can't end up with a signer but no algorithm,
// or a kid for a purpose that has no signer.
type SignerSpec struct {
	// Purpose is the SigningPurpose this key serves. Required, and at
	// most one SignerSpec per purpose and algorithm.
	Purpose SigningPurpose

	// Algorithm is the SignatureAlgorithm Signer signs with — needed to
	// route Digest vs SigningInput and choose crypto.SignerOpts (see
	// SigningRequest's own doc comment) without inspecting the signer's
	// concrete type, since a crypto.Signer wrapping an HSM/KMS key
	// exposes no more than Public() and Sign(). Required.
	Algorithm fapi.SignatureAlgorithm

	// Signer holds the key this purpose currently signs with. Use HoldSigner.
	Signer SignerHandle

	// KeyID is the key's "kid". Empty derives one: the RFC 7638 JWK
	// thumbprint of Signer's public key (base64url, unpadded) — stable
	// for a given key, and different for every new key, so a rotation
	// never reuses a kid.
	KeyID string

	// Previous are the public halves of keys this purpose signed with
	// before Signer, still published (RotatingKeyManager.PublicKeys)
	// so a signature made with one stays verifiable until it expires —
	// a rotation's overlap window. Sign never uses them. Each must suit
	// Algorithm; an empty KeyID is derived as for KeyID. Drop a key from
	// Previous once nothing it signed can still be in use (e.g. after
	// the longest lifetime of anything signed for this purpose).
	Previous []PublicKeyInfo
}

// SignerHandle holds a signing key for a field that takes one:
// SignerSpec.Signer, and the Signer of each federation issuer's
// Dependencies (federation.SelfIssueDependencies, say). HoldSigner
// makes one. Its zero value holds no key.
//
// It is itself a crypto.Signer that signs with the key it holds, so it
// goes wherever one is wanted, and a ContextSigner: see SignContext.
// Nothing returns the key: keep your own reference to it if you need
// more than Public and Sign.
type SignerHandle struct {
	key **heldSigner
}

// ContextSigner is a crypto.Signer that can also sign under a context:
// an HSM or KMS signer whose call can then be cancelled, or given a
// deadline. crypto.Signer's own Sign takes no context.
//
// A KeyManager made by NewKeyManagerFromSigners, and each federation
// issuer, signs under its caller's context with a held signer that
// implements this, and with Sign for one that doesn't.
type ContextSigner interface {
	crypto.Signer

	// SignContext is Sign under ctx: it takes the same arguments and
	// returns the same signature. It returns ctx's error when ctx ends
	// before it has signed.
	SignContext(ctx context.Context, random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error)
}

type heldSigner struct{ signer crypto.Signer }

var _ ContextSigner = SignerHandle{}

// HoldSigner wraps a software or hardware signer for use in SignerSpec
// and the federation issuers' Dependencies. A nil signer, or one
// holding a nil pointer, gives the zero SignerHandle, which those
// refuse; a SignerHandle is returned as it is.
//
// Two levels of indirection protect the key even when fmt retries an unsupported
// verb on an individual pointer during reflective formatting.
func HoldSigner(signer crypto.Signer) SignerHandle {
	if handle, ok := signer.(SignerHandle); ok {
		return handle
	}
	if depcheck.IsNil(signer) {
		return SignerHandle{}
	}
	held := &heldSigner{signer: signer}
	return SignerHandle{key: &held}
}

// Public implements crypto.Signer: the public half of the key h holds,
// nil for the zero SignerHandle.
func (h SignerHandle) Public() crypto.PublicKey {
	if h.key == nil {
		return nil
	}
	return (*h.key).signer.Public()
}

// Sign implements crypto.Signer, signing with the key h holds. The zero
// SignerHandle returns an error.
func (h SignerHandle) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if h.key == nil {
		return nil, errors.New("keys: SignerHandle holds no key; make one with HoldSigner")
	}
	return (*h.key).signer.Sign(random, digest, opts)
}

// SignContext implements ContextSigner. It signs with the held signer's
// SignContext, under ctx, when that signer is a ContextSigner. Any other
// signer can't be interrupted, so it signs with Sign whatever ctx's
// state. The zero SignerHandle returns an error.
func (h SignerHandle) SignContext(ctx context.Context, random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if h.key == nil {
		return nil, errors.New("keys: SignerHandle holds no key; make one with HoldSigner")
	}
	return signUnder(ctx, (*h.key).signer, random, digest, opts)
}

// signUnder signs with signer under ctx when it is a ContextSigner, and
// with its Sign otherwise.
func signUnder(ctx context.Context, signer crypto.Signer, random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if under, ok := signer.(ContextSigner); ok {
		return under.SignContext(ctx, random, digest, opts)
	}
	return signer.Sign(random, digest, opts)
}

// signerBackend pairs one purpose's crypto.Signer with the algorithm it
// signs under, its kid and the previous keys still published, resolved
// once at construction so Sign and PublicKey never have to re-derive
// anything from the signer's concrete type.
type signerBackend struct {
	signer    crypto.Signer
	algorithm fapi.SignatureAlgorithm
	kid       string
	previous  []PublicKeyInfo
}

// signerKeyManager implements RotatingKeyManager over a caller-supplied
// crypto.Signer per SigningPurpose and algorithm. See
// NewKeyManagerFromSigners. Each backend is held behind a pointer, so
// fmt's reflection fallback, which calls no Format method, prints an
// address where the signer is, not the key an ed25519.PrivateKey
// carries in its bytes (see key_holder_render.go).
type signerKeyManager struct {
	backends map[signerSlot]*signerBackend
}

// signerSlot is what a signerKeyManager holds one signer for: a signing
// purpose under one algorithm.
type signerSlot struct {
	purpose   SigningPurpose
	algorithm fapi.SignatureAlgorithm
}

// String is the slot as rendered (see key_holder_render.go): the
// purpose, a slash and the algorithm, as "id_token_signing/ES256".
func (s signerSlot) String() string { return s.purpose.String() + "/" + s.algorithm.String() }

// backend is the signer m holds for purpose under algorithm.
func (m *signerKeyManager) backend(purpose SigningPurpose, algorithm fapi.SignatureAlgorithm) (*signerBackend, error) {
	if backend, ok := m.backends[signerSlot{purpose, algorithm}]; ok {
		return backend, nil
	}
	for slot := range m.backends {
		if slot.purpose == purpose {
			return nil, fmt.Errorf("keys: signing purpose %v has no signer for %v", purpose, algorithm)
		}
	}
	return nil, fmt.Errorf("keys: no signer configured for signing purpose %v", purpose)
}

// NewKeyManagerFromSigners builds a KeyManager over specs, one per
// SigningPurpose and algorithm it should serve. A purpose may have a
// signer for each of several algorithms, as a server offering clients
// more than one algorithm for a purpose needs (see
// server.AlgorithmPolicy.IDToken); Sign and PublicKey choose by the
// algorithm asked for, never another.
//
// crypto.Signer is Go's own "delegate the primitive, not the key"
// abstraction, and it's what most HSM/KMS Go client wrappers already
// implement (PKCS#11 wrappers, cloud KMS wrapper libraries) — so this
// constructor gets both a static in-memory key (an *ecdsa.PrivateKey,
// *rsa.PrivateKey, ed25519.PrivateKey or *mldsa.PrivateKey all implement
// crypto.Signer directly) and an arbitrary KMS/HSM-backed signer working as a
// KeyManager, with no FAPIgo-specific glue code in either case.
//
// Every algorithm this module supports maps onto crypto.Signer.Sign
// exactly: *ecdsa.PrivateKey.Sign already returns ASN.1 DER — the
// format Signature.Value requires — *rsa.PrivateKey.Sign with the PSS
// options this function supplies already performs RSA-PSS, and
// ed25519.PrivateKey.Sign with crypto.Hash(0) already signs the raw
// message pure EdDSA requires, as *mldsa.PrivateKey.Sign does for pure
// ML-DSA. A third-party crypto.Signer is expected
// to honor that same Go convention; one that doesn't (e.g. a backend
// that returns raw R||S instead of ASN.1 DER for ECDSA) needs to be
// fixed in that wrapper, not worked around here.
//
// crypto.Signer.Sign takes no context. A signer that is a ContextSigner
// signs through its SignContext, under the context each Sign call on
// the returned KeyManager was given, so a call to an HSM or KMS can be
// cancelled or given a deadline.
//
// Each signer's reported public key, and every previous key, is checked
// against its algorithm at construction time — including ES256's P-256
// curve requirement and PS256's 2048-bit modulus floor, the same floors
// this module enforces everywhere else — so a misconfigured backend
// fails at startup, not on the first signing request. So is the set as
// a whole: no purpose twice under the same algorithm, and no kid naming
// two different keys.
//
// The KeyManager it returns is a RotatingKeyManager: PublicKeys
// publishes each purpose and algorithm's current key followed by its
// SignerSpec.Previous keys, so rotating a key is a matter of moving the
// outgoing key's public half into Previous and building a new
// KeyManager with the incoming signer.
//
// Only the caller knows how the signers' keys are held, so pass
// DeclareCustody to say — required for production assurance (see
// KeyCustody). Without it, the KeyManager declares nothing and is
// accepted only under development assurance.
func NewKeyManagerFromSigners(specs []SignerSpec, opts ...CustodyOption) (KeyManager, error) {
	if len(specs) == 0 {
		return nil, fmt.Errorf("keys: NewKeyManagerFromSigners: specs must hold at least one SignerSpec")
	}
	backends := make(map[signerSlot]*signerBackend, len(specs))
	kids := make(map[string]crypto.PublicKey)
	for i, spec := range specs {
		backend, err := newSignerBackend(fmt.Sprintf("specs[%d]", i), spec)
		if err != nil {
			return nil, err
		}
		slot := signerSlot{spec.Purpose, spec.Algorithm}
		if _, dup := backends[slot]; dup {
			return nil, fmt.Errorf("keys: NewKeyManagerFromSigners: specs[%d] repeats an earlier SignerSpec's signing purpose %v and algorithm %v", i, spec.Purpose, spec.Algorithm)
		}
		if err := claimKeyID(kids, backend.kid, backend.signer.Public()); err != nil {
			return nil, err
		}
		for _, prev := range backend.previous {
			if err := claimKeyID(kids, prev.KeyID, prev.PublicKey); err != nil {
				return nil, err
			}
		}
		backends[slot] = &backend
	}
	km := &signerKeyManager{backends: backends}
	if d := applyCustodyOptions(opts); d.declared {
		return custodyKeyManager{signerKeyManager: km, custody: d.custody}, nil
	}
	return km, nil
}

// newSignerBackend validates spec and resolves its kids. at names spec
// in an error, as NewKeyManagerFromSigners's argument (specs[1]).
func newSignerBackend(at string, spec SignerSpec) (signerBackend, error) {
	if spec.Purpose == 0 {
		return signerBackend{}, fmt.Errorf("keys: NewKeyManagerFromSigners: %s.Purpose is required", at)
	}
	if spec.Signer.key == nil {
		return signerBackend{}, fmt.Errorf("keys: NewKeyManagerFromSigners: %s.Signer is nil, for signing purpose %v", at, spec.Purpose)
	}
	if spec.Algorithm == 0 {
		return signerBackend{}, fmt.Errorf("keys: NewKeyManagerFromSigners: %s.Algorithm is required, for signing purpose %v", at, spec.Purpose)
	}
	signer := (*spec.Signer.key).signer
	kid, err := keyIDFor(spec.KeyID, signer.Public(), spec.Algorithm)
	if err != nil {
		return signerBackend{}, fmt.Errorf("keys: NewKeyManagerFromSigners: %s.Signer, for signing purpose %v: %w", at, spec.Purpose, err)
	}
	previous := make([]PublicKeyInfo, 0, len(spec.Previous))
	for i, prev := range spec.Previous {
		prevKID, err := keyIDFor(prev.KeyID, prev.PublicKey, spec.Algorithm)
		if err != nil {
			return signerBackend{}, fmt.Errorf("keys: NewKeyManagerFromSigners: %s.Previous[%d], for signing purpose %v: %w", at, i, spec.Purpose, err)
		}
		previous = append(previous, PublicKeyInfo{KeyID: prevKID, PublicKey: prev.PublicKey})
	}
	return signerBackend{signer: signer, algorithm: spec.Algorithm, kid: kid, previous: previous}, nil
}

// keyIDFor checks pub against algorithm and returns kid, or, when kid
// is empty, pub's RFC 7638 JWK thumbprint.
func keyIDFor(kid string, pub crypto.PublicKey, algorithm fapi.SignatureAlgorithm) (string, error) {
	if err := validatePublicKeyForAlgorithm(pub, algorithm); err != nil {
		return "", err
	}
	if kid != "" {
		return kid, nil
	}
	return jose.ThumbprintKeyID(pub, algorithm)
}

// claimKeyID records kid as naming pub, refusing a kid already naming a
// different key — a JWK Set publishing both would leave a verifier
// unable to choose between them (RFC 7517 §4.5). The same key under the
// same kid, e.g. one key serving two purposes, is fine.
func claimKeyID(kids map[string]crypto.PublicKey, kid string, pub crypto.PublicKey) error {
	if existing, ok := kids[kid]; ok {
		if eq, ok := existing.(interface{ Equal(crypto.PublicKey) bool }); ok && eq.Equal(pub) {
			return nil
		}
		return fmt.Errorf("keys: NewKeyManagerFromSigners: kid %q names two different keys in specs; give each key its own kid", kid)
	}
	kids[kid] = pub
	return nil
}

// custodyKeyManager is a signerKeyManager whose caller declared its
// KeyCustody.
type custodyKeyManager struct {
	*signerKeyManager
	custody KeyCustody
}

// KeyCustody implements KeyCustodyAssurance.
func (m custodyKeyManager) KeyCustody() KeyCustody { return m.custody }

// ecdsaAlgorithms are the ECDSA algorithms a SignerSpec may name: each
// one's curve, and the hash its digest is made with.
var ecdsaAlgorithms = map[fapi.SignatureAlgorithm]struct {
	curve elliptic.Curve
	hash  crypto.Hash
}{
	fapi.ES256: {elliptic.P256(), crypto.SHA256},
	fapi.ES384: {elliptic.P384(), crypto.SHA384},
	fapi.ES512: {elliptic.P521(), crypto.SHA512},
}

// mldsaAlgorithms are the ML-DSA algorithms a SignerSpec may name, and
// each one's FIPS 204 parameter set.
var mldsaAlgorithms = map[fapi.SignatureAlgorithm]mldsa.Parameters{
	fapi.MLDSA65: mldsa.MLDSA65(),
	fapi.MLDSA87: mldsa.MLDSA87(),
}

func validatePublicKeyForAlgorithm(public crypto.PublicKey, algorithm fapi.SignatureAlgorithm) error {
	switch algorithm {
	case fapi.ES256, fapi.ES384, fapi.ES512:
		return validateECDSAKey(public, algorithm)
	case fapi.PS256:
		pub, ok := public.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("PS256 requires an *rsa.PublicKey, got %T", public)
		}
		if pub.N == nil || pub.N.BitLen() < minRSAModulusBits {
			return fmt.Errorf("PS256 requires an RSA key of at least %d bits", minRSAModulusBits)
		}
	case fapi.EdDSA, fapi.Ed25519:
		if _, ok := public.(ed25519.PublicKey); !ok {
			return fmt.Errorf("%v requires an ed25519.PublicKey, got %T", algorithm, public)
		}
	case fapi.MLDSA65, fapi.MLDSA87:
		return validateMLDSAKey(public, algorithm)
	default:
		return fmt.Errorf("unsupported signature algorithm %v", algorithm)
	}
	return nil
}

// validateECDSAKey checks that public is an ECDSA key on algorithm's
// curve.
func validateECDSAKey(public crypto.PublicKey, algorithm fapi.SignatureAlgorithm) error {
	pub, ok := public.(*ecdsa.PublicKey)
	if !ok {
		return fmt.Errorf("%v requires an *ecdsa.PublicKey, got %T", algorithm, public)
	}
	if curve := ecdsaAlgorithms[algorithm].curve; pub.Curve != curve {
		return fmt.Errorf("%v requires a %s key", algorithm, curve.Params().Name)
	}
	return nil
}

// validateMLDSAKey checks that public is an ML-DSA key of algorithm's
// parameter set.
func validateMLDSAKey(public crypto.PublicKey, algorithm fapi.SignatureAlgorithm) error {
	pub, ok := public.(*mldsa.PublicKey)
	if !ok {
		return fmt.Errorf("%v requires an *mldsa.PublicKey, got %T", algorithm, public)
	}
	if pub.Parameters() != mldsaAlgorithms[algorithm] {
		return fmt.Errorf("%v requires an %v key, got %s", algorithm, algorithm, pub.Parameters())
	}
	return nil
}

// Sign implements KeyManager.
func (m *signerKeyManager) Sign(ctx context.Context, req SigningRequest) (Signature, error) {
	backend, err := m.backend(req.Purpose, req.Algorithm)
	if err != nil {
		return Signature{}, err
	}

	switch req.Algorithm {
	case fapi.ES256, fapi.ES384, fapi.ES512:
		// The hash as the options: an *ecdsa.PrivateKey refuses a
		// digest whose length doesn't match it.
		sig, err := signUnder(ctx, backend.signer, rand.Reader, req.Digest, ecdsaAlgorithms[req.Algorithm].hash)
		if err != nil {
			return Signature{}, fmt.Errorf("keys: %v sign: %w", req.Algorithm, err)
		}
		return Signature{KeyID: backend.kid, Value: sig}, nil

	case fapi.PS256:
		sig, err := signUnder(ctx, backend.signer, rand.Reader, req.Digest, &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: rsa.PSSSaltLengthEqualsHash})
		if err != nil {
			return Signature{}, fmt.Errorf("keys: ps256 sign: %w", err)
		}
		return Signature{KeyID: backend.kid, Value: sig}, nil

	case fapi.EdDSA, fapi.Ed25519, fapi.MLDSA65, fapi.MLDSA87:
		// These sign the message itself, req.SigningInput, unhashed, per
		// SigningRequest's own doc comment. For an Ed25519 key,
		// crypto.Hash(0) signals pure Ed25519 (RFC 8037 §3.1), not
		// Ed25519ph; Ed25519 (RFC 9864) is EdDSA under its
		// fully-specified name. For an *mldsa.PrivateKey, it means pure
		// ML-DSA with an empty context (RFC 9964 §5).
		sig, err := signUnder(ctx, backend.signer, rand.Reader, req.SigningInput, crypto.Hash(0))
		if err != nil {
			return Signature{}, fmt.Errorf("keys: %v sign: %w", req.Algorithm, err)
		}
		return Signature{KeyID: backend.kid, Value: sig}, nil

	default:
		return Signature{}, fmt.Errorf("keys: unsupported signature algorithm %v", req.Algorithm)
	}
}

// PublicKey implements KeyManager.
func (m *signerKeyManager) PublicKey(_ context.Context, purpose SigningPurpose, algorithm fapi.SignatureAlgorithm) (PublicKeyInfo, error) {
	backend, err := m.backend(purpose, algorithm)
	if err != nil {
		return PublicKeyInfo{}, err
	}
	return PublicKeyInfo{KeyID: backend.kid, PublicKey: backend.signer.Public()}, nil
}

// PublicKeys implements RotatingKeyManager: purpose's current key under
// algorithm, then its SignerSpec.Previous keys.
func (m *signerKeyManager) PublicKeys(_ context.Context, purpose SigningPurpose, algorithm fapi.SignatureAlgorithm) (SigningKeySet, error) {
	backend, err := m.backend(purpose, algorithm)
	if err != nil {
		return SigningKeySet{}, err
	}
	set := SigningKeySet{Keys: make([]PublicKeyInfo, 0, 1+len(backend.previous))}
	set.Keys = append(set.Keys, PublicKeyInfo{KeyID: backend.kid, PublicKey: backend.signer.Public()})
	set.Keys = append(set.Keys, backend.previous...)
	return set, nil
}

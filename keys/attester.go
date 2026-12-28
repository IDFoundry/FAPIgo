package keys

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"slices"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/jose"
)

// AttesterKeyRequest describes which of an Attester's verification keys
// is needed to verify a Client Attestation (OAuth 2.0 Attestation-Based
// Client Authentication). Issuer is the Attester the client is
// registered with (storage.RegisteredClient.ExpectedAttesterIssuer),
// never the attestation's own unverified "iss". Algorithm is the
// client's registered attestation algorithm, and KeyID the attestation
// header's "kid" ("" if it carried none), usable only as a lookup key.
type AttesterKeyRequest struct {
	Issuer    string
	Algorithm fapi.SignatureAlgorithm
	KeyID     string
}

// AttesterKeySource resolves an Attester's verification keys, by the
// Attester's own issuer. It is deliberately separate from
// ClientKeySource: an Attester vouches for clients, so its keys must
// never be ones a client registered or published for itself — a source
// that looked keys up by client could hand back the client's own key,
// letting it attest for itself. server.RegisteredAttesterKeys uses one.
//
// Like ClientKeySource, an implementation must declare
// KeySourceAssurance to be accepted under server.AssuranceProduction.
type AttesterKeySource interface {
	ResolveAttesterKeys(ctx context.Context, req AttesterKeyRequest) (VerificationKeySet, error)
}

// StaticAttesterKeys is an AttesterKeySource holding each trusted
// Attester's keys, by issuer, administratively registered. It never
// fetches: rotating an Attester's key means building a new one, with
// NewStaticAttesterKeys. Its zero value registers no Attester.
type StaticAttesterKeys struct {
	attesters map[string][]VerificationKey
}

// NewStaticAttesterKeys validates every Attester's keys once, up front,
// so one that could never verify an attestation fails here rather than
// as invalid_client at the first attestation it should have verified:
// an Attester without an issuer; a key whose PublicKey doesn't suit its
// Algorithm (nil, a private key, an EC point off its curve, an RSA
// modulus outside 2048 to 8192 bits, a key of another type, or an
// unsupported algorithm); and one kid naming two different keys of an
// Attester, since the kid is how an attestation selects its key. The
// keys are copied, so changing attesters afterwards doesn't change what
// the source serves.
func NewStaticAttesterKeys(attesters map[string][]VerificationKey) (*StaticAttesterKeys, error) {
	s := &StaticAttesterKeys{attesters: make(map[string][]VerificationKey, len(attesters))}
	for issuer, registered := range attesters {
		if issuer == "" {
			return nil, errors.New("keys: NewStaticAttesterKeys: an attester has no issuer")
		}
		if err := validateAttesterKeys(registered); err != nil {
			return nil, fmt.Errorf("keys: NewStaticAttesterKeys: attester %q: %w", issuer, err)
		}
		s.attesters[issuer] = slices.Clone(registered)
	}
	return s, nil
}

// samePublicKey reports whether a and b are the same public key.
func samePublicKey(a, b crypto.PublicKey) bool {
	eq, ok := a.(interface{ Equal(crypto.PublicKey) bool })
	return ok && eq.Equal(b)
}

// validateAttesterKeys checks one Attester's keys, as
// NewStaticAttesterKeys describes.
func validateAttesterKeys(registered []VerificationKey) error {
	for i, k := range registered {
		if _, err := jose.NewJWK(k.PublicKey, k.Algorithm); err != nil {
			return fmt.Errorf("key %d (kid %q): %w", i, k.KeyID, err)
		}
		for j, earlier := range registered[:i] {
			if k.KeyID != "" && earlier.KeyID == k.KeyID && !samePublicKey(earlier.PublicKey, k.PublicKey) {
				return fmt.Errorf("keys %d and %d share kid %q but are different keys", j, i, k.KeyID)
			}
		}
	}
	return nil
}

// ResolveAttesterKeys implements AttesterKeySource: the keys registered
// for req.Issuer, or an error if the Attester is unknown.
func (s *StaticAttesterKeys) ResolveAttesterKeys(_ context.Context, req AttesterKeyRequest) (VerificationKeySet, error) {
	if s == nil {
		return VerificationKeySet{}, errors.New("keys: StaticAttesterKeys is nil")
	}
	registered, ok := s.attesters[req.Issuer]
	if !ok {
		return VerificationKeySet{}, fmt.Errorf("keys: no keys registered for attester %q", req.Issuer)
	}
	return VerificationKeySet{Keys: slices.Clone(registered)}, nil
}

// KeySourceCapabilities implements KeySourceAssurance: StaticAttesterKeys never
// fetches over the network. That describes its own ResolveAttesterKeys:
// a wrapper overriding it to fetch must override KeySourceCapabilities too (see
// KeySourceAssurance).
func (*StaticAttesterKeys) KeySourceCapabilities() KeySourceCapabilities {
	return KeySourceCapabilities{LiveFetchHardened: true}
}

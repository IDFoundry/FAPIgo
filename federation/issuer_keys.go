package federation

import (
	"context"
	"crypto"
	"encoding/json"
	"fmt"
	"io"
	"slices"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/internal/validation"
	"go.idfoundry.dev/fapigo/keys"
)

// Every issuer in this package signs with its entity's federation
// signing key, which it asks its Dependencies.Keys for each time it
// signs: the keys.FederationEntitySigning key of its Config.Algorithm.
// So a key rotation in the manager takes effect on the next statement,
// with no new issuer to build, and an issuer that publishes the entity's
// keys (SelfIssuer, in the "jwks" claim) publishes what the same manager
// reports, the signing key included: its keys of Config.Algorithm, then
// those of each algorithm in Config.AdditionalPublishedAlgorithms.

// keyManagerSigner is an issuer's federation signing key as the
// crypto.Signer the statement builders take, signing through the
// issuer's keys.KeyManager under one issuing call's context.
type keyManagerSigner struct {
	// sign asks the key manager for a signature over one statement's
	// signing input, under the context of the issuing call that built
	// this signer. crypto.Signer.Sign has no context parameter, so the
	// function carries it.
	sign      func(digestOrMessage []byte) (keys.Signature, error)
	publicKey crypto.PublicKey
	// keyID is the kid the manager reported for publicKey, which the
	// statement's header names.
	keyID string
}

func (s keyManagerSigner) Public() crypto.PublicKey { return s.publicKey }

func (s keyManagerSigner) Sign(_ io.Reader, digestOrMessage []byte, _ crypto.SignerOpts) ([]byte, error) {
	sig, err := s.sign(digestOrMessage)
	if err != nil {
		return nil, err
	}
	// A manager that signed with a key other than the one it just
	// reported (a rotation in between) would otherwise produce a
	// statement whose header names the wrong key.
	if sig.KeyID != "" && sig.KeyID != s.keyID {
		return nil, fmt.Errorf("federation: key manager signed with key %q, not the current key %q it reported for %v", sig.KeyID, s.keyID, keys.FederationEntitySigning)
	}
	return sig.Value, nil
}

// signingKey asks manager for its current federation signing key of
// algorithm, and returns a signer over it that signs under ctx, with
// the key's kid. A key without a kid is refused: every statement this
// package signs names its key in the "kid" header.
func signingKey(ctx context.Context, manager keys.KeyManager, algorithm fapi.SignatureAlgorithm) (crypto.Signer, string, error) {
	info, err := manager.PublicKey(ctx, keys.FederationEntitySigning, algorithm)
	if err != nil {
		return nil, "", fmt.Errorf("federation: resolve the federation signing key: %w", err)
	}
	if info.KeyID == "" {
		return nil, "", fmt.Errorf("federation: the key manager reported no kid for its %v key", keys.FederationEntitySigning)
	}
	sign := func(digestOrMessage []byte) (keys.Signature, error) {
		return manager.Sign(ctx, keys.NewSigningRequest(keys.FederationEntitySigning, algorithm, digestOrMessage))
	}
	return keyManagerSigner{sign: sign, publicKey: info.PublicKey, keyID: info.KeyID}, info.KeyID, nil
}

// publishedKeys returns the federation signing keys manager currently
// publishes for algorithm and then for each of additional, in that
// order, as a JWK Set and parsed: for each algorithm the one key
// PublicKey reports, or every key a keys.RotatingKeyManager reports
// during a rotation's overlap (see keys.PublicJWKS). It fails when the
// manager has no key of one of them, rather than return a shorter set.
func publishedKeys(ctx context.Context, manager keys.KeyManager, algorithm fapi.SignatureAlgorithm, additional []fapi.SignatureAlgorithm) (json.RawMessage, []jose.ParsedJWK, error) {
	uses := []keys.SigningKeyUse{{Manager: manager, Purpose: keys.FederationEntitySigning, Algorithm: algorithm}}
	for _, further := range additional {
		uses = append(uses, keys.SigningKeyUse{Manager: manager, Purpose: keys.FederationEntitySigning, Algorithm: further})
	}
	set, err := keys.PublicJWKS(ctx, uses, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("federation: build the federation jwks: %w", err)
	}
	jwks, err := json.Marshal(set)
	if err != nil {
		return nil, nil, fmt.Errorf("federation: marshal the federation jwks: %w", err)
	}
	parsed, err := jose.ParseTrustedJWKSet(jwks)
	if err != nil {
		return nil, nil, fmt.Errorf("federation: the federation jwks: %w", err)
	}
	// A rotating manager may answer with an empty set and no error.
	for _, use := range uses {
		if !slices.ContainsFunc(parsed, func(k jose.ParsedJWK) bool { return k.Algorithm == use.Algorithm }) {
			return nil, nil, fmt.Errorf("federation: the key manager publishes no %v key for %v", keys.FederationEntitySigning, use.Algorithm)
		}
	}
	return jwks, parsed, nil
}

// publishes reports whether published holds the key kid names, with
// the public key public.
func publishes(published []jose.ParsedJWK, kid string, public crypto.PublicKey) bool {
	for _, k := range published {
		if k.KeyID == kid && samePublicKey(k.PublicKey, public) {
			return true
		}
	}
	return false
}

// validateAdditionalPublishedAlgorithms checks an issuer config's
// AdditionalPublishedAlgorithms: each a defined algorithm, none the
// config's Algorithm, none listed twice.
func validateAdditionalPublishedAlgorithms(issuer string, algorithm fapi.SignatureAlgorithm, additional []fapi.SignatureAlgorithm) error {
	if err := validation.AdditionalAlgorithms(issuer+"IssueConfig.AdditionalPublishedAlgorithms", algorithm, additional); err != nil {
		return fmt.Errorf("federation: %w", err)
	}
	return nil
}

// validateIssuerKeys checks the algorithm and key manager every issuer's
// constructor requires, naming them as fields of the issuer's config and
// dependencies types.
func validateIssuerKeys(issuer string, algorithm fapi.SignatureAlgorithm, manager keys.KeyManager) error {
	if !algorithm.IsValid() {
		return fmt.Errorf("federation: %sIssueConfig.Algorithm is required", issuer)
	}
	if manager == nil {
		return fmt.Errorf("federation: %sIssueDependencies.Keys is required", issuer)
	}
	return nil
}

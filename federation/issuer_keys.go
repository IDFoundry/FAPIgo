package federation

import (
	"context"
	"crypto"
	"encoding/json"
	"fmt"
	"io"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/keys"
)

// Every issuer in this package signs with its entity's federation
// signing key, which it asks its Dependencies.Keys for each time it
// signs: the keys.FederationEntitySigning key of its Config.Algorithm.
// So a key rotation in the manager takes effect on the next statement,
// with no new issuer to build, and an issuer that publishes the entity's
// keys (SelfIssuer, in the "jwks" claim) publishes what the same manager
// reports, the signing key included.

// keyManagerSigner is an issuer's federation signing key as the
// crypto.Signer the statement builders take, signing through the
// issuer's keys.KeyManager under one issuing call's context.
// crypto.Signer.Sign has no context parameter, so the struct carries it.
type keyManagerSigner struct {
	ctx       context.Context
	manager   keys.KeyManager
	algorithm fapi.SignatureAlgorithm
	publicKey crypto.PublicKey
	// keyID is the kid the manager reported for publicKey, which the
	// statement's header names.
	keyID string
}

func (s keyManagerSigner) Public() crypto.PublicKey { return s.publicKey }

func (s keyManagerSigner) Sign(_ io.Reader, digestOrMessage []byte, _ crypto.SignerOpts) ([]byte, error) {
	sig, err := s.manager.Sign(s.ctx, keys.NewSigningRequest(keys.FederationEntitySigning, s.algorithm, digestOrMessage))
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
	return keyManagerSigner{ctx: ctx, manager: manager, algorithm: algorithm, publicKey: info.PublicKey, keyID: info.KeyID}, info.KeyID, nil
}

// publishedKeys returns the federation signing keys manager currently
// publishes for algorithm, as a JWK Set and parsed: the one key
// PublicKey reports, or every key a keys.RotatingKeyManager reports
// during a rotation's overlap (see keys.PublicJWKS).
func publishedKeys(ctx context.Context, manager keys.KeyManager, algorithm fapi.SignatureAlgorithm) (json.RawMessage, []jose.ParsedJWK, error) {
	set, err := keys.PublicJWKS(ctx, []keys.SigningKeyUse{
		{Manager: manager, Purpose: keys.FederationEntitySigning, Algorithm: algorithm},
	}, nil)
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

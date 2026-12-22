package keys

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/jose"
)

// PublicJWK is one published public key, in JWK format (RFC 7517). Its
// only exported surface is KeyID and MarshalJSON — there is no exported
// way to construct one, and no way to extract the private key it
// corresponds to, because there never was one available to whatever
// resolved it: a KeyManager or Decrypter hands back a public key only.
type PublicJWK struct {
	jwk   jose.JWK
	keyID string
}

// KeyID returns the key's "kid".
func (k PublicJWK) KeyID() string { return k.keyID }

// MarshalJSON encodes k as a JWK JSON object.
func (k PublicJWK) MarshalJSON() ([]byte, error) {
	return k.jwk.MarshalJSON()
}

// PublicKeySet is a JWK Set (RFC 7517 §5). client.PublicKeySet and
// server.PublicKeySet are both type aliases of this — a JWK Set's wire
// shape doesn't differ by which role publishes it, unlike the concepts
// this module otherwise keeps deliberately separate per role (see
// ARCHITECTURE.md's "no shared role-level types" rule); building one is
// the actual duplicated logic worth sharing, not something either
// role's own concern.
type PublicKeySet struct {
	Keys []PublicJWK `json:"keys"`
}

// WriteJSON writes s as a JWKS endpoint's 200 response, with Content-Type
// application/json — alongside the WriteJSON methods of the server's
// other responses. Unlike a token response it sets no Cache-Control: a
// published key set is meant to be cached, for as long as the
// publisher's key rotation allows, so choose a header for that yourself.
// If s can't be encoded, the response is a 500 instead.
func (s PublicKeySet) WriteJSON(w http.ResponseWriter) {
	body, err := json.Marshal(s)
	if err != nil {
		http.Error(w, "server_error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// SigningKeyUse names one public signing key to resolve and publish:
// which KeyManager holds it, under which purpose and algorithm.
// Manager is per-use, not one shared across every use, because a
// caller may genuinely hold different purposes in different managers
// — e.g. a server's JWT access-token issuer may own a signing key
// distinct from its ID-token signing key.
type SigningKeyUse struct {
	Manager   KeyManager
	Purpose   SigningPurpose
	Algorithm fapi.SignatureAlgorithm
}

// EncryptionKeyUse names one public encryption key to resolve and
// publish the public half of, mirroring SigningKeyUse for Decrypter.
type EncryptionKeyUse struct {
	Decrypter Decrypter
	Purpose   DecryptionPurpose
	Algorithm fapi.KeyManagementAlgorithm
}

// PublicJWKS resolves every use in signing and encryption into a single
// JWK Set. It has no profile or role logic of its own — the caller
// decides which purposes belong in the set — which is
// what lets client.PublicJWKS and server.PublicJWKS both be thin
// callers over this, and lets any other caller assemble a JWKS from key
// material and a declared algorithm alone, before either role's engine
// exists (e.g. to publish a JWKS at onboarding, ahead of a client_id or
// discovery document).
//
// A SigningKeyUse.Manager implementing RotatingKeyManager has every key
// it reports as currently valid for that purpose published — not just
// the one Sign currently uses — so a signature made just before a key
// rotation's cutover stays verifiable through the rotation's overlap
// window (see RotatingKeyManager's own doc comment). A plain KeyManager
// publishes exactly the one key PublicKey returns, as before.
//
// A key several uses share — the same kid with an identical JWK, e.g.
// one key signing both ID tokens and JARM responses — is published
// once. A kid naming two different JWKs is refused instead: a verifier
// selects a key by kid (and algorithm), so publishing both would make
// that choice ambiguous, and publishing only one would leave signatures
// made with the other unverifiable (RFC 7517 §4.5: different keys
// within a JWK Set SHOULD use distinct kid values).
func PublicJWKS(ctx context.Context, signing []SigningKeyUse, encryption []EncryptionKeyUse) (PublicKeySet, error) {
	seen := make(map[string][]byte, len(signing)+len(encryption))
	var result PublicKeySet

	for i, use := range signing {
		if use.Manager == nil {
			return PublicKeySet{}, fmt.Errorf("keys: PublicJWKS: signing[%d].Manager is nil, for signing purpose %v", i, use.Purpose)
		}
		infos, err := resolveSigningKeys(ctx, use)
		if err != nil {
			return PublicKeySet{}, fmt.Errorf("keys: resolve signing public key: %w", err)
		}
		for _, info := range infos {
			if err := appendPublicJWK(&result, seen, info.KeyID, "key manager returned an empty kid", func() (jose.JWK, error) {
				return jose.NewJWK(info.PublicKey, use.Algorithm)
			}); err != nil {
				return PublicKeySet{}, err
			}
		}
	}

	for i, use := range encryption {
		if use.Decrypter == nil {
			return PublicKeySet{}, fmt.Errorf("keys: PublicJWKS: encryption[%d].Decrypter is nil, for decryption purpose %v", i, use.Purpose)
		}
		info, err := use.Decrypter.EncryptionPublicKey(ctx, use.Purpose, use.Algorithm)
		if err != nil {
			return PublicKeySet{}, fmt.Errorf("keys: resolve encryption public key: %w", err)
		}
		if err := appendPublicJWK(&result, seen, info.KeyID, "decrypter returned an empty kid", func() (jose.JWK, error) {
			return jose.NewEncryptionJWK(info.PublicKey, use.Algorithm)
		}); err != nil {
			return PublicKeySet{}, err
		}
	}

	return result, nil
}

// appendPublicJWK builds the JWK via build and appends it, unless keyID
// was already published: a no-op when it was published with an
// identical JWK, an error when with a different one. It's the shared
// "validate kid, build, dedup, append" tail PublicJWKS's signing and
// encryption loops both need, identically apart from which jose
// constructor builds the JWK. seen holds each published kid's encoded
// JWK.
func appendPublicJWK(result *PublicKeySet, seen map[string][]byte, keyID, emptyKidMsg string, build func() (jose.JWK, error)) error {
	if keyID == "" {
		return fmt.Errorf("keys: %s", emptyKidMsg)
	}
	jwk, err := build()
	if err != nil {
		return fmt.Errorf("keys: build jwk: %w", err)
	}
	jwk = jwk.WithKeyID(keyID)
	encoded, err := jwk.MarshalJSON()
	if err != nil {
		return fmt.Errorf("keys: encode jwk: %w", err)
	}
	if published, ok := seen[keyID]; ok {
		if bytes.Equal(published, encoded) {
			return nil
		}
		return fmt.Errorf("keys: PublicJWKS: kid %q names two different keys; give each key its own kid", keyID)
	}
	seen[keyID] = encoded
	result.Keys = append(result.Keys, PublicJWK{jwk: jwk, keyID: keyID})
	return nil
}

// resolveSigningKeys returns every key currently valid for use: the
// single key PublicKey returns, or, when use.Manager implements
// RotatingKeyManager, every key PublicKeys returns instead.
func resolveSigningKeys(ctx context.Context, use SigningKeyUse) ([]PublicKeyInfo, error) {
	if rotating, ok := use.Manager.(RotatingKeyManager); ok {
		set, err := rotating.PublicKeys(ctx, use.Purpose, use.Algorithm)
		if err != nil {
			return nil, err
		}
		return set.Keys, nil
	}
	info, err := use.Manager.PublicKey(ctx, use.Purpose, use.Algorithm)
	if err != nil {
		return nil, err
	}
	return []PublicKeyInfo{info}, nil
}

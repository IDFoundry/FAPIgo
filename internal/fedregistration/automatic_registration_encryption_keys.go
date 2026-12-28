package fedregistration

import (
	"context"
	"encoding/json"
	"fmt"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/keys"
)

// AutomaticClientEncryptionKeySource implements
// keys.ClientEncryptionKeySource, the source of the keys a server
// encrypts a client's ID tokens (OpenID Connect Core 1.0 §2) and
// UserInfo responses (§5.3.2) to, for a server with automatic
// registration. It is the encryption-side counterpart of
// AutomaticClientKeySource, and resolves an automatically registered
// client's keys from the same cached Trust Chain resolution
// AutomaticClientRepository performs for ResolveClient.
//
// Keys come from the same source as the registration they serve, as
// they do for AutomaticClientKeySource. A client that repo's own
// underlying client repository (its
// AutomaticRegistrationDependencies.Clients) resolves is statically
// registered, and its keys come from Underlying (this type's key source)
// alone: whatever
// Underlying returns, an error or an empty set included, is the answer,
// exactly as it would be without automatic registration. A statically
// registered client whose client_id is also an Entity Identifier
// resolving under one of the configured Trust Anchors is therefore never
// encrypted to a key its federation metadata publishes, which any
// superior in its Trust Chain can set. An error from that repository
// other than "not registered" (storage.ErrStoreUnavailable) is returned
// too, rather than read as "not statically registered".
//
// Only a client that repository doesn't have is resolved through its
// Trust Chain, and its keys then come from its openid_relying_party
// metadata alone, never from Underlying: the JWK Set of its "jwks", or
// the one its "jwks_uri" served when it was registered. That is the same
// set AutomaticClientKeySource verifies its signatures with, kept with
// its registration until it is registered again (see
// AutomaticRegistrationConfig.MaxCacheAge). A set's keys to encrypt to
// are chosen as StaticClientKeys and ClientJWKSSource in package keys
// choose them: an entry whose "alg" is a key management algorithm, or
// that has no "alg" but "use":"enc" (an RSA key is then for RSA-OAEP-256,
// a P-256 key for ECDH-ES+A256KW). An entry marked "use":"sig", whose
// "key_ops" lists operations but none that encrypts, carrying private
// key members, whose key doesn't fit its algorithm, or with an RSA
// modulus over 4096 bits, is skipped. The keys for the requested
// algorithm are returned, narrowed to the requested kid when there is
// one; the server then passes over an RSA key shorter than its
// Limits.MinRSAModulusBits. A Relying Party whose set holds no key the
// server would use for an algorithm it asks for isn't registered, so it
// has no keys to resolve either (see
// AutomaticRegistrationConfig.IDTokenEncryptionKeyManagementAlgorithms).
//
// server.New wraps Dependencies.ClientEncryptionKeys in one when
// automatic registration is configured. Build one yourself only
// alongside an AutomaticClientRepository you build yourself.
type AutomaticClientEncryptionKeySource struct {
	underlying keys.ClientEncryptionKeySource
	repo       *AutomaticClientRepository
}

// NewAutomaticClientEncryptionKeySource validates its arguments and
// returns an AutomaticClientEncryptionKeySource over underlying, the
// source of statically registered clients' encryption keys. repo should
// be the same *AutomaticClientRepository the server resolves its
// clients with, so a client is encrypted to the keys of the registration
// it is served under, from one cache.
func NewAutomaticClientEncryptionKeySource(underlying keys.ClientEncryptionKeySource, repo *AutomaticClientRepository) (*AutomaticClientEncryptionKeySource, error) {
	if underlying == nil {
		return nil, fmt.Errorf("federation: NewAutomaticClientEncryptionKeySource: underlying is required")
	}
	if repo == nil {
		return nil, fmt.Errorf("federation: NewAutomaticClientEncryptionKeySource: repo is required")
	}
	return &AutomaticClientEncryptionKeySource{underlying: underlying, repo: repo}, nil
}

// KeySourceCapabilities implements keys.KeySourceAssurance by forwarding
// Underlying's own declaration, if it makes one, for the reason
// AutomaticClientKeySource.KeySourceCapabilities gives: Underlying answers for
// every statically registered client, so this type's own hardened
// federation path doesn't make an Underlying that isn't hardened, or
// doesn't declare, safe.
func (s *AutomaticClientEncryptionKeySource) KeySourceCapabilities() keys.KeySourceCapabilities {
	if asserter, ok := s.underlying.(keys.KeySourceAssurance); ok {
		return asserter.KeySourceCapabilities()
	}
	return keys.KeySourceCapabilities{}
}

// ResolveEncryptionKeys implements keys.ClientEncryptionKeySource. As
// with StaticClientKeys, req.Purpose doesn't narrow an automatically
// registered client's keys: a JWK Set doesn't say which responses a key
// is for.
func (s *AutomaticClientEncryptionKeySource) ResolveEncryptionKeys(ctx context.Context, req keys.ClientEncryptionKeyRequest) (keys.ClientEncryptionKeySet, error) {
	static, err := s.repo.staticallyRegistered(ctx, req.ClientID)
	if err != nil {
		return keys.ClientEncryptionKeySet{}, err
	}
	if static {
		return s.underlying.ResolveEncryptionKeys(ctx, req)
	}
	return s.repo.resolveEncryptionKeys(ctx, req)
}

// resolveEncryptionKeys resolves req.ClientID's keys to encrypt to from
// its cached (or freshly resolved) openid_relying_party metadata, the
// shared implementation behind AutomaticClientEncryptionKeySource, as
// resolveVerificationKeys is behind AutomaticClientKeySource.
func (a *AutomaticClientRepository) resolveEncryptionKeys(ctx context.Context, req keys.ClientEncryptionKeyRequest) (keys.ClientEncryptionKeySet, error) {
	entry, err := a.resolve(ctx, req.ClientID)
	if err != nil {
		return keys.ClientEncryptionKeySet{}, err
	}
	matched, err := encryptionKeysFor(entry.jwks, req.Algorithm, req.KeyID)
	if err != nil {
		return keys.ClientEncryptionKeySet{}, fmt.Errorf("federation: %w", err)
	}
	return keys.ClientEncryptionKeySet{Keys: matched}, nil
}

// encryptionKeysFor returns the keys of jwks, a Relying Party's JWK Set,
// to encrypt to with alg, narrowed to those under keyID unless it's
// empty. The set is parsed by jose.ParseEncryptionJWKSet, as
// keys.StaticClientKeys parses a registered "jwks", and a key matches as
// it does there. Registration requires a key by the same rules
// (encryptionOffer.requireKey).
func encryptionKeysFor(jwks json.RawMessage, alg fapi.KeyManagementAlgorithm, keyID string) ([]keys.ClientEncryptionKey, error) {
	candidates, err := jose.ParseEncryptionJWKSet(jwks)
	if err != nil {
		return nil, fmt.Errorf("parse resolved client jwks: %w", err)
	}
	var matched []keys.ClientEncryptionKey
	for _, c := range candidates {
		if c.Algorithm != alg {
			continue
		}
		if keyID != "" && c.KeyID != keyID {
			continue
		}
		matched = append(matched, keys.ClientEncryptionKey{KeyID: c.KeyID, Algorithm: c.Algorithm, PublicKey: c.PublicKey})
	}
	return matched, nil
}

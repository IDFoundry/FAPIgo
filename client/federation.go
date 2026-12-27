package client

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/federation"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/internal/metadata"
	"go.idfoundry.dev/fapigo/internal/strictjson"
	"go.idfoundry.dev/fapigo/keys"
)

// openIDProviderEntityType is the Entity Type Identifier an
// authorization server's own OpenID Provider metadata is published
// under (OpenID Federation 1.0 §5.1, mirroring federation's own
// unexported relyingPartyEntityType, which server/federation.go's own
// side of this reads for the opposite role).
const openIDProviderEntityType = "openid_provider"

// EntityConfiguration signs and returns this client's own OpenID
// Federation 1.0 Entity Configuration (federation.SelfIssuer's own
// EntityConfiguration), carrying p.Metadata as its own "metadata" claim
// — build it yourself, typically a federation_entity object plus an
// openid_relying_party object mirroring this client's own registered
// capabilities, and pass it here; this method only resolves this
// client's own federation signing key and signs — it never derives
// metadata from Config on its own. p.TrustMarks, the Trust Marks other
// entities have issued about this client, are published as its
// "trust_marks" claim. Serve the result verbatim, with
// Content-Type federation.EntityStatementContentType, at
// Config.Federation.EntityID+federation.WellKnownPath — this package
// still doesn't own HTTP transport itself.
//
// Fails if Config.Federation.EntityID is unset — see FederationConfig's
// own doc comment.
func (c *Client) EntityConfiguration(ctx context.Context, p federation.EntityConfigurationParams) (string, error) {
	if c.cfg.Federation.EntityID == "" {
		return "", fmt.Errorf("client: federation self-issuance is not configured (Config.Federation.EntityID is empty)")
	}
	signer, kid, err := c.newSigner(ctx, keys.FederationEntitySigning, c.cfg.Federation.Algorithm)
	if err != nil {
		return "", fmt.Errorf("client: resolve federation signing key: %w", err)
	}
	keySet, err := keys.PublicJWKS(ctx, []keys.SigningKeyUse{
		{Manager: c.deps.Keys, Purpose: keys.FederationEntitySigning, Algorithm: c.cfg.Federation.Algorithm},
	}, nil)
	if err != nil {
		return "", fmt.Errorf("client: build federation jwks: %w", err)
	}
	jwks, err := json.Marshal(keySet)
	if err != nil {
		return "", fmt.Errorf("client: marshal federation jwks: %w", err)
	}

	issuer, err := federation.NewSelfIssuer(federation.SelfIssueConfig{
		EntityID:       c.cfg.Federation.EntityID,
		AuthorityHints: c.cfg.Federation.AuthorityHints,
		Lifetime:       c.cfg.Federation.Lifetime,
	}, federation.SelfIssueDependencies{
		Signer: keys.HoldSigner(signer), Algorithm: c.cfg.Federation.Algorithm, KeyID: kid,
		JWKS: jwks, Clock: c.deps.Clock,
	})
	if err != nil {
		return "", fmt.Errorf("client: %w", err)
	}
	return issuer.EntityConfiguration(ctx, p)
}

// DiscoverViaFederation resolves issuer's OpenID Federation 1.0 Trust
// Chain via resolver and returns the endpoints and algorithm support a
// caller needs to build a Config — the federation counterpart of
// Discover, returning the identical DiscoveredMetadata shape so a
// caller's downstream code (SupportsAlgorithms, IssuerKeySource,
// building Config) never needs to know which discovery mechanism
// produced it. issuer is a federation Entity Identifier (a plain
// string, per federation's own convention — see federation.ValidEntityID),
// not a fapi.URL.
//
// This is a meaningfully stronger trust basis than Discover's own bare
// TLS fetch: resolved.Metadata's own "openid_provider" object has
// already been cryptographically verified end to end by resolver
// (signature-checked at every hop, policy-merged, constraint-checked)
// before this function ever reads it, rather than being a single live
// fetch that could be redirected, cached, or substituted the way OIDC
// Discovery 1.0 §4.3's own anti-spoofing "issuer must match" check
// exists to guard against — that identical check is still performed
// here too, against resolved.EntityID, since "openid_provider" metadata
// carries its own "issuer" claim by OIDC Discovery 1.0 convention
// regardless of how it was obtained. The OP must also advertise
// Automatic Registration ("automatic" in
// client_registration_types_supported, OpenID Federation 1.0 §12.1) —
// the only registration type this package supports.
//
// The operational keys DiscoveredMetadata.JWKSURI/.IssuerKeySource
// point at are still fetched live over HTTP, exactly as Discover's own
// are: resolved.JWKS is a different key entirely (this issuer's own
// federation signing key, used to sign Entity/Subordinate Statements —
// see federation/doc.go), never the operational key it signs ID tokens
// or JARM responses with. A Client NewFromDiscovery builds from this
// metadata enforces that: it refuses a key Dependencies.IssuerKeys
// returns that is also one of the issuer's federation entity keys.
//
// In production, resolver's Dependencies.HTTP must be fapihttp.NewFetcher over
// fapihttp.NewHTTPClient's client (HardenedForProduction): neither this nor
// federation.NewResolver takes an assurance level, so neither can check.
// This matters most when issuer comes from the user (a relying party
// letting them choose their OP): Resolve then fetches that entity's
// Entity Configuration and every superior its authority_hints name, all
// chosen by whoever controls that entity, and only NewClient's
// transport stops a DNS answer that changes after validation (DNS
// rebinding) from aiming those fetches at an internal host.
//
// The Trust Chain expires (ResolvedEntity().ExpiresAt, the earliest
// expiry of its statements), and OpenID Federation 1.0 §12.3 forbids
// using the OP past it. A Client NewFromDiscovery builds from this
// metadata enforces that with ErrTrustChainExpired; call
// DiscoverViaFederation again, and build a new Client, before then.
func DiscoverViaFederation(ctx context.Context, resolver *federation.Resolver, issuer string, opts ...fapi.URLOption) (DiscoveredMetadata, error) {
	if resolver == nil {
		return DiscoveredMetadata{}, fmt.Errorf("client: DiscoverViaFederation: resolver is required")
	}
	if issuer == "" {
		return DiscoveredMetadata{}, fmt.Errorf("client: DiscoverViaFederation: issuer is required")
	}

	resolved, err := resolver.Resolve(ctx, issuer)
	if err != nil {
		return DiscoveredMetadata{}, fmt.Errorf("client: discover via federation: resolve trust chain: %w", err)
	}
	raw, ok := resolved.Metadata()[openIDProviderEntityType]
	if !ok {
		return DiscoveredMetadata{}, fmt.Errorf("client: discover via federation: %q has no %s metadata", issuer, openIDProviderEntityType)
	}
	doc, err := metadata.ParseAndValidate(raw, resolved.EntityID())
	if err != nil {
		return DiscoveredMetadata{}, fmt.Errorf("client: discover via federation: %w", err)
	}
	if err := requireAutomaticRegistration(raw); err != nil {
		return DiscoveredMetadata{}, fmt.Errorf("client: discover via federation: %w", err)
	}
	md, err := buildDiscoveredMetadata(doc, opts...)
	if err != nil {
		return DiscoveredMetadata{}, err
	}
	md.resolved = &resolved
	return md, nil
}

// requireAutomaticRegistration checks that an OP's "openid_provider"
// metadata advertises Automatic Registration — the only registration
// type this package's federation support uses (see EntityConfiguration).
// OpenID Federation 1.0 §12.1: "An OP that supports Automatic
// Registration MUST include the automatic keyword in its
// client_registration_types_supported metadata parameter." Values this
// package doesn't recognize alongside "automatic" are ignored.
func requireAutomaticRegistration(raw json.RawMessage) error {
	var md struct {
		ClientRegistrationTypesSupported []string `json:"client_registration_types_supported"`
	}
	if err := strictjson.Unmarshal(raw, &md); err != nil {
		return fmt.Errorf("parse client_registration_types_supported: %w", err)
	}
	if !slices.Contains(md.ClientRegistrationTypesSupported, "automatic") {
		return fmt.Errorf("openid_provider metadata client_registration_types_supported %q does not include \"automatic\"", md.ClientRegistrationTypesSupported)
	}
	return nil
}

// ErrTrustChainExpired is wrapped by the *Error (code
// ErrorTrustChainExpired) that every Client method sending a request to
// the authorization server, or trusting what it signed, returns once
// the authorization server's Trust Chain has expired, for a Client
// NewFromDiscovery built from DiscoverViaFederation's metadata:
// BeginAuthorization, HandleAuthorizationResponse, CompleteAuthorization,
// ExchangeCode, BeginBackchannelAuthentication,
// PollBackchannelAuthentication, RequestClientCredentialsToken,
// RefreshTokens, FetchUserInfo, RevokeToken, VerifyIssuerJWS and
// ClientAttestationHeaders. Each refuses before sending anything.
// OpenID Federation 1.0 §12.3 says an RP "MUST NOT use it past the
// expiration of the Trust Chain" and that "the trust in the OP MUST be
// successfully reevaluated before continuing to make requests to the
// OP"; §11 has every participant "support refreshing a Trust Chain when
// it expires". Resolve the chain again with DiscoverViaFederation and
// build a new Client from the result, before TrustChainExpiresAt to
// avoid the error. A flow begun on the old Client (an authorization
// session, a backchannel session, a TokenSet) can be finished on the
// new one, which accepts it for the same issuer and client ID.
//
// ResourceClient (ProtectedResource, ClientCredentialsResource) isn't
// gated: its requests go to resource servers, which judge the access
// token themselves, not to the authorization server. Don't point one at
// the authorization server's own endpoints; FetchUserInfo is the gated
// way to call UserInfo.
var ErrTrustChainExpired = errors.New("client: the authorization server's Trust Chain has expired: resolve it again with DiscoverViaFederation and build a new Client")

// TrustChainExpiresAt is when the authorization server's Trust Chain
// expires, for a Client NewFromDiscovery built from
// DiscoverViaFederation's metadata (ok is false otherwise): from then
// on, the methods ErrTrustChainExpired lists refuse to run.
func (c *Client) TrustChainExpiresAt() (expiresAt time.Time, ok bool) {
	return c.trustChainExpiresAt, !c.trustChainExpiresAt.IsZero()
}

// checkTrustChain returns an *Error wrapping ErrTrustChainExpired once
// the Trust Chain this Client was built from has expired.
func (c *Client) checkTrustChain() error {
	if c.trustChainExpiresAt.IsZero() || c.deps.Clock.Now().Before(c.trustChainExpiresAt) {
		return nil
	}
	return newError(ErrorTrustChainExpired, "the authorization server's Trust Chain has expired",
		fmt.Errorf("%w (it expired at %s)", ErrTrustChainExpired, c.trustChainExpiresAt.UTC().Format(time.RFC3339)))
}

// federationEntityKeys are resolved's federation entity keys: the JWK
// Set its Trust Chain trusts for it (resolved.JWKS) and the one its own
// Entity Configuration publishes (the "jwks" of the first of
// resolved.Tokens), which Resolve has verified with the first.
func federationEntityKeys(resolved federation.ResolvedEntity) []crypto.PublicKey {
	return entityKeysOf(resolved.JWKS(), resolved.Tokens())
}

// entityKeysOf are the keys of trusted, an entity's JWK Set as its Trust
// Chain gives it, and of the one its own Entity Configuration, the first
// of tokens, publishes. Entries ParseTrustedJWKSet skips are left out:
// no signature is verified with them either.
func entityKeysOf(trusted json.RawMessage, tokens []string) []crypto.PublicKey {
	var out []crypto.PublicKey
	for _, set := range []json.RawMessage{trusted, entityConfigurationJWKS(tokens)} {
		parsed, err := jose.ParseTrustedJWKSet(set)
		if err != nil {
			continue
		}
		for _, k := range parsed {
			out = append(out, k.PublicKey)
		}
	}
	return out
}

// entityConfigurationJWKS is the "jwks" claim of an entity's own Entity
// Configuration, the first of its Trust Chain's tokens, nil when there
// is none to read. Resolve verified the token, so it is read without
// verifying again.
func entityConfigurationJWKS(tokens []string) json.RawMessage {
	if len(tokens) == 0 {
		return nil
	}
	compact, err := jose.ParseCompactMax(tokens[0], len(tokens[0]))
	if err != nil {
		return nil
	}
	var claims struct {
		JWKS json.RawMessage `json:"jwks"`
	}
	if strictjson.Unmarshal(compact.Payload, &claims) != nil {
		return nil
	}
	return claims.JWKS
}

// refuseEntityKeys drops from candidates every key that is also one of
// the authorization server's federation entity keys (issuerEntityKeys),
// reporting whether any was dropped. A federation entity key signs the
// issuer's Entity Configuration, which vouches for its protocol keys;
// accepting one as a protocol key would let anything it signs (an
// Entity Statement, say) stand in for an ID token or JARM response,
// which is why the server refuses to reuse one too.
func (c *Client) refuseEntityKeys(candidates []keys.IssuerKey) (kept []keys.IssuerKey, dropped bool) {
	if len(c.issuerEntityKeys) == 0 {
		return candidates, false
	}
	kept = make([]keys.IssuerKey, 0, len(candidates))
	for _, candidate := range candidates {
		if isEntityKey(candidate.PublicKey, c.issuerEntityKeys) {
			dropped = true
			continue
		}
		kept = append(kept, candidate)
	}
	return kept, dropped
}

// isEntityKey reports whether pub is one of entityKeys.
func isEntityKey(pub crypto.PublicKey, entityKeys []crypto.PublicKey) bool {
	equal, ok := pub.(interface{ Equal(crypto.PublicKey) bool })
	if !ok {
		return false
	}
	return slices.ContainsFunc(entityKeys, func(entityKey crypto.PublicKey) bool { return equal.Equal(entityKey) })
}

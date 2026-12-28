package federation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/internal/extalg"
	"go.idfoundry.dev/fapigo/internal/fedaccess"
	intfed "go.idfoundry.dev/fapigo/internal/federation"
	"go.idfoundry.dev/fapigo/internal/fieldpath"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/internal/loopback"
)

// TrustAnchor is a Trust Anchor this Resolver trusts, configured out of
// band — OpenID Federation 1.0 §10's own opening requirement: "Party A
// MUST have ... a list of Entity Identifiers of Trust Anchors and their
// public signing keys." JWKS is never fetched live for the purpose of
// establishing this root of trust; it must come from the same
// out-of-band channel (configuration, a provisioning process, a pinned
// value shipped with the deploying application) a TLS root CA bundle
// would, precisely because a live fetch has nothing yet to validate it
// against. A Trust Anchor's own Entity Configuration is still fetched
// during resolution (to discover its metadata and, for a multi-entity
// federation, its own federation_fetch_endpoint), but its signature is
// always additionally checked against this pre-configured JWKS, never
// trusted from that fetch alone.
type TrustAnchor struct {
	// EntityID is the Trust Anchor's Entity Identifier, whose Entity
	// Configuration is fetched as above. NewResolver refuses one
	// ValidEntityID does. It refuses one on a loopback host ("localhost",
	// a name under ".localhost", or a loopback IP literal) too, when
	// Dependencies.HTTP is fapihttp.Fetcher.HardenedForProduction: such a
	// fetcher grants no loopback exception, so every resolution through
	// this Trust Anchor would fail.
	EntityID string

	// JWKS is EntityID's own federation signing keys, as a JWK Set (RFC
	// 7517 §5) JSON object. Like every federation entity's keys, an RSA
	// entry is used only with exponent 65537 and a modulus of at most
	// 4096 bits: the Trust Anchor's own Entity Configuration, fetched
	// during resolution, is held to the same limit, and resolution can
	// be started by an unauthenticated request (automatic registration),
	// so a larger key here is skipped rather than relied on. So is an EC
	// entry whose "x" or "y" isn't its curve's full size, 32 octets for
	// P-256, leading zero octets included (RFC 7518 §6.2.1.2, §6.2.1.3),
	// while an RSA entry's "n" and "e" may carry leading zero octets. A
	// JWKS left with no usable entry validates no statement, so every
	// resolution through this Trust Anchor fails.
	JWKS json.RawMessage
}

// Limits bounds how far a Resolve call is willing to go.
// MaxPathLength, MaxAuthorityHints and MaxStatementLifetime have no
// implicit default — NewResolver rejects a zero value; each other field
// says what its zero value means.
type Limits struct {
	// MaxPathLength bounds how many superiors a Trust Chain may climb
	// through: the Intermediate Entities plus the Trust Anchor above
	// them, so a chain may have at most MaxPathLength-1 Intermediates (1
	// allows only a subject whose immediate superior is a Trust Anchor).
	// Each superior is one hop's worth of fetches, which is what the
	// fetch bound below counts. A Subordinate Statement's own
	// max_path_length counts Intermediates only, so its 0 corresponds
	// to a MaxPathLength of 1.
	//
	// It is a hard, resolver-wide ceiling, enforced regardless of what
	// any individual Subordinate Statement's own "constraints" claim
	// (OpenID Federation 1.0 §6.2) says, so a misbehaving or malicious
	// federation member can't send Resolve down an unbounded (or merely
	// very long) chain. Resolve
	// separately enforces each Subordinate Statement's own
	// max_path_length (§6.2.1), naming_constraints (§6.2.2) and
	// allowed_entity_types (§6.2.3) constraints — this field is this
	// package's own independent, always-on ceiling, not a substitute for
	// those per-statement ones.
	MaxPathLength int

	// MaxAuthorityHints bounds how many "authority_hints" (OpenID
	// Federation 1.0 §3.1.2) any one Entity Configuration on the path
	// may list: Resolve rejects one that lists more, rather than trying
	// only some of them. Resolve fetches each listed superior's Entity
	// Configuration in turn until one validates, and the subject entity
	// ID is often chosen by an unauthenticated caller (automatic
	// registration resolves an unknown client_id before the request
	// naming it can be authenticated), so without this bound one
	// Entity Configuration listing thousands of hints would turn a
	// single Resolve call into thousands of outbound fetches. Together
	// with MaxPathLength it caps one Resolve call at
	// 2 × MaxPathLength × MaxAuthorityHints + 1 fetches: the subject's
	// own Entity Configuration, then at most MaxPathLength ×
	// MaxAuthorityHints superiors tried across every branch searched,
	// each costing its Entity Configuration and one Subordinate
	// Statement. Real Entity
	// Configurations list one hint, or a handful for an entity in
	// several federations.
	//
	// That caps the number of fetches, not how long they take: each
	// may take up to Dependencies.HTTP's fapihttp.FetcherConfig.RequestTimeout,
	// and they run one after another, so superiors answering each just
	// within it would stretch one Resolve call to that many times
	// RequestTimeout. MaxResolutionDuration is the bound on the whole.
	MaxAuthorityHints int

	// MaxStatementLifetime bounds how far in the future (relative to
	// Dependencies.Clock) any fetched Entity Statement's exp claim may
	// be.
	MaxStatementLifetime time.Duration

	// MaxClockSkew bounds how far in the future an iat claim may be,
	// and extends how long past exp a statement is still accepted.
	// Zero means no tolerance.
	MaxClockSkew time.Duration

	// MaxTrustMarkStatusAge bounds how long before Dependencies.Clock's
	// time a Trust Mark Status Response's iat may be for
	// CheckTrustMarkStatus to accept it (OpenID Federation 1.0 §8.4.2
	// gives the response no exp). Zero means
	// DefaultMaxTrustMarkStatusAge; negative is refused.
	MaxTrustMarkStatusAge time.Duration

	// MaxResolutionDuration bounds how long one resolution may take in
	// all, every fetch it makes included. MaxPathLength and
	// MaxAuthorityHints bound how many fetches a Resolve call makes,
	// 2 × MaxPathLength × MaxAuthorityHints + 1, and Dependencies.HTTP's
	// fapihttp.FetcherConfig.RequestTimeout how long each may take, but they
	// run one after another: without this bound, a federation answering
	// each fetch just within RequestTimeout could keep one resolution
	// going for (2 × MaxPathLength × MaxAuthorityHints + 1) ×
	// RequestTimeout, over eight minutes at 5, 5 and 10 seconds. Once
	// it has passed, Resolve stops fetching and fails with an error
	// wrapping context.DeadlineExceeded; a ctx ending sooner still ends
	// it sooner. Each Resolve call gets its own, including each one
	// VerifyTrustMark, CheckTrustMarkStatus, FetchHistoricalKeys and
	// ResolveViaEndpoint make, and automatic registration holds a
	// client's whole registration to it (see
	// server.AutomaticRegistrationConfig.MaxConcurrentResolutions). Zero means
	// DefaultMaxResolutionDuration; negative is refused.
	MaxResolutionDuration time.Duration
}

// DefaultMaxTrustMarkStatusAge is the Limits.MaxTrustMarkStatusAge used
// when it is zero: a status response is fetched for each check, so it
// should have been issued moments before.
const DefaultMaxTrustMarkStatusAge = 5 * time.Minute

// maxTrustMarkStatusAge is Limits.MaxTrustMarkStatusAge, or its default.
func (r *Resolver) maxTrustMarkStatusAge() time.Duration {
	if r.cfg.Limits.MaxTrustMarkStatusAge > 0 {
		return r.cfg.Limits.MaxTrustMarkStatusAge
	}
	return DefaultMaxTrustMarkStatusAge
}

// DefaultMaxResolutionDuration is the Limits.MaxResolutionDuration used
// when it is zero: ample for a Trust Chain of responsive entities, which
// resolves in a few round trips, while a federation answering slowly
// holds a resolution (and, under automatic registration, its place
// under MaxConcurrentResolutions) for seconds rather than minutes.
const DefaultMaxResolutionDuration = 30 * time.Second

// maxResolutionDuration is Limits.MaxResolutionDuration, or its default.
func (r *Resolver) maxResolutionDuration() time.Duration {
	if r.cfg.Limits.MaxResolutionDuration > 0 {
		return r.cfg.Limits.MaxResolutionDuration
	}
	return DefaultMaxResolutionDuration
}

// errResolutionDeadline is the cause a resolution's context ends with
// once Limits.MaxResolutionDuration has passed (withResolutionDeadline).
// A fetch it cuts short fails with it, so it wraps
// context.DeadlineExceeded.
var errResolutionDeadline = fmt.Errorf("federation: max resolution duration reached: %w", context.DeadlineExceeded)

// withResolutionDeadline returns ctx ending, at the latest,
// Limits.MaxResolutionDuration from now, with errResolutionDeadline as
// its cause.
func (r *Resolver) withResolutionDeadline(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeoutCause(ctx, r.maxResolutionDuration(), errResolutionDeadline)
}

// Config is this Resolver's immutable configuration. It is copied by
// NewResolver, each Trust Anchor's JWKS included; mutating a Config
// after passing it to NewResolver has no effect.
//
// NewResolver's errors name a field by its Go path from the struct it's
// in: Config.Limits.MaxPathLength, Dependencies.HTTP. This package's
// other constructors do the same from theirs: SelfIssueConfig.EntityID.
type Config struct {
	// TrustAnchors is every Trust Anchor Resolve is willing to root a
	// Trust Chain at. Required — at least one.
	TrustAnchors []TrustAnchor

	Limits Limits

	// Algorithms is every algorithm a signed federation JWT may use:
	// an Entity Statement, a Trust Mark or Trust Mark delegation, and a
	// historical keys, resolve or Trust Mark status response. One signed
	// with any other algorithm is refused before its signature is
	// checked, on every candidate Trust Chain. Empty (the default) means
	// ES256, PS256 and EdDSA, the set every Resolver accepted before this
	// field existed. That default stays fixed when this module adds an
	// algorithm: a new one is accepted only once it's listed here.
	Algorithms []fapi.SignatureAlgorithm

	// ExtensionAlgorithms permits signature algorithms outside FAPI 2.0
	// Security Profile §5.4.1 (ES384, ES512; see
	// fapi.SignatureAlgorithm.InFAPIProfile) in Algorithms. False (the
	// default) keeps the standard profile: NewResolver refuses any such
	// algorithm.
	ExtensionAlgorithms bool
}

// Dependencies are this Resolver's injected collaborators. NewResolver
// rejects a nil value for either field — there is no implicit default
// HTTP client or clock.
type Dependencies struct {
	// HTTP performs every outbound Entity Configuration and Subordinate
	// Statement fetch, through fapihttp's own hardened protections
	// (ARCHITECTURE.md design rule 6) — never a bare *http.Client.
	//
	// In production it must be fapihttp.NewFetcher over fapihttp.NewHTTPClient's
	// client (HTTP.HardenedForProduction()). NewResolver takes no
	// assurance level, so it can't check; server.New does for the
	// resolver it builds from server.Dependencies.FederationHTTP. Over
	// any other client, Fetch still validates each URL and the
	// addresses its host resolves to, but not the address the transport
	// then dials, which a DNS answer that changes in between (DNS
	// rebinding) can point at an internal host: and the entities a
	// resolver fetches are named by the Trust Chain it's resolving, so
	// by whoever controls the subject.
	//
	// Those fetches happen before anything is trusted: Resolve fetches
	// each authority hint's Entity Configuration, and then the
	// Subordinate Statement from the federation_fetch_endpoint that
	// configuration names, before any signature on the path has been
	// checked against a Trust Anchor (see Resolve). So whoever controls
	// the subject chooses those URLs — host, port, path and query, with
	// only "sub" added — and HTTP gets a GET to each, whatever the chain
	// later turns out to be. Every host HTTP may reach, including any in
	// fapihttp.FetcherConfig.AllowedPrivateHosts, is reachable that way.
	HTTP *fapihttp.Fetcher

	Clock Clock
}

// Resolver resolves a Trust Chain from a subject entity up to one of
// Config.TrustAnchors, and the subject's Resolved Metadata. It is
// entirely unexported apart from its exported methods; construct one
// with NewResolver.
type Resolver struct {
	cfg              Config
	deps             Dependencies
	trustAnchorsByID map[string]TrustAnchor

	// algorithms is Config.Algorithms, or defaultAlgorithms when that's
	// empty.
	algorithms []fapi.SignatureAlgorithm
}

// defaultAlgorithms is the set an empty Config.Algorithms stands for.
var defaultAlgorithms = []fapi.SignatureAlgorithm{fapi.ES256, fapi.PS256, fapi.EdDSA}

// NewResolver validates cfg and deps and returns a Resolver.
//
// NewResolver copies cfg.TrustAnchors before validating them, each
// anchor's JWKS bytes included, and the Resolver keeps only that copy:
// changing the caller's anchors or their JWKS afterwards changes neither
// which Trust Anchors it accepts nor the keys it checks them against.
// Nor does changing ResolvedEntity.JWKS, a copy of its own, when the
// entity resolved is a configured Trust Anchor.
func NewResolver(cfg Config, deps Dependencies) (*Resolver, error) {
	// Copied before anything reads it, so what's validated is what's kept.
	cfg = cfg.clone()
	if len(cfg.TrustAnchors) == 0 {
		return nil, fieldpath.Errorf("federation", "%v is required: at least one Trust Anchor", fieldpath.Path("Config.TrustAnchors"))
	}
	byID := make(map[string]TrustAnchor, len(cfg.TrustAnchors))
	for i, a := range cfg.TrustAnchors {
		if err := checkTrustAnchor(i, a); err != nil {
			return nil, err
		}
		byID[a.EntityID] = a
	}
	if err := cfg.Limits.validate(); err != nil {
		return nil, err
	}
	if deps.HTTP == nil {
		return nil, fieldpath.Errorf("federation", "%v is required", fieldpath.Path("Dependencies.HTTP"))
	}
	if deps.Clock == nil {
		return nil, fieldpath.Errorf("federation", "%v is required", fieldpath.Path("Dependencies.Clock"))
	}
	if err := checkTrustAnchorHosts(cfg.TrustAnchors, deps.HTTP); err != nil {
		return nil, err
	}
	algorithms, err := resolverAlgorithms(cfg.Algorithms)
	if err != nil {
		return nil, err
	}
	if !cfg.ExtensionAlgorithms {
		if path, alg, found := extalg.Find(cfg); found {
			return nil, extalg.Refused("federation", "Config."+path, "Config.ExtensionAlgorithms", alg)
		}
	}
	// No federation statement may be signed with ML-DSA.
	if path, alg, found := extalg.FindRestricted(cfg); found {
		return nil, extalg.RestrictedRefused("federation", "Config."+path, alg)
	}
	return &Resolver{cfg: cfg, deps: deps, trustAnchorsByID: byID, algorithms: algorithms}, nil
}

// validate refuses a limit of Config.Limits out of range: one that must
// be positive and isn't, or one that may be zero and is negative.
func (l Limits) validate() error {
	positive := func(field fieldpath.Path) error {
		return fieldpath.Errorf("federation", "%v must be positive", field)
	}
	notNegative := func(field fieldpath.Path) error {
		return fieldpath.Errorf("federation", "%v must not be negative", field)
	}
	switch {
	case l.MaxPathLength <= 0:
		return positive("Config.Limits.MaxPathLength")
	case l.MaxAuthorityHints <= 0:
		return positive("Config.Limits.MaxAuthorityHints")
	case l.MaxStatementLifetime <= 0:
		return positive("Config.Limits.MaxStatementLifetime")
	case l.MaxClockSkew < 0:
		return notNegative("Config.Limits.MaxClockSkew")
	case l.MaxTrustMarkStatusAge < 0:
		return notNegative("Config.Limits.MaxTrustMarkStatusAge")
	case l.MaxResolutionDuration < 0:
		return notNegative("Config.Limits.MaxResolutionDuration")
	}
	return nil
}

// resolverAlgorithms returns the algorithms a Resolver accepts:
// configured, Config.Algorithms, or defaultAlgorithms when that's empty.
func resolverAlgorithms(configured []fapi.SignatureAlgorithm) ([]fapi.SignatureAlgorithm, error) {
	if len(configured) == 0 {
		return defaultAlgorithms, nil
	}
	for _, a := range configured {
		if !a.IsValid() {
			return nil, fieldpath.Errorf("federation", "%v contains an invalid algorithm", fieldpath.Path("Config.Algorithms"))
		}
	}
	return configured, nil
}

// checkTrustAnchor refuses a, Config.TrustAnchors[i], without a JWKS, or
// with an EntityID that isn't a valid Entity Identifier: resolving
// through a Trust Anchor fetches its Entity Configuration, from a URL
// built from that identifier only when it's valid (wellKnownURL).
func checkTrustAnchor(i int, a TrustAnchor) error {
	entityID := fieldpath.Path(fmt.Sprintf("Config.TrustAnchors[%d].EntityID", i))
	if a.EntityID == "" {
		return fieldpath.Errorf("federation", "%v is empty", entityID)
	}
	if err := ValidEntityID(a.EntityID); err != nil {
		return fieldpath.Errorf("federation", "%v: %w", entityID, err)
	}
	if len(a.JWKS) == 0 {
		return fieldpath.Errorf("federation", "%v is empty, for Trust Anchor %q", fieldpath.Path(fmt.Sprintf("Config.TrustAnchors[%d].JWKS", i)), a.EntityID)
	}
	return nil
}

// checkTrustAnchorHosts refuses a Trust Anchor on a loopback host
// (loopback.IsHost) when fetcher is HardenedForProduction, so has no
// loopback exception on itself or its transport: resolving through a
// Trust Anchor fetches its Entity Configuration, which that fetcher
// would refuse every time. Each EntityID is one checkTrustAnchor
// accepted, so it parses.
func checkTrustAnchorHosts(anchors []TrustAnchor, fetcher *fapihttp.Fetcher) error {
	if !fetcher.HardenedForProduction() {
		return nil
	}
	for i, a := range anchors {
		if u, err := url.Parse(a.EntityID); err == nil && loopback.IsHost(u.Hostname()) {
			return fieldpath.Errorf("federation", "%v's host %q is loopback, which %v never fetches from: it is HardenedForProduction, so neither it nor its transport (fapihttp.NewHTTPClient's) grants a loopback exception; name a Trust Anchor at another address, listing a private one in both fapihttp.FetcherConfig.AllowedPrivateHosts and fapihttp.TransportConfig.AllowedPrivateHosts",
				fieldpath.Path(fmt.Sprintf("Config.TrustAnchors[%d].EntityID", i)), u.Hostname(), fieldpath.Path("Dependencies.HTTP"))
		}
	}
	return nil
}

// clone returns c with a copy of TrustAnchors, and of each anchor's
// JWKS, nil staying nil.
func (c Config) clone() Config {
	c.TrustAnchors = slices.Clone(c.TrustAnchors)
	for i := range c.TrustAnchors {
		c.TrustAnchors[i].JWKS = slices.Clone(c.TrustAnchors[i].JWKS)
	}
	c.Algorithms = slices.Clone(c.Algorithms)
	return c
}

// ResolvedEntity is a successfully resolved Trust Chain and its
// subject's Resolved Metadata, as Resolver.Resolve returns it and
// verified it. Read it through its methods. It can't be built or
// changed outside this package, so one handed back to the library (as
// VerifyTrustMark's subject, or in ResolveResponseParams) is one a
// Resolver resolved. The zero value is no entity, and is refused there.
//
// Methods that return a slice, a map or a JSON value return a copy:
// changing it changes nothing in the ResolvedEntity.
//
// It has no JSON form of its own: encoding/json writes it as an empty
// object. To keep a resolution for later, keep the ResolvedEntity.
type ResolvedEntity struct {
	entityID    string
	trustAnchor string
	chain       []string
	metadata    map[string]json.RawMessage
	expiresAt   time.Time
	jwks        json.RawMessage

	trustMarks       []RawTrustMark
	trustMarkOwners  map[string]TrustMarkOwner
	trustMarkIssuers map[string][]string
	tokens           []string

	// policy is the metadata policy metadata was resolved with: every
	// superior's, merged (§6.1.4.1). Automatic registration reads it to
	// hold the values it takes from a parameter's RP Metadata Choices
	// sibling to the policy on the parameter itself (see
	// intfed.PermittedStrings), and the Rich Authorization Request types
	// of an RP leaving authorization_details_types out, and the grants an
	// RP's grant_types lists, to what the policy lets those parameters
	// hold (see intfed.PermittedArrayStrings). Nil for a Trust Anchor
	// resolved as itself, whose metadata no policy applies to.
	policy MetadataPolicy

	// configurationMetadata is the "metadata" claim of entityID's own
	// Entity Configuration, verified with the rest of the chain but
	// before any superior's metadata or policy: where a parameter OpenID
	// Federation 1.0 says to publish "directly in Entity Configuration
	// metadata and not in Subordinate Statements" is read from
	// (federation_trust_mark_status_endpoint, §8.4).
	configurationMetadata map[string]json.RawMessage
}

// IsZero reports whether e is the zero ResolvedEntity, which no
// Resolver returned.
func (e ResolvedEntity) IsZero() bool { return e.entityID == "" }

// EntityID is the resolved entity's own Entity Identifier.
func (e ResolvedEntity) EntityID() string { return e.entityID }

// TrustAnchor is the Entity Identifier of the Trust Anchor the Trust
// Chain ends at: one of the Resolver's Config.TrustAnchors.
func (e ResolvedEntity) TrustAnchor() string { return e.trustAnchor }

// Chain is every Entity Identifier in the Trust Chain, from EntityID
// itself up to and including TrustAnchor.
func (e ResolvedEntity) Chain() []string { return slices.Clone(e.chain) }

// Metadata is the subject's Resolved Metadata (OpenID Federation 1.0
// §6.1.4.2): Entity Type Identifier to that type's resolved metadata
// object.
func (e ResolvedEntity) Metadata() map[string]json.RawMessage { return cloneRawObjects(e.metadata) }

// ExpiresAt is the Trust Chain's own expiration (OpenID Federation 1.0
// §10.4): the minimum exp across every Entity Statement in the chain. A
// caller resolving the same subject again after this time gets a fresh
// chain, not a stale one — this package performs no caching of its own.
func (e ResolvedEntity) ExpiresAt() time.Time { return e.expiresAt }

// JWKS is EntityID's own trusted Federation Entity Keys (a JWK Set) —
// whatever its immediate superior's own Subordinate Statement vouches
// for (or, when EntityID is itself a configured Trust Anchor, the
// pre-configured TrustAnchor.JWKS), not necessarily identical to
// EntityID's own self-claimed jwks. This is the key set trusted to
// verify anything else EntityID itself signs — most notably a Trust
// Mark it issued — via VerifyTrustMark.
func (e ResolvedEntity) JWKS() json.RawMessage { return slices.Clone(e.jwks) }

// TrustMarks is EntityID's own unverified "trust_marks" claim (OpenID
// Federation 1.0 §7) — nil if EntityID declared none. Establish trust
// in a specific entry with VerifyTrustMark before relying on it for
// anything.
func (e ResolvedEntity) TrustMarks() []RawTrustMark { return slices.Clone(e.trustMarks) }

// TrustMarkOwners is EntityID's own "trust_mark_owners" claim (OpenID
// Federation 1.0 §7.2) — nil if EntityID declared none. Only meaningful
// when EntityID is a Trust Anchor; VerifyTrustMark reads this (from the
// Trust Anchor the mark's subject was resolved through, which its
// issuer must be trusted through too) to decide whether that Trust
// Mark's type requires a "delegation" claim at all.
func (e ResolvedEntity) TrustMarkOwners() map[string]TrustMarkOwner {
	if e.trustMarkOwners == nil {
		return nil
	}
	owners := make(map[string]TrustMarkOwner, len(e.trustMarkOwners))
	for trustMarkType, owner := range e.trustMarkOwners {
		owner.JWKS = slices.Clone(owner.JWKS)
		owners[trustMarkType] = owner
	}
	return owners
}

// TrustMarkIssuers is EntityID's own "trust_mark_issuers" claim (OpenID
// Federation 1.0 §3.1.2) — nil if EntityID declared none. Only
// meaningful when EntityID is a Trust Anchor: VerifyTrustMark reads it
// (from the Trust Anchor the mark's subject was resolved through) under
// RequireFederationAccreditation.
func (e ResolvedEntity) TrustMarkIssuers() map[string][]string {
	if e.trustMarkIssuers == nil {
		return nil
	}
	issuers := make(map[string][]string, len(e.trustMarkIssuers))
	for trustMarkType, entityIDs := range e.trustMarkIssuers {
		issuers[trustMarkType] = slices.Clone(entityIDs)
	}
	return issuers
}

// Tokens is the raw compact-serialized Entity Statement JWTs composing
// this Trust Chain, in the exact order OpenID Federation 1.0 §4
// defines: ES[0] (EntityID's own Entity Configuration), each
// Subordinate Statement from EntityID's immediate superior up through
// the Trust Anchor's own Subordinate Statement about the top-most
// Intermediate (or EntityID itself, if there are none), and finally
// ES[i] (TrustAnchor's own Entity Configuration) — every entry Resolve
// actually verified, never a re-serialization of parsed claims (not
// guaranteed byte-identical to what was signed). Every Intermediate's
// own self-signed Entity Configuration, fetched along the way purely to
// discover its authority_hints and federation_fetch_endpoint, is
// deliberately excluded — §4's own worked example names exactly these
// entries and no others. ResolveIssuer.Response publishes them as the
// response's "trust_chain" claim (OpenID Federation 1.0 §8.3.2); most
// callers have no reason to read them.
func (e ResolvedEntity) Tokens() []string { return slices.Clone(e.tokens) }

// cloneRawObjects returns a copy of m and of each value in it, nil
// staying nil.
func cloneRawObjects(m map[string]json.RawMessage) map[string]json.RawMessage {
	if m == nil {
		return nil
	}
	out := make(map[string]json.RawMessage, len(m))
	for k, v := range m {
		out[k] = slices.Clone(v)
	}
	return out
}

// chainWalkState is Resolve's own mutable state as it walks upward from
// subjectID, one hop (one Intermediate) at a time, until it reaches a
// configured Trust Anchor. Split out purely to keep Resolve itself and
// its per-hop helpers (selfClaimsForHop, finalizeTrustChain,
// advanceIntermediateHop) within a manageable parameter count — every
// field here is exactly one of the loop-scoped variables the original,
// unsplit Resolve tracked directly; see each helper's own doc comment
// for how and when it reads or mutates one.
// foldExpiry lowers st.minExpiry to exp when exp is earlier: the Trust
// Chain expires when the first of its statements does (OpenID Federation
// 1.0 §10.4), Subordinate Statements included, since a superior stops
// vouching for an entity by letting its statement about it expire.
func (st *chainWalkState) foldExpiry(exp time.Time) {
	if exp.Before(st.minExpiry) {
		st.minExpiry = exp
	}
}

type chainWalkState struct {
	subjectID  string
	leafClaims intfed.Claims

	minExpiry time.Time

	// belowStmt is always "the most recently fetched statement that
	// still needs to be verified against a key vouched for by its own
	// issuer's superior" — initially LE's self-signed Entity
	// Configuration (ES[0]). belowIssuer/belowSubject are belowStmt's
	// own claimed iss/sub, tracked explicitly rather than re-derived
	// from entityAt: once belowStmt becomes a genuine Subordinate
	// Statement (any hop after the first), its subject is whichever
	// entity was entityAt when it was fetched, not entityAt's current
	// value — entityAt keeps advancing up the chain every iteration,
	// but a Subordinate Statement's own "sub" never changes.
	belowStmt    intfed.Statement
	belowIssuer  string
	belowSubject string
	entityAt     string

	visited map[string]bool
	chain   []string
	tokens  []string

	subordinatePolicies    []subordinatePolicy
	subordinateConstraints []subordinateConstraint

	// superiorMetadata is the "metadata" claim of the Subordinate
	// Statement about the subject — its Immediate Superior's own values
	// for the subject's metadata (§3.1.1), applied before any policy.
	superiorMetadata map[string]json.RawMessage

	// subjectJWKS is captured exactly once, at hop 0 — the first
	// superior's own statement "about entityAt" is, at that point,
	// necessarily about subjectID itself (entityAt only ever advances
	// past subjectID at the end of hop 0). See ResolvedEntity.JWKS's
	// own doc comment for what this value means and is used for.
	subjectJWKS json.RawMessage

	// entityAtClaims are entityAt's own self-verified Entity
	// Configuration claims.
	entityAtClaims intfed.Claims

	// cache is shared by every branch of the search.
	cache *statementCache
}

func newChainWalkState(subjectID string, leafStmt intfed.Statement, leafToken string, leafClaims intfed.Claims, cache *statementCache) *chainWalkState {
	return &chainWalkState{
		cache:          cache,
		entityAtClaims: leafClaims,
		subjectID:      subjectID,
		leafClaims:     leafClaims,
		minExpiry:      leafClaims.ExpiresAt,

		belowStmt:    leafStmt,
		belowIssuer:  subjectID,
		belowSubject: subjectID,
		entityAt:     subjectID,

		visited: map[string]bool{subjectID: true},
		chain:   []string{subjectID},
		tokens:  []string{leafToken},
	}
}

// Resolve resolves subjectID's Trust Chain against one of
// Config.TrustAnchors and returns its Resolved Metadata, enforcing
// every Subordinate Statement's own max_path_length, naming_constraints
// and allowed_entity_types constraints along the way. It resolves a
// leaf entity for automatic registration's trust model. The Trust Marks
// the entity declares come back unverified in ResolvedEntity.TrustMarks,
// for VerifyTrustMark; issuing statements and serving federation
// endpoints is SelfIssuer's and SubordinateIssuer's job, not a
// Resolver's. See doc.go for the package's scope.
//
// Trust is established from the top down, but the chain is discovered
// from the bottom up: the subject's Entity Configuration names its
// authority hints, each hint's own Entity Configuration names its
// federation_fetch_endpoint, and the Subordinate Statement fetched from
// there names the next keys — all fetched before the Trust Anchor's key
// verifies any of them. Until then they are claims of whoever controls
// the subject, so the URLs Resolve fetches, up to Limits.MaxPathLength ×
// Limits.MaxAuthorityHints superiors' worth, are that party's choice
// (see Dependencies.HTTP), and a caller that resolves an Entity
// Identifier an unauthenticated party names (as automatic registration
// does with a client_id) lets that party send them. So is how long each
// takes to answer, up to fapihttp.FetcherConfig.RequestTimeout: Resolve stops
// once Limits.MaxResolutionDuration has passed, with an error wrapping
// context.DeadlineExceeded.
//
// Every statement is verified at the time Resolve started, and a Trust
// Chain that has expired by the time it finishes (Dependencies.Clock
// past ResolvedEntity.ExpiresAt by more than Limits.MaxClockSkew, as a
// slow fetch can make it) is refused, as starting the resolution then
// would have refused it.
func (r *Resolver) Resolve(ctx context.Context, subjectID string) (ResolvedEntity, error) {
	ctx, cancel := r.withResolutionDeadline(ctx)
	defer cancel()
	resolved, err := r.resolveFrom(ctx, subjectID)
	if err != nil {
		return ResolvedEntity{}, r.resolutionError(ctx, subjectID, err)
	}
	if err := r.checkChainUnexpired(subjectID, resolved.expiresAt, r.deps.Clock.Now()); err != nil {
		return ResolvedEntity{}, err
	}
	return resolved, nil
}

// resolutionError is err, what resolving subjectID under ctx (from
// withResolutionDeadline) failed with, saying so when
// Limits.MaxResolutionDuration is what ended ctx, its own or a parent's
// from withResolutionDeadline (automatic registration's): the fetch it
// cut short reports it only among the branches err lists, and those
// tried after it fail at once. Any other err, one from the caller's own
// deadline or cancellation included, is returned as it is.
func (r *Resolver) resolutionError(ctx context.Context, subjectID string, err error) error {
	if !errors.Is(context.Cause(ctx), errResolutionDeadline) {
		return err
	}
	return fmt.Errorf("federation: resolving %s took longer than the max resolution duration (%s): %w: %w",
		fedaccess.QuoteEntityID(subjectID), r.maxResolutionDuration(), context.DeadlineExceeded, err)
}

// checkChainUnexpired refuses subjectID's Trust Chain, expiring at
// expiresAt, if it has expired at now: by more than
// Limits.MaxClockSkew, the tolerance each of its statements' exp was
// checked with.
func (r *Resolver) checkChainUnexpired(subjectID string, expiresAt, now time.Time) error {
	if now.After(expiresAt.Add(r.cfg.Limits.MaxClockSkew)) {
		return fmt.Errorf("federation: the trust chain for %q expired at %s, before its resolution finished at %s",
			subjectID, expiresAt.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	}
	return nil
}

// resolveFrom is Resolve, verifying every statement at the time it
// starts, without checking the chain at the time it finishes.
func (r *Resolver) resolveFrom(ctx context.Context, subjectID string) (ResolvedEntity, error) {
	if subjectID == "" {
		return ResolvedEntity{}, fmt.Errorf("federation: Resolver.Resolve: subjectID is empty")
	}
	now := r.deps.Clock.Now()

	cache := newStatementCache()
	leafStmt, leafToken, err := cache.entityConfiguration(ctx, r.deps.HTTP, subjectID)
	if err != nil {
		return ResolvedEntity{}, err
	}
	if leafStmt.ClaimedIssuer() != subjectID || leafStmt.ClaimedSubject() != subjectID {
		return ResolvedEntity{}, fmt.Errorf("federation: entity configuration for %q has iss=%q sub=%q, want both equal to the requested entity ID",
			subjectID, leafStmt.ClaimedIssuer(), leafStmt.ClaimedSubject())
	}
	leafClaims, err := r.verifySelfSigned(leafStmt, subjectID, now)
	if err != nil {
		return ResolvedEntity{}, fmt.Errorf("federation: entity configuration for %q: %w", subjectID, err)
	}

	// The subject may itself be a configured Trust Anchor — a
	// degenerate, zero-hop Trust Chain: its own Entity Configuration is
	// both ES[0] and ES[i], and the only remaining check is that it
	// validates against the pre-configured key, not merely its own
	// self-claimed one.
	if anchor, ok := r.trustAnchorsByID[subjectID]; ok {
		return r.resolveSelfAsTrustAnchor(subjectID, leafStmt, leafToken, leafClaims, anchor, now)
	}

	st := newChainWalkState(subjectID, leafStmt, leafToken, leafClaims, cache)
	budget := r.cfg.Limits.MaxPathLength * r.cfg.Limits.MaxAuthorityHints
	return r.walk(ctx, st, 0, &budget, now)
}

// walk extends the Trust Chain in st from its current entity (st.entityAt)
// by one hop, trying each of that entity's authority hints — configured
// Trust Anchors first, then the rest in the order listed — and
// backtracking to the next hint whenever a branch can't reach a
// configured Trust Anchor. OpenID Federation 1.0 §10.1 builds chains
// through every authority hint, so taking only the first reachable one
// would fail to resolve an entity whose first superior leads nowhere
// trusted while another reaches a configured Trust Anchor.
//
// budget bounds the whole search to MaxPathLength × MaxAuthorityHints
// superiors tried — as many Entity Configurations as a single
// first-reachable walk could already fetch — so backtracking adds at
// most one Subordinate Statement fetch per superior tried, a fixed
// bound an entity's authority hints can't grow (§18.1; see
// Limits.MaxAuthorityHints for the whole cap).
//
// A branch that fails any check, a signature or a policy as much as a
// fetch, is abandoned and the next hint tried: §10 validates each Trust
// Chain independently and accepts any valid one, and every branch is
// verified from its own superior's statements on a copy of st, so one
// branch's failure never counts towards another's success. When no
// branch succeeds, or the budget runs out first, the error (a
// *noPathError) carries every branch tried so far and its reason (at
// most budget of them), not just the last one tried.
func (r *Resolver) walk(ctx context.Context, st *chainWalkState, hop int, budget *int, now time.Time) (ResolvedEntity, error) {
	if hop >= r.cfg.Limits.MaxPathLength {
		return ResolvedEntity{}, fmt.Errorf("federation: trust chain for %q exceeds the configured max path length (%d superiors, Intermediates plus the Trust Anchor)", st.subjectID, r.cfg.Limits.MaxPathLength)
	}
	hints := r.selfClaimsForHop(st).AuthorityHints
	if len(hints) == 0 {
		return ResolvedEntity{}, fmt.Errorf("federation: %q has no authority_hints and is not a configured trust anchor: no path to a trusted trust anchor", st.entityAt)
	}
	if len(hints) > r.cfg.Limits.MaxAuthorityHints {
		return ResolvedEntity{}, fmt.Errorf("federation: %q lists %d authority_hints, more than the configured limit (%d)", st.entityAt, len(hints), r.cfg.Limits.MaxAuthorityHints)
	}

	var branches []branchError
	for _, hint := range r.trustAnchorsFirst(uniqueHints(hints)) {
		if st.visited[hint] {
			continue
		}
		if *budget <= 0 {
			return ResolvedEntity{}, &noPathError{
				entity:   st.entityAt,
				reason:   fmt.Sprintf("trust chain for %q stopped after trying %d superiors (MaxPathLength × MaxAuthorityHints)", st.subjectID, r.cfg.Limits.MaxPathLength*r.cfg.Limits.MaxAuthorityHints),
				branches: branches,
			}
		}
		*budget--
		result, err := r.tryHint(ctx, st, hop, hint, budget, now)
		if err == nil {
			return result, nil
		}
		branches = append(branches, branchError{hint: hint, err: err})
	}
	if len(branches) == 0 {
		return ResolvedEntity{}, fmt.Errorf("federation: %q: no unvisited superior among its %d authority_hints", st.entityAt, len(hints))
	}
	return ResolvedEntity{}, &noPathError{
		entity:   st.entityAt,
		reason:   fmt.Sprintf("no path to a configured trust anchor through its %d authority_hints", len(hints)),
		branches: branches,
	}
}

// branchError is one authority hint walk tried and why it failed.
type branchError struct {
	hint string
	err  error
}

// noPathError is walk's error when none of entity's authority hints led
// to a configured Trust Anchor: why the search stopped, then each branch
// tried and its reason. Its message is built only when asked for, so a
// branch's text isn't copied into every enclosing level of a deep search
// (a nested walk's own noPathError is one of its branches), and the
// authority hints themselves, which the entity chose, are counted rather
// than listed.
type noPathError struct {
	entity   string
	reason   string
	branches []branchError
}

func (e *noPathError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "federation: %q: %s", e.entity, e.reason)
	for _, br := range e.branches {
		fmt.Fprintf(&b, "\nvia %q: %s", br.hint, br.err.Error())
	}
	return b.String()
}

// Unwrap returns each branch's own error, for errors.Is and errors.As.
func (e *noPathError) Unwrap() []error {
	errs := make([]error, len(e.branches))
	for i, br := range e.branches {
		errs[i] = br.err
	}
	return errs
}

// tryHint extends a copy of st through the superior hint — its Entity
// Configuration and its Subordinate Statement about st.entityAt — and
// either completes the chain there, when hint is a configured Trust
// Anchor, or continues the walk above it. st itself is never modified,
// so a failed branch leaves nothing behind for the next hint.
func (r *Resolver) tryHint(ctx context.Context, st *chainWalkState, hop int, hint string, budget *int, now time.Time) (ResolvedEntity, error) {
	config, token, err := st.cache.entityConfiguration(ctx, r.deps.HTTP, hint)
	if err != nil {
		return ResolvedEntity{}, err
	}
	if config.ClaimedIssuer() != hint || config.ClaimedSubject() != hint {
		return ResolvedEntity{}, fmt.Errorf("federation: entity configuration for %q has iss=%q sub=%q", hint, config.ClaimedIssuer(), config.ClaimedSubject())
	}
	claims, err := r.verifySelfSigned(config, hint, now)
	if err != nil {
		return ResolvedEntity{}, fmt.Errorf("federation: entity configuration for %q: %w", hint, err)
	}
	aboveStmt, aboveToken, err := r.fetchAboveStatement(ctx, st.cache, hint, claims, st.entityAt)
	if err != nil {
		return ResolvedEntity{}, err
	}

	branch := st.clone()
	branch.visited[hint] = true
	if claims.ExpiresAt.Before(branch.minExpiry) {
		branch.minExpiry = claims.ExpiresAt
	}
	branch.chain = append(branch.chain, hint)
	// aboveStmt (issued by hint, about st.entityAt) is a genuine Trust
	// Chain entry whether hint is a Trust Anchor or another Intermediate
	// — unlike an Intermediate's own self-signed Entity Configuration
	// (see selfClaimsForHop), which is fetched for routing only.
	branch.tokens = append(branch.tokens, aboveToken)
	sup := hopSuperior{id: hint, config: config, claims: claims, token: token, aboveStmt: aboveStmt}

	if anchor, ok := r.trustAnchorsByID[hint]; ok {
		return r.finalizeTrustChain(branch, hop, sup, anchor, now)
	}
	if err := r.advanceIntermediateHop(branch, hop, sup, now); err != nil {
		return ResolvedEntity{}, err
	}
	return r.walk(ctx, branch, hop+1, budget, now)
}

// trustAnchorsFirst orders hints with this resolver's configured Trust
// Anchors first, each group keeping the order the entity listed them in.
func (r *Resolver) trustAnchorsFirst(hints []string) []string {
	ordered := make([]string, 0, len(hints))
	for _, h := range hints {
		if _, ok := r.trustAnchorsByID[h]; ok {
			ordered = append(ordered, h)
		}
	}
	for _, h := range hints {
		if _, ok := r.trustAnchorsByID[h]; !ok {
			ordered = append(ordered, h)
		}
	}
	return ordered
}

// uniqueHints is hints with each repeat after the first dropped, in
// their order. A repeated authority hint names the same superior again:
// walking it again would find nothing new, since every branch reads
// the same fetched statements, but it would verify that branch again,
// spend another superior's worth of the search's budget, and list the
// same failure twice.
func uniqueHints(hints []string) []string {
	out := make([]string, 0, len(hints))
	seen := make(map[string]struct{}, len(hints))
	for _, h := range hints {
		if _, dup := seen[h]; !dup {
			seen[h] = struct{}{}
			out = append(out, h)
		}
	}
	return out
}

// statementCache holds every Entity Configuration and Subordinate
// Statement fetched during one Resolve — including failed fetches — so
// the search never fetches one twice: OpenID Federation 1.0 §10.1's
// "Federation participants MUST NOT attempt to fetch Entity Statements
// they already have obtained during this process", which backtracking
// through a federation where two superiors share a superior would
// otherwise do. Every branch of the search shares it.
type statementCache struct {
	configs      map[string]fetchedStatement
	subordinates map[string]fetchedStatement
}

type fetchedStatement struct {
	stmt  intfed.Statement
	token string
	err   error
}

func newStatementCache() *statementCache {
	return &statementCache{configs: map[string]fetchedStatement{}, subordinates: map[string]fetchedStatement{}}
}

func (c *statementCache) entityConfiguration(ctx context.Context, fetcher *fapihttp.Fetcher, entityID string) (intfed.Statement, string, error) {
	f, ok := c.configs[entityID]
	if !ok {
		f.stmt, f.token, f.err = fetchEntityConfiguration(ctx, fetcher, entityID)
		c.configs[entityID] = f
	}
	return f.stmt, f.token, f.err
}

func (c *statementCache) subordinateStatement(ctx context.Context, fetcher *fapihttp.Fetcher, fetchEndpoint, subjectID string) (intfed.Statement, string, error) {
	key := fetchEndpoint + "\x00" + subjectID
	f, ok := c.subordinates[key]
	if !ok {
		f.stmt, f.token, f.err = fetchSubordinateStatement(ctx, fetcher, fetchEndpoint, subjectID)
		c.subordinates[key] = f
	}
	return f.stmt, f.token, f.err
}

// clone copies st for one branch of the search, so extending the copy
// never changes st or any other branch.
func (st *chainWalkState) clone() *chainWalkState {
	c := *st
	c.visited = maps.Clone(st.visited)
	c.chain = slices.Clone(st.chain)
	c.tokens = slices.Clone(st.tokens)
	c.subordinatePolicies = slices.Clone(st.subordinatePolicies)
	c.subordinateConstraints = slices.Clone(st.subordinateConstraints)
	return &c
}

// hopSuperior groups the reachable superior a hop discovered (via
// findReachableSuperior) with the Subordinate Statement it went on to
// issue about the entity below it (via fetchAboveStatement) — purely a
// parameter-count reduction for finalizeTrustChain and
// advanceIntermediateHop; see Resolve's own call site for how each
// field is populated.
type hopSuperior struct {
	id        string
	config    intfed.Statement
	claims    intfed.Claims
	token     string
	aboveStmt intfed.Statement
}

// resolveSelfAsTrustAnchor handles Resolve's degenerate, zero-hop case:
// subjectID is itself a configured Trust Anchor, so leafStmt (ES[0]) is
// also ES[i] — the only remaining check is that it validates against
// the pre-configured key, not merely its own self-claimed one. See
// Resolve's own call site comment for why this never needs to enter the
// hop loop.
func (r *Resolver) resolveSelfAsTrustAnchor(subjectID string, leafStmt intfed.Statement, leafToken string, leafClaims intfed.Claims, anchor TrustAnchor, now time.Time) (ResolvedEntity, error) {
	if _, err := r.verifyAgainstJWKS(leafStmt, anchor.JWKS, subjectID, subjectID, leafStmt.Algorithm(), now); err != nil {
		return ResolvedEntity{}, fmt.Errorf("federation: %q is configured as a trust anchor but does not validate against its configured keys: %w", subjectID, err)
	}
	return ResolvedEntity{
		entityID: subjectID, trustAnchor: subjectID, chain: []string{subjectID},
		metadata: leafClaims.Metadata, expiresAt: leafClaims.ExpiresAt,
		// The configured keys, this Resolver's own: JWKS hands out a copy.
		jwks: anchor.JWKS, trustMarks: leafClaims.TrustMarks, trustMarkOwners: leafClaims.TrustMarkOwners,
		trustMarkIssuers:      leafClaims.TrustMarkIssuers,
		tokens:                []string{leafToken},
		configurationMetadata: leafClaims.Metadata,
	}, nil
}

// selfClaimsForHop returns st.entityAt's own claims for this hop: the
// subject's own at hop 0, and at every later hop the claims of the
// Entity Configuration tryHint already fetched and self-verified when it
// chose entityAt as a superior (and folded into st.minExpiry then). The
// configuration is never fetched a second time, so the one that decided
// the hop is the one whose authority_hints continue it. Its raw token is
// never appended to st.tokens: an Intermediate's own Entity
// Configuration is fetched for routing only, not itself an entry of the
// canonical Trust Chain (see ResolvedEntity.Tokens).
func (r *Resolver) selfClaimsForHop(st *chainWalkState) intfed.Claims {
	return st.entityAtClaims
}

// fetchAboveStatement fetches and validates the Subordinate Statement
// that superiorID's own federation_fetch_endpoint (resolved from
// superiorClaims' federation_entity metadata) issues about entityAt —
// the "aboveStmt" that Resolve either closes the Trust Chain with
// (superiorID is a configured Trust Anchor, see finalizeTrustChain) or
// carries into the next hop as the new belowStmt (see
// advanceIntermediateHop).
func (r *Resolver) fetchAboveStatement(ctx context.Context, cache *statementCache, superiorID string, superiorClaims intfed.Claims, entityAt string) (intfed.Statement, string, error) {
	aboveMeta, err := parseEntityMetadata(superiorClaims.Metadata)
	if err != nil {
		return intfed.Statement{}, "", fmt.Errorf("federation: %q: federation_entity metadata: %w", superiorID, err)
	}
	if aboveMeta.FetchEndpoint == "" {
		return intfed.Statement{}, "", fmt.Errorf("federation: %q has no federation_fetch_endpoint", superiorID)
	}
	aboveStmt, aboveToken, err := cache.subordinateStatement(ctx, r.deps.HTTP, aboveMeta.FetchEndpoint, entityAt)
	if err != nil {
		return intfed.Statement{}, "", err
	}
	if aboveStmt.ClaimedIssuer() != superiorID || aboveStmt.ClaimedSubject() != entityAt {
		return intfed.Statement{}, "", fmt.Errorf("federation: subordinate statement about %q from %q has iss=%q sub=%q",
			entityAt, superiorID, aboveStmt.ClaimedIssuer(), aboveStmt.ClaimedSubject())
	}
	return aboveStmt, aboveToken, nil
}

// finalizeTrustChain handles the hop where sup — whose Subordinate
// Statement sup.aboveStmt about st.entityAt was just fetched and
// appended to st.chain/st.tokens — turns out to be a configured Trust
// Anchor, closing the Trust Chain. Called at most once per Resolve call,
// from the hop where it happens; see Resolve's own call site.
func (r *Resolver) finalizeTrustChain(st *chainWalkState, hop int, sup hopSuperior, anchor TrustAnchor, now time.Time) (ResolvedEntity, error) {
	// sup.config now plays two roles at once: it's both the routing
	// statement that got us here, and ES[i] — "the statement about
	// sup.id" collapses to sup.id's own self-signed config, since a
	// trust anchor has no superior of its own to issue a separate one.
	if _, err := r.verifyAgainstJWKS(sup.config, anchor.JWKS, sup.id, sup.id, sup.config.Algorithm(), now); err != nil {
		return ResolvedEntity{}, fmt.Errorf("federation: trust anchor %q does not validate against its configured keys: %w", sup.id, err)
	}
	aboveClaims, err := r.verifyAgainstJWKS(sup.aboveStmt, sup.claims.JWKS, sup.id, st.entityAt, sup.aboveStmt.Algorithm(), now)
	if err != nil {
		return ResolvedEntity{}, fmt.Errorf("federation: subordinate statement about %q from trust anchor %q: %w", st.entityAt, sup.id, err)
	}
	belowClaims, err := r.verifyAgainstJWKS(st.belowStmt, aboveClaims.JWKS, st.belowIssuer, st.belowSubject, st.belowStmt.Algorithm(), now)
	if err != nil {
		return ResolvedEntity{}, fmt.Errorf("federation: %q's statement (issued by %q) does not match the keys vouched for it by %q: %w", st.belowSubject, st.belowIssuer, sup.id, err)
	}
	st.foldExpiry(aboveClaims.ExpiresAt)
	st.foldExpiry(belowClaims.ExpiresAt)
	if hop == 0 {
		st.subjectJWKS = aboveClaims.JWKS
		st.superiorMetadata = aboveClaims.Metadata
	}
	st.subordinatePolicies = append(st.subordinatePolicies, subordinatePolicy{policy: aboveClaims.MetadataPolicy, crit: aboveClaims.MetadataPolicyCritical})
	if aboveClaims.Constraints != nil {
		st.subordinateConstraints = append(st.subordinateConstraints, subordinateConstraint{
			constraints: *aboveClaims.Constraints,
			appliesTo:   append([]string{}, st.chain[:len(st.chain)-1]...),
		})
	}

	if err := checkNamingConstraints(st.subordinateConstraints); err != nil {
		return ResolvedEntity{}, err
	}
	if err := checkMaxPathLengthConstraints(st.subordinateConstraints); err != nil {
		return ResolvedEntity{}, err
	}
	declared, err := applySuperiorMetadata(st.leafClaims.Metadata, st.superiorMetadata)
	if err != nil {
		return ResolvedEntity{}, fmt.Errorf("federation: metadata %q's Immediate Superior sets for it: %w", st.subjectID, err)
	}
	leafMetadata := filterAllowedEntityTypes(st.subordinateConstraints, declared)
	resolvedMetadata, policy, err := r.resolveMetadata(st.subordinatePolicies, leafMetadata)
	if err != nil {
		return ResolvedEntity{}, err
	}
	// sup.token (ES[i], the Trust Anchor's own Entity Configuration)
	// closes the sequence — see ResolvedEntity.Tokens's own doc comment.
	return ResolvedEntity{
		entityID: st.subjectID, trustAnchor: sup.id, chain: st.chain,
		metadata: resolvedMetadata, expiresAt: st.minExpiry,
		jwks: st.subjectJWKS, trustMarks: st.leafClaims.TrustMarks, trustMarkOwners: st.leafClaims.TrustMarkOwners,
		trustMarkIssuers:      st.leafClaims.TrustMarkIssuers,
		tokens:                append(st.tokens, sup.token),
		policy:                policy,
		configurationMetadata: st.leafClaims.Metadata,
	}, nil
}

// advanceIntermediateHop handles the hop where sup — whose Subordinate
// Statement sup.aboveStmt about st.entityAt was just fetched and
// appended to st.chain/st.tokens — is an Intermediate, not (yet known
// to be) a Trust Anchor: sup.aboveStmt can't be verified until the next
// hop learns what vouches for sup.id's own keys, so it becomes the new
// st.belowStmt. Verifies the OLD st.belowStmt now, though: sup.aboveStmt
// (issued by sup.id, about st.entityAt) is exactly "the statement about
// st.entityAt" that belowStmt's own verification rule calls for.
func (r *Resolver) advanceIntermediateHop(st *chainWalkState, hop int, sup hopSuperior, now time.Time) error {
	belowClaims, err := r.verifyAgainstJWKS(st.belowStmt, sup.aboveStmt.ClaimedJWKS(), st.belowIssuer, st.belowSubject, st.belowStmt.Algorithm(), now)
	if err != nil {
		return fmt.Errorf("federation: %q's statement (issued by %q) does not match the keys vouched for it by %q: %w", st.belowSubject, st.belowIssuer, sup.id, err)
	}
	st.foldExpiry(belowClaims.ExpiresAt)
	if hop == 0 {
		// Unverified until the next iteration verifies sup.aboveStmt's
		// signature (as the new belowStmt) — safe to capture now for
		// the same reason ClaimedMetadataPolicy's own doc comment
		// gives; see ResolvedEntity.JWKS's own doc comment for why
		// hop 0 specifically.
		st.subjectJWKS = sup.aboveStmt.ClaimedJWKS()
		st.superiorMetadata = sup.aboveStmt.ClaimedMetadata()
	}
	// sup.aboveStmt's own metadata_policy is unverified until the next
	// iteration verifies its signature (as the new belowStmt) — safe to
	// read now for the reasons Statement.ClaimedMetadataPolicy's own
	// doc comment gives: it's only ever merged and applied once the
	// whole chain, this statement included, has been cryptographically
	// verified.
	policy, crit := sup.aboveStmt.ClaimedMetadataPolicy()
	st.subordinatePolicies = append(st.subordinatePolicies, subordinatePolicy{policy: policy, crit: crit})
	// sup.aboveStmt's own constraints claim is unverified for exactly
	// the same reason and until exactly the same later point as its
	// metadata_policy, immediately above — see
	// intfed.Statement.ClaimedConstraints's own doc comment.
	if constraints := sup.aboveStmt.ClaimedConstraints(); constraints != nil {
		st.subordinateConstraints = append(st.subordinateConstraints, subordinateConstraint{
			constraints: *constraints,
			appliesTo:   append([]string{}, st.chain[:len(st.chain)-1]...),
		})
	}

	st.belowStmt = sup.aboveStmt
	st.belowIssuer = sup.id
	st.belowSubject = st.entityAt
	st.entityAt = sup.id
	st.entityAtClaims = sup.claims
	return nil
}

// applySuperiorMetadata applies the Immediate Superior's own metadata
// values (the "metadata" claim of its Subordinate Statement about the
// subject) to the subject's declared metadata, as OpenID Federation 1.0
// §3.1.1 and §6.1.4.2 require before any metadata policy: each parameter
// the superior sets replaces the subject's own under the same Entity
// Type, and only for Entity Types the subject's Entity Configuration
// itself declares. subject is not modified.
func applySuperiorMetadata(subject, superior map[string]json.RawMessage) (map[string]json.RawMessage, error) {
	if len(superior) == 0 {
		return subject, nil
	}
	out := make(map[string]json.RawMessage, len(subject))
	for entityType, raw := range subject {
		out[entityType] = raw
		override, ok := superior[entityType]
		if !ok {
			continue
		}
		var params, overrides map[string]json.RawMessage
		if err := json.Unmarshal(raw, &params); err != nil {
			return nil, fmt.Errorf("the subject's %q metadata is not a JSON object: %w", entityType, err)
		}
		if err := json.Unmarshal(override, &overrides); err != nil {
			return nil, fmt.Errorf("the superior's %q metadata is not a JSON object: %w", entityType, err)
		}
		if params == nil {
			params = make(map[string]json.RawMessage, len(overrides))
		}
		for name, value := range overrides {
			params[name] = value
		}
		merged, err := json.Marshal(params)
		if err != nil {
			return nil, err
		}
		out[entityType] = merged
	}
	return out, nil
}

// subordinatePolicy is one Subordinate Statement's own metadata_policy
// and metadata_policy_crit claims, collected bottom-up (closest to the
// Trust Chain subject first) as Resolve walks upward.
type subordinatePolicy struct {
	policy MetadataPolicy
	crit   []string
}

// resolveMetadata merges policies (collected bottom-up by Resolve) in
// the top-down order OpenID Federation 1.0 §6.1.4.1 requires — starting
// from the statement issued by the most superior entity — and applies
// the result to leafMetadata (the Trust Chain subject's own declared
// metadata, from its Entity Configuration).
func resolveMetadataPolicies(policies []subordinatePolicy) (MetadataPolicy, []string, error) {
	var merged MetadataPolicy
	var crit []string
	for i := len(policies) - 1; i >= 0; i-- {
		p := policies[i]
		var err error
		merged, err = intfed.MergePolicy(merged, crit, p.policy, p.crit)
		if err != nil {
			return nil, nil, err
		}
		crit = mergeCrit(crit, p.crit)
	}
	return merged, crit, nil
}

func mergeCrit(a, b []string) []string {
	seen := make(map[string]bool, len(a))
	out := append([]string{}, a...)
	for _, s := range a {
		seen[s] = true
	}
	for _, s := range b {
		if !seen[s] {
			out = append(out, s)
			seen[s] = true
		}
	}
	return out
}

// resolveMetadata merges policies and applies the result to
// leafMetadata, returning the Resolved Metadata and the merged policy.
func (r *Resolver) resolveMetadata(policies []subordinatePolicy, leafMetadata map[string]json.RawMessage) (map[string]json.RawMessage, MetadataPolicy, error) {
	merged, crit, err := resolveMetadataPolicies(policies)
	if err != nil {
		return nil, nil, fmt.Errorf("federation: resolve metadata policy: %w", err)
	}
	resolved, err := intfed.ApplyPolicy(merged, crit, leafMetadata)
	if err != nil {
		return nil, nil, fmt.Errorf("federation: apply metadata policy: %w", err)
	}
	return resolved, merged, nil
}

// verifySelfSigned verifies stmt (expected to be entityID's own Entity
// Configuration, iss == sub == entityID) against its own claimed jwks —
// OpenID Federation 1.0 §10.2's "For ES[0], verify that its signature
// validates with a public key in ES[0]['jwks']", generalized to any
// self-signed statement encountered while walking a chain (every
// Intermediate's own Entity Configuration gets exactly the same
// self-consistency check on the way to discovering its authority_hints
// and fetch endpoint). This alone does not establish trust — it only
// proves the entity controls the keys it claims to — which is why
// Resolve always additionally cross-checks the statement that actually
// closes the chain (a Trust Anchor's pre-configured key, or a
// superior's own vouching) before relying on anything self-signed.
func (r *Resolver) verifySelfSigned(stmt intfed.Statement, entityID string, now time.Time) (intfed.Claims, error) {
	return r.verifyAgainstJWKS(stmt, stmt.ClaimedJWKS(), entityID, entityID, stmt.Algorithm(), now)
}

// verifyAgainstJWKS resolves candidate keys from jwksRaw matching
// stmt's own algorithm (and kid, if the header carries one) and tries
// Verify against each until one succeeds. That algorithm must first be
// one of r.algorithms; a key published for EdDSA then also serves an
// Ed25519 statement, and the reverse (jose.KeyServes).
func (r *Resolver) verifyAgainstJWKS(stmt intfed.Statement, jwksRaw json.RawMessage, expectedIssuer, expectedSubject string, algorithm fapi.SignatureAlgorithm, now time.Time) (intfed.Claims, error) {
	if err := checkAlgorithm(r.algorithms, algorithm); err != nil {
		return intfed.Claims{}, err
	}
	candidates, skipped, err := jose.ParseJWKSetWithSkips(jwksRaw)
	if err != nil {
		return intfed.Claims{}, fmt.Errorf("parse jwks: %w", err)
	}
	policy := intfed.VerifyPolicy{
		ExpectedIssuer: expectedIssuer, ExpectedSubject: expectedSubject,
		Algorithm: algorithm, Now: now,
		MaxLifetime: r.cfg.Limits.MaxStatementLifetime, MaxClockSkew: r.cfg.Limits.MaxClockSkew,
	}
	kid := stmt.KeyID()
	var lastErr error
	tried := false
	for _, c := range candidates {
		if !jose.KeyServes(c.Algorithm, algorithm) {
			continue
		}
		if c.KeyID != kid { // Parse guarantees kid is set
			continue
		}
		tried = true
		claims, err := stmt.Verify(c.PublicKey, policy)
		if err == nil {
			return claims, nil
		}
		lastErr = err
	}
	if !tried {
		return intfed.Claims{}, fmt.Errorf("no candidate key found for algorithm %v kid %q among %d keys%s", algorithm, kid, len(candidates), jose.SkippedKeyReason(skipped, kid))
	}
	return intfed.Claims{}, fmt.Errorf("signature verification failed against every candidate key: %w", lastErr)
}

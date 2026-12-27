package resource

import (
	"crypto/rand"
	"errors"
	"io"
	"reflect"
	"time"

	"go.idfoundry.dev/fapigo/internal/depcheck"
	"go.idfoundry.dev/fapigo/internal/dpopnonce"
	"go.idfoundry.dev/fapigo/internal/fieldpath"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/storage"
)

// AssuranceLevel gates how strict NewVerifier's validation of Config
// and Dependencies is, as server.AssuranceLevel does for server.New.
// The zero value is refused: a verifier must say which it is.
type AssuranceLevel uint8

const (
	_ AssuranceLevel = iota

	// AssuranceDevelopment permits a configuration meant for local
	// development and testing only: in-memory stores and key sources
	// that declare no capabilities (storage/memstore, keys/ephemeral).
	AssuranceDevelopment

	// AssuranceProduction rejects a configuration missing anything this
	// module considers necessary for a real deployment:
	//
	//   - Dependencies.AccessTokens must be JWTAccessTokens,
	//     OpaqueAccessTokens, or implement AccessTokenResolverAssurance.
	//     A JWTAccessTokens' IssuerKeys must implement
	//     keys.KeySourceAssurance and declare LiveFetchHardened (as
	//     keys.LocalIssuerKeys does, and keys.JWKSIssuerKeySource does
	//     when its fapihttp client is HardenedForProduction: over
	//     fapihttp.NewHTTPClient's client, with no loopback exception;
	//     keys/ephemeral never does). An OpaqueAccessTokens' Store must
	//     implement storage.StoreAssurance and declare Durable, and its
	//     Audience must be set: a resource server "MUST refuse" a token
	//     issued for another (RFC 9700 §2.3), and without Audience it
	//     can't tell. JWTAccessTokens always requires one.
	//   - Dependencies.Replay must implement storage.StoreAssurance and
	//     declare Durable and AtomicConsume: a DPoP proof used twice is
	//     only refused if the store records each use atomically and keeps
	//     it. Dependencies.Nonces is required: a nonce store, which must
	//     implement it and declare Durable (a nonce is looked up, never
	//     consumed, so it has no atomicity to declare), or the explicit
	//     NoDPoPNonces{} decline.
	//   - Dependencies.Revocation must implement storage.StoreAssurance
	//     and declare Durable, or be NoRevocationUntilExpiry with a
	//     MaxTokenLifetime of at most 15 minutes. NoRevocation is refused:
	//     a token the authorization server revoked would stay usable here
	//     for however long it was issued for (FAPI 2.0 Security Profile
	//     §5.3.4).
	//   - Dependencies.Clock must declare ClockAssurance (SystemClock
	//     does), and read within Limits.MaxClockSkew of time.Now when
	//     NewVerifier runs: a fixed or offset test clock would accept
	//     tokens and proofs long expired.
	//   - Dependencies.Random, when Nonces is a nonce store, must be
	//     crypto/rand.Reader itself: every DPoP nonce this verifier
	//     issues is only as unguessable as that reader.
	//   - Limits.MaxClockSkew must be between 10 and 60 seconds, as
	//     server.New requires (FAPI 2.0 Security Profile §5.3.2.1);
	//     MaxDPoPProofAge at most 5 minutes (RFC 9449 §11.1's "seconds or
	//     minutes"); and DPoPNonceLifetime at most 15 minutes.
	//
	// Config.Deployment is required: with DeploymentHorizontallyScaled,
	// every store checked above must also declare CrossInstanceConsistent. As with server.New, a store
	// that doesn't implement storage.StoreAssurance at all is refused
	// rather than assumed adequate, and nothing verifies a declaration:
	// a store should also run the storage package's contract tests
	// against itself.
	AssuranceProduction
)

// Deployment says whether one verifier instance, or a fleet of them,
// uses the storage tier. It's required under AssuranceProduction, where
// it decides whether every store AssuranceProduction checks must also
// declare CrossInstanceConsistent: the zero value is refused there, so a
// fleet can't forget to say so and be checked as a single instance.
// Under AssuranceDevelopment it may be left zero, and is ignored.
type Deployment uint8

const (
	_ Deployment = iota

	// DeploymentSingleInstance is one process using the storage tier:
	// stores needn't be consistent across instances.
	DeploymentSingleInstance

	// DeploymentHorizontallyScaled is more than one process sharing the
	// storage tier. Under AssuranceProduction, every store checked must
	// also declare CrossInstanceConsistent.
	DeploymentHorizontallyScaled
)

// AccessTokenResolverAssurance is implemented by an AccessTokenResolver
// of the application's own to declare, under AssuranceProduction, what
// it relies on, so NewVerifier can check it the way it checks
// JWTAccessTokens and OpaqueAccessTokens. NewVerifier refuses any other
// AccessTokenResolver under AssuranceProduction: a resolver it can't
// see into would otherwise skip the key source and store checks
// entirely. Mirrors server.AccessTokenIssuerAssurance, whose method is
// AccessTokenAssurance: the two are named apart so that one type, a
// token format of the application's own that both issues and resolves,
// can declare both.
type AccessTokenResolverAssurance interface {
	ResolverAssurance() AccessTokenAssurance
}

// AccessTokenAssurance is what a custom AccessTokenResolver relies on.
// At least one field must be set.
type AccessTokenAssurance struct {
	// IssuerKeys verifies the access tokens, if they're signed. Under
	// AssuranceProduction it must implement keys.KeySourceAssurance and
	// declare LiveFetchHardened, as JWTAccessTokens.IssuerKeys must.
	IssuerKeys keys.IssuerKeySource

	// Store looks the access tokens up, if they're kept (opaque
	// tokens). Under AssuranceProduction it must implement
	// storage.StoreAssurance and declare Durable (and
	// CrossInstanceConsistent with DeploymentHorizontallyScaled), as
	// OpaqueAccessTokens.Store must.
	Store any
}

// The clock skew AssuranceProduction allows, as server.New does: FAPI
// 2.0 Security Profile §5.3.2.1 has iat and nbf up to 10 seconds in the
// future accepted and more than 60 seconds refused, and here the skew
// also bounds how long past exp a token is still accepted.
const (
	fapiMinClockSkew = 10 * time.Second
	fapiMaxClockSkew = 60 * time.Second
)

// The DPoP windows AssuranceProduction bounds, as server.New does: RFC
// 9449 §11.1 has a proof accepted "only for a relatively brief period on
// the order of seconds or minutes", and a nonce, which RFC 9449 gives no
// number, limits how long a proof made for it stays usable.
const (
	fapiMaxDPoPProofAge      = 5 * time.Minute
	fapiMaxDPoPNonceLifetime = 15 * time.Minute
)

// validateAssurance checks the assurance level is one of the two
// defined, and applies AssuranceProduction's checks — reporting every
// dependency that falls short, joined (errors.Join), rather than only
// the first, so a deployment moving to production sees the whole list
// in one restart.
func validateAssurance(cfg Config, deps Dependencies) error {
	if cfg.Assurance != AssuranceDevelopment && cfg.Assurance != AssuranceProduction {
		return fieldpath.Errorf("resource", "%v is invalid", fieldpath.Path("Config.Assurance"))
	}
	switch cfg.Deployment {
	case DeploymentSingleInstance, DeploymentHorizontallyScaled:
	case 0:
		if cfg.Assurance == AssuranceProduction {
			return fieldpath.Errorf("resource", "%v is required under AssuranceProduction (DeploymentSingleInstance or DeploymentHorizontallyScaled)", fieldpath.Path("Config.Deployment"))
		}
	default:
		return fieldpath.Errorf("resource", "%v is invalid", fieldpath.Path("Config.Deployment"))
	}
	if cfg.Assurance != AssuranceProduction {
		return nil
	}
	scaled := cfg.Deployment == DeploymentHorizontallyScaled
	errs := checkProductionAccessTokens(deps.AccessTokens, scaled)
	errs = append(errs, productionLimitErrors(cfg.Limits)...)
	errs = append(errs, checkClock(deps.Clock, cfg.Limits.MaxClockSkew))
	errs = append(errs, checkStoreAssurance("Dependencies.Replay", deps.Replay, "TestReplayStoreContract", true, scaled))
	errs = append(errs, checkProductionNonces(deps, scaled)...)
	errs = append(errs, checkProductionRevocation(deps.Revocation, scaled))
	if deps.PairwiseSubjects != nil {
		errs = append(errs, checkKeyCustody("Dependencies.PairwiseSubjects", deps.PairwiseSubjects, scaled))
	}
	if deps.PairwiseSubjectResolver != nil {
		errs = append(errs, checkKeyCustody("Dependencies.PairwiseSubjectResolver", deps.PairwiseSubjectResolver, scaled))
	}
	return errors.Join(errs...)
}

// checkProductionNonces requires a nonce store, declaring
// StoreAssurance, with Random from crypto/rand, unless nonces were
// declined with NoDPoPNonces.
func checkProductionNonces(deps Dependencies, scaled bool) []error {
	switch {
	case deps.Nonces == nil:
		return []error{fieldpath.Errorf("resource", "%v is required under AssuranceProduction (pass a storage.NonceStore, with %v and %v, to challenge DPoP proofs for a nonce, or NoDPoPNonces{} to explicitly decline)", fieldpath.Path("Dependencies.Nonces"), fieldpath.Path("Dependencies.Random"), fieldpath.Path("Config.Limits.DPoPNonceLifetime"))}
	case dpopnonce.Declined[NoDPoPNonces](deps.Nonces):
		return nil
	}
	return []error{checkStoreAssurance("Dependencies.Nonces", deps.Nonces, "TestNonceStoreContract", false, scaled), checkRandom(deps.Random)}
}

// productionLimitErrors checks Limits against AssuranceProduction's
// bounds, reporting every one exceeded.
func productionLimitErrors(l Limits) []error {
	var errs []error
	if l.MaxClockSkew < fapiMinClockSkew || l.MaxClockSkew > fapiMaxClockSkew {
		errs = append(errs, fieldpath.Errorf("resource", "%v must be between %v and %v under AssuranceProduction (FAPI 2.0 §5.3.2.1)", fieldpath.Path("Config.Limits.MaxClockSkew"), fapiMinClockSkew, fapiMaxClockSkew))
	}
	if l.MaxDPoPProofAge > fapiMaxDPoPProofAge {
		errs = append(errs, fieldpath.Errorf("resource", "%v must be at most %v under AssuranceProduction (RFC 9449 §11.1)", fieldpath.Path("Config.Limits.MaxDPoPProofAge"), fapiMaxDPoPProofAge))
	}
	if l.DPoPNonceLifetime > fapiMaxDPoPNonceLifetime {
		errs = append(errs, fieldpath.Errorf("resource", "%v must be at most %v under AssuranceProduction", fieldpath.Path("Config.Limits.DPoPNonceLifetime"), fapiMaxDPoPNonceLifetime))
	}
	return errs
}

// checkClock requires clock to declare ClockAssurance, and its reading
// to be within skew of the system's time now.
func checkClock(clock Clock, skew time.Duration) error {
	if !depcheck.ReadsSystemTime(clock) {
		return fieldpath.Errorf("resource", "%v must be SystemClock, or declare resource.ClockAssurance, under AssuranceProduction", fieldpath.Path("Dependencies.Clock"))
	}
	if offset := depcheck.ClockOffset(clock.Now()); offset > skew {
		return fieldpath.Errorf("resource", "%v reads %v away from the system's time, more than %v (%v), under AssuranceProduction", fieldpath.Path("Dependencies.Clock"), offset.Round(time.Second), fieldpath.Path("Config.Limits.MaxClockSkew"), skew)
	}
	return nil
}

// checkProductionRevocation refuses NoRevocation, accepts
// NoRevocationUntilExpiry declaring at most 15 minutes, and otherwise
// requires the checker's store to declare Durable.
func checkProductionRevocation(revocation RevocationChecker, scaled bool) error {
	if declinedRevocation(revocation) {
		return fieldpath.Errorf("resource", "%v is NoRevocation, which AssuranceProduction refuses (FAPI 2.0 §5.3.4): check the authorization server's revocation store, or decline with NoRevocationUntilExpiry and a MaxTokenLifetime of at most %v", fieldpath.Path("Dependencies.Revocation"), maxUnrevocableTokenLifetime)
	}
	if lifetime, ok := unrevocableLifetime(revocation); ok {
		if lifetime > maxUnrevocableTokenLifetime {
			return fieldpath.Errorf("resource", "%v must be at most %v under AssuranceProduction", fieldpath.Path("Dependencies.Revocation: NoRevocationUntilExpiry.MaxTokenLifetime"), maxUnrevocableTokenLifetime)
		}
		return nil
	}
	return checkStoreAssurance("Dependencies.Revocation", revocation, "TestRevocationStoreContract", false, scaled)
}

// checkProductionAccessTokens checks what resolver relies on: the
// issuer key source and the token store it names.
func checkProductionAccessTokens(resolver AccessTokenResolver, scaled bool) []error {
	declared, err := productionAccessTokenAssurance(resolver)
	if err != nil {
		return []error{err}
	}
	var errs []error
	if opaqueWithoutAudience(resolver) {
		errs = append(errs, fieldpath.Errorf("resource", "%v is required under AssuranceProduction (RFC 9700 §2.3): set it to this resource server's identifier, or to the issuer's when it has none", fieldpath.Path("Dependencies.AccessTokens: OpaqueAccessTokens.Audience")))
	}
	if declared.IssuerKeys != nil {
		errs = append(errs, checkKeySourceAssurance(accessTokenAssuranceField(resolver, "IssuerKeys"), declared.IssuerKeys))
	}
	if declared.Store != nil {
		errs = append(errs, checkStoreAssurance(accessTokenAssuranceField(resolver, "Store"), declared.Store, "TestAccessTokenStoreContract", false, scaled))
	}
	return errs
}

// opaqueWithoutAudience reports whether resolver is an
// OpaqueAccessTokens, by value or pointer, that checks no audience.
func opaqueWithoutAudience(resolver AccessTokenResolver) bool {
	switch t := resolver.(type) {
	case OpaqueAccessTokens:
		return t.Audience == ""
	case *OpaqueAccessTokens:
		return t != nil && t.Audience == ""
	}
	return false
}

// productionAccessTokenAssurance returns what resolver relies on:
// JWTAccessTokens' issuer keys and OpaqueAccessTokens' store, by value
// or pointer, or a custom resolver's own AccessTokenResolverAssurance
// declaration. Any other resolver is refused.
func productionAccessTokenAssurance(resolver AccessTokenResolver) (AccessTokenAssurance, error) {
	switch t := resolver.(type) {
	case JWTAccessTokens:
		return AccessTokenAssurance{IssuerKeys: t.IssuerKeys}, nil
	case *JWTAccessTokens:
		if t == nil {
			return AccessTokenAssurance{}, fieldpath.Errorf("resource", "%v is a nil *JWTAccessTokens", accessTokensField)
		}
		return AccessTokenAssurance{IssuerKeys: t.IssuerKeys}, nil
	case OpaqueAccessTokens:
		return AccessTokenAssurance{Store: t.Store}, nil
	case *OpaqueAccessTokens:
		if t == nil {
			return AccessTokenAssurance{}, fieldpath.Errorf("resource", "%v is a nil *OpaqueAccessTokens", accessTokensField)
		}
		return AccessTokenAssurance{Store: t.Store}, nil
	case AccessTokenResolverAssurance:
		declared := t.ResolverAssurance()
		if declared.IssuerKeys == nil && declared.Store == nil {
			return AccessTokenAssurance{}, fieldpath.Errorf("resource", "%v' ResolverAssurance() must name its IssuerKeys or Store under AssuranceProduction", accessTokensField)
		}
		if found, ok := depcheck.FindTypedNil(declared); ok {
			return AccessTokenAssurance{}, fieldpath.Errorf("resource", "%v' %s is a nil %s", accessTokensField, found.Name, found.Type)
		}
		return declared, nil
	}
	if depcheck.RenamedMethod(resolver, "AccessTokenAssurance", reflect.TypeFor[AccessTokenAssurance]()) {
		return AccessTokenAssurance{}, fieldpath.Errorf("resource", "%v has an AccessTokenAssurance method returning resource.AccessTokenAssurance, which no longer declares it: resource.AccessTokenResolverAssurance's method has been ResolverAssurance since v0.103.0, so rename it", accessTokensField)
	}
	return AccessTokenAssurance{}, fieldpath.Errorf("resource", "%v must be JWTAccessTokens, OpaqueAccessTokens, or implement resource.AccessTokenResolverAssurance under AssuranceProduction", accessTokensField)
}

// accessTokenAssuranceField names the field of resolver,
// Dependencies.AccessTokens, that AssuranceProduction checks: field
// (IssuerKeys or Store) of JWTAccessTokens, OpaqueAccessTokens, or a
// custom resolver's ResolverAssurance().
func accessTokenAssuranceField(resolver AccessTokenResolver, field string) fieldpath.Path {
	switch resolver.(type) {
	case JWTAccessTokens, *JWTAccessTokens:
		return fieldpath.Path("Dependencies.AccessTokens: JWTAccessTokens." + field)
	case OpaqueAccessTokens, *OpaqueAccessTokens:
		return fieldpath.Path("Dependencies.AccessTokens: OpaqueAccessTokens." + field)
	}
	return fieldpath.Path("Dependencies.AccessTokens' ResolverAssurance()." + field)
}

// checkStoreAssurance requires store, the field name names, to implement
// storage.StoreAssurance and to assert Durable (always), AtomicConsume
// (when requireAtomicConsume), and CrossInstanceConsistent (when
// requireCrossInstanceConsistent — Config.Deployment is
// DeploymentHorizontallyScaled). Each refusal says what to supply, and
// names contract, package storage's test suite for the store's
// interface, where a declaration alone isn't enough to go on.
func checkStoreAssurance(name fieldpath.Path, store any, contract string, requireAtomicConsume, requireCrossInstanceConsistent bool) error {
	asserter, ok := store.(storage.StoreAssurance)
	if !ok {
		return fieldpath.Errorf("resource", "%v must implement storage.StoreAssurance under AssuranceProduction: once the store passes storagetest.%s, add a Capabilities method reporting %s (memstore's stores have none)", name, contract, requiredStoreCapabilities(requireAtomicConsume, requireCrossInstanceConsistent))
	}
	caps := asserter.Capabilities()
	if !caps.Durable {
		return fieldpath.Errorf("resource", "%v must declare Durable capability under AssuranceProduction: use a store whose state survives a restart", name)
	}
	if requireAtomicConsume && !caps.AtomicConsume {
		return fieldpath.Errorf("resource", "%v must declare AtomicConsume capability under AssuranceProduction: use a store whose single-use operations each check and retire in one atomic step, as storagetest.%s tests", name, contract)
	}
	if requireCrossInstanceConsistent && !caps.CrossInstanceConsistent {
		return fieldpath.Errorf("resource", "%v must declare CrossInstanceConsistent capability under AssuranceProduction with DeploymentHorizontallyScaled: use a store every instance shares", name)
	}
	return nil
}

// requiredStoreCapabilities lists the storage.Capabilities fields
// checkStoreAssurance requires, for its refusal of a store that declares
// none.
func requiredStoreCapabilities(atomicConsume, crossInstanceConsistent bool) string {
	switch {
	case atomicConsume && crossInstanceConsistent:
		return "Durable, AtomicConsume and CrossInstanceConsistent"
	case atomicConsume:
		return "Durable and AtomicConsume"
	case crossInstanceConsistent:
		return "Durable and CrossInstanceConsistent"
	}
	return "Durable"
}

// checkKeyCustody requires a pairwise lookup, the field name names, to implement
// keys.KeyCustodyAssurance and to declare Durable (always) and
// CrossInstanceConsistent (when requireCrossInstanceConsistent):
// every instance must map a pairwise sub back to the same end user, as
// long as the tokens carrying it are valid.
func checkKeyCustody(name fieldpath.Path, lookup any, requireCrossInstanceConsistent bool) error {
	asserter, ok := lookup.(keys.KeyCustodyAssurance)
	if !ok {
		return fieldpath.Errorf("resource", "%v must implement keys.KeyCustodyAssurance under AssuranceProduction: add a KeyCustody method reporting Durable, or pass keys.DeclareCustody to the pairwise constructor that wraps its keys (pairwise.NewReversible, say)", name)
	}
	custody := asserter.KeyCustody()
	if !custody.Durable {
		return fieldpath.Errorf("resource", "%v must declare Durable custody under AssuranceProduction: hold its keys or mappings where they survive a restart", name)
	}
	if requireCrossInstanceConsistent && !custody.CrossInstanceConsistent {
		return fieldpath.Errorf("resource", "%v must declare CrossInstanceConsistent custody under AssuranceProduction with DeploymentHorizontallyScaled: give every instance the same keys or mappings", name)
	}
	return nil
}

// checkKeySourceAssurance requires source, the field name names, to
// implement keys.KeySourceAssurance and to declare LiveFetchHardened.
func checkKeySourceAssurance(name fieldpath.Path, source any) error {
	asserter, ok := source.(keys.KeySourceAssurance)
	if !ok && depcheck.RenamedMethod(source, "Capabilities", reflect.TypeFor[keys.KeySourceCapabilities]()) {
		return fieldpath.Errorf("resource", "%v has a Capabilities method returning keys.KeySourceCapabilities, which no longer declares it: keys.KeySourceAssurance's method has been KeySourceCapabilities since v0.103.0, so rename it", name)
	}
	if !ok {
		return fieldpath.Errorf("resource", "%v must implement keys.KeySourceAssurance under AssuranceProduction: add a KeySourceCapabilities method reporting LiveFetchHardened (keys.JWKSIssuerKeySource over a hardened fetcher and keys.LocalIssuerKeys declare it)", name)
	}
	if !asserter.KeySourceCapabilities().LiveFetchHardened {
		return fieldpath.Errorf("resource", "%v must declare LiveFetchHardened capability under AssuranceProduction: fetch keys only through a fapihttp.Fetcher that is HardenedForProduction, or not at all", name)
	}
	return nil
}

// checkRandom requires random to be crypto/rand.Reader itself.
func checkRandom(random io.Reader) error {
	if random != rand.Reader {
		return fieldpath.Errorf("resource", "%v must be crypto/rand.Reader under AssuranceProduction", fieldpath.Path("Dependencies.Random"))
	}
	return nil
}

// declinedRevocation reports whether revocation is NoRevocation, by
// value or pointer.
func declinedRevocation(revocation RevocationChecker) bool {
	switch revocation.(type) {
	case NoRevocation, *NoRevocation:
		return true
	}
	return false
}

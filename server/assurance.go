package server

import (
	"crypto/rand"
	"fmt"
	"io"
	"reflect"
	"time"

	"go.idfoundry.dev/fapigo/internal/depcheck"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/storage"
)

// AssuranceLevel gates how strict New's validation of Config and
// Dependencies is.
type AssuranceLevel uint8

const (
	_ AssuranceLevel = iota

	// AssuranceDevelopment permits a configuration meant for local
	// development only — most importantly, it does not require an
	// AuditSink or a store that declares storage.StoreAssurance
	// capabilities. It also accepts a web client's loopback http redirect
	// URIs (RFC 8252 §7.3, e.g. "http://localhost:8080/callback"), which
	// AssuranceProduction refuses at the pushed authorization request. A
	// client registered as storage.ApplicationTypeNative may use loopback
	// http, and a private-use scheme, under either level.
	//
	// A server under AssuranceDevelopment is not FAPI 2.0 conformant,
	// even though its Metadata is identical to a production server's:
	// nothing in the published metadata tells a client which level is in
	// force. It accepts Limits outside the profile's fixed numbers — an
	// AuthorizationCodeLifetime over 60 seconds (Security Profile
	// §5.3.2.1 item 11), a PushedRequestLifetime of 600 seconds or more
	// (§5.3.2.2 item 12), a MaxClockSkew under 10 seconds, including 0,
	// which refuses the JWTs up to 10 seconds in the future that
	// §5.3.2.1 item 13 says to accept, or over 60 seconds, a
	// MaxRequestObjectLifetime over 60 minutes (Message Signing §5.3.1),
	// and, with CIBA, a MaxBackchannelAuthenticationRequestLifetime over
	// 60 minutes (FAPI-CIBA §5.2.2) or a
	// BackchannelAuthenticationRequestLifetime over 60 minutes. It also accepts web clients'
	// loopback http redirect URIs (§5.3.2.2 item 8), an issuer and
	// endpoints over loopback http (§5.2.1) when they were parsed with
	// fapi.AllowLoopbackHTTP, and any Dependencies.Random, and it skips
	// every other check AssuranceProduction lists below. Use it for local
	// development and tests only, never for a deployment clients rely on
	// for FAPI's guarantees.
	AssuranceDevelopment

	// AssuranceProduction rejects a configuration missing anything this
	// module considers necessary for a real deployment:
	// Dependencies.Audit, and a storage.StoreAssurance declaration for
	// every store this package's own operations actually touch: Clients,
	// Transactions, Grants, Replay, Nonces (unless it's the explicit
	// NoDPoPNonces{} decline: AssuranceProduction refuses a nil one), the
	// opaque-token store (when Dependencies.AccessTokens is
	// OpaqueAccessTokens — a JWTAccessTokens issuer has no separate
	// store to check), Revocation (unless it's the explicit NoRevocation{}
	// decline, which asserts nothing to check), and Backchannel (when
	// CIBA is configured). Every declaration must assert at least
	// Durable, and AtomicConsume for whichever of those expose a
	// Consume/Redeem/UseOnce-style operation (Transactions, Grants,
	// Replay, Backchannel — Clients and Nonces are plain lookups and the
	// opaque-token store and Revocation are plain create/lookup/mark
	// operations, none with anything to assert atomicity for). A store
	// that doesn't implement StoreAssurance at all is rejected rather
	// than assumed adequate — declaring capabilities is not optional
	// under this assurance level. Config.Deployment is required: with
	// DeploymentHorizontallyScaled, every one of those same stores must
	// additionally declare CrossInstanceConsistent. This does not verify any declaration; see
	// storage.StoreAssurance's doc comment for why a store should also
	// run this package's contract test suite (storagetest.TestGrantStoreContract
	// and friends) against itself. The same "declaring capabilities is
	// not optional" stance applies to Dependencies.ClientKeys (always)
	// and ClientEncryptionKeys (when set): both must implement
	// keys.KeySourceAssurance and declare LiveFetchHardened — see that
	// interface's own doc comment for why a plain ClientKeySource/
	// ClientEncryptionKeySource has no structural way to tell a hardened
	// implementation from a naive one apart from this declaration. The
	// same applies, when Config.AttestationBasedClientAuthentication is
	// set, to the attester trust's own source — RegisteredAttesterKeys.Keys,
	// or X5CAttesterChain's TrustAnchors or Anchors
	// (StaticAttesterTrustAnchors and StaticAttesterAnchors declare it) —
	// and Dependencies.FederationHTTP, when set, must not grant a loopback
	// exception (fapihttp's AllowsLoopback). New reports every
	// declaration that falls short at once, joined.
	// Likewise the keys this server signs with — Dependencies.Keys, and
	// JWTAccessTokens.Keys when access tokens are JWTs — must implement
	// keys.KeyCustodyAssurance and declare Durable (and
	// CrossInstanceConsistent with DeploymentHorizontallyScaled): keys/ephemeral's
	// in-memory keys, regenerated on every restart, never qualify. An
	// HSM or KMS is not required — durable keys a deployment loads from
	// its own storage qualify too — only that the declaration is made.
	// A custom AccessTokenIssuer (neither JWTAccessTokens nor
	// OpaqueAccessTokens, though it may embed one) must implement
	// AccessTokenIssuerAssurance, naming the signing keys or store these
	// checks then apply to.
	// With CIBA configured, Dependencies.BackchannelNotifier must
	// implement BackchannelNotifierAssurance and declare
	// OutboundHardened (backchannelhttp.Notifier and
	// NoBackchannelNotifications do), since it sends to client-supplied
	// notification endpoints.
	// With Config.AttestationBasedClientAuthentication set,
	// Dependencies.ClientAttestationStatus is required: a checker of the
	// attestations' status, which must implement
	// ClientAttestationStatusAssurance and pass its own check of its
	// configuration (a status-list checker's fetcher reaches URIs the
	// attestations name), or NoClientAttestationStatusCheck{} to
	// explicitly decline.
	// Config.Limits must keep to the FAPI 2.0 Security Profile's fixed
	// numbers (RecommendedLimits does): AuthorizationCodeLifetime at
	// most 60 seconds, PushedRequestLifetime under 600 seconds,
	// MaxClockSkew from 10 to 60 seconds, and MaxRequestObjectLifetime
	// at most 60 minutes — and to this module's bounds on the windows
	// those numbers leave open: MaxClientAssertionLifetime at most 5
	// minutes, MaxDPoPProofAge at most 5 minutes (RFC
	// 9449 §11.1's "seconds or minutes"), DPoPNonceLifetime at most 15
	// minutes, JARMResponseLifetime at most 10 minutes (JARM §2.1),
	// InteractionLifetime at most an hour, with Dependencies.Revocation
	// NoRevocation AccessTokenLifetime at most 15 minutes, with CIBA
	// BackchannelAuthenticationRequestLifetime at most an hour and, with
	// AttestationBasedClientAuthentication, MaxClientAttestationPoPAge
	// at most 5 minutes (a PoP JWT has no exp and is meant to be fresh
	// per request, draft-12 §10.2).
	// Dependencies.Clock must declare ClockAssurance (SystemClock does),
	// and read within Limits.MaxClockSkew of time.Now when New runs: a
	// fixed or offset test clock would stop everything from expiring.
	// Dependencies.Random must be crypto/rand.Reader itself: every
	// request_uri, authorization code, refresh token, opaque access
	// token, jti and DPoP nonce this server issues is only as
	// unguessable as that reader, and nothing about an io.Reader says
	// whether it is a CSPRNG.
	// The issuer, every Endpoints URL and every Config.MTLSEndpoints
	// alias must be https: one parsed with fapi.AllowLoopbackHTTP is
	// refused.
	// Unlike every check above, which New performs once, a web client's
	// loopback http redirect URI is refused per request, at the pushed
	// authorization request, as invalid_request — redirect URIs belong
	// to client registrations, which New never sees. A native client's
	// (storage.ApplicationTypeNative) is accepted, as FAPI 2.0 allows.
	// NewTokenRequestDPoPVerifier applies the checks above that concern
	// its own settings, and no others: see its doc comment.
	AssuranceProduction
)

// Deployment says whether one server instance, or a fleet of them, uses
// the storage tier. It's required under AssuranceProduction, where it
// decides whether every store and key custody AssuranceProduction
// checks must also declare CrossInstanceConsistent: the zero value is
// refused there, so a fleet can't forget to say so and be checked as a
// single instance. Under AssuranceDevelopment it may be left zero, and
// is ignored.
type Deployment uint8

const (
	_ Deployment = iota

	// DeploymentSingleInstance is one process using the storage tier,
	// such as a local SQLite file: stores needn't be consistent across
	// instances.
	DeploymentSingleInstance

	// DeploymentHorizontallyScaled is more than one process sharing the
	// storage tier — a load-balanced fleet. Under AssuranceProduction,
	// every store and key custody checked must also declare
	// CrossInstanceConsistent.
	DeploymentHorizontallyScaled
)

// checkStoreAssurance requires store, the field name names, to implement
// storage.StoreAssurance and to assert Durable (always), AtomicConsume
// (when requireAtomicConsume is true), and CrossInstanceConsistent (when
// requireCrossInstanceConsistent is true — Config.Deployment is
// DeploymentHorizontallyScaled). Each refusal says what to supply, and
// names contract, package storage's test suite for the store's
// interface, where a declaration alone isn't enough to go on.
func checkStoreAssurance(name string, store any, contract string, requireAtomicConsume, requireCrossInstanceConsistent bool) error {
	asserter, ok := store.(storage.StoreAssurance)
	if !ok {
		return fmt.Errorf("server: %s must implement storage.StoreAssurance under AssuranceProduction: once the store passes storagetest.%s, add a Capabilities method reporting %s (memstore's stores have none)", name, contract, requiredStoreCapabilities(requireAtomicConsume, requireCrossInstanceConsistent))
	}
	caps := asserter.Capabilities()
	if !caps.Durable {
		return fmt.Errorf("server: %s must declare Durable capability under AssuranceProduction: use a store whose state survives a restart", name)
	}
	if requireAtomicConsume && !caps.AtomicConsume {
		return fmt.Errorf("server: %s must declare AtomicConsume capability under AssuranceProduction: use a store whose single-use operations each check and retire in one atomic step, as storagetest.%s tests", name, contract)
	}
	if requireCrossInstanceConsistent && !caps.CrossInstanceConsistent {
		return fmt.Errorf("server: %s must declare CrossInstanceConsistent capability under AssuranceProduction with DeploymentHorizontallyScaled: use a store every instance shares", name)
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

// checkRandom requires random, deps' Random (Dependencies or
// TokenRequestDPoPDependencies), to be crypto/rand.Reader itself.
func checkRandom(deps string, random io.Reader) error {
	if random != rand.Reader {
		return fmt.Errorf("server: %s.Random must be crypto/rand.Reader under AssuranceProduction", deps)
	}
	return nil
}

// checkClock requires clock, deps' Clock, to declare ClockAssurance, and
// its reading to be within skew, limits' MaxClockSkew, of the system's
// time now.
func checkClock(deps, limits string, clock Clock, skew time.Duration) error {
	if !depcheck.ReadsSystemTime(clock) {
		return fmt.Errorf("server: %s.Clock must be SystemClock, or declare server.ClockAssurance, under AssuranceProduction", deps)
	}
	if offset := depcheck.ClockOffset(clock.Now()); offset > skew {
		return fmt.Errorf("server: %s.Clock reads %v away from the system's time, more than %s.MaxClockSkew (%v), under AssuranceProduction", deps, offset.Round(time.Second), limits, skew)
	}
	return nil
}

// checkKeyCustody requires manager — a keys.KeyManager, keys.Decrypter
// or pairwise deriver, the field name names — to implement
// keys.KeyCustodyAssurance and to declare Durable, and
// CrossInstanceConsistent when requireCrossInstanceConsistent.
func checkKeyCustody(name string, manager any, requireCrossInstanceConsistent bool) error {
	asserter, ok := manager.(keys.KeyCustodyAssurance)
	if !ok {
		return fmt.Errorf("server: %s must implement keys.KeyCustodyAssurance under AssuranceProduction: pass keys.DeclareCustody to the constructor that wraps your keys (keys.NewKeyManagerFromSigners, say); keys/ephemeral's never declare it", name)
	}
	custody := asserter.KeyCustody()
	if !custody.Durable {
		return fmt.Errorf("server: %s must declare Durable key custody under AssuranceProduction: hold its keys where they survive a restart (an HSM, a KMS or durable storage)", name)
	}
	if requireCrossInstanceConsistent && !custody.CrossInstanceConsistent {
		return fmt.Errorf("server: %s must declare CrossInstanceConsistent key custody under AssuranceProduction with DeploymentHorizontallyScaled: give every instance the same keys", name)
	}
	return nil
}

// checkKeySourceAssurance requires source, the field name names, to
// implement keys.KeySourceAssurance and to declare LiveFetchHardened.
func checkKeySourceAssurance(name string, source any) error {
	asserter, ok := source.(keys.KeySourceAssurance)
	if !ok && depcheck.RenamedMethod(source, "Capabilities", reflect.TypeFor[keys.KeySourceCapabilities]()) {
		return fmt.Errorf("server: %s has a Capabilities method returning keys.KeySourceCapabilities, which no longer declares it: keys.KeySourceAssurance's method has been KeySourceCapabilities since v0.103.0, so rename it", name)
	}
	if !ok {
		return fmt.Errorf("server: %s must implement keys.KeySourceAssurance under AssuranceProduction: add a KeySourceCapabilities method reporting LiveFetchHardened", name)
	}
	if !asserter.KeySourceCapabilities().LiveFetchHardened {
		return fmt.Errorf("server: %s must declare LiveFetchHardened capability under AssuranceProduction: fetch keys only through a fapihttp.Fetcher that is HardenedForProduction, or not at all", name)
	}
	return nil
}

// clientKeySourceContractHint is the part of a refused ClientKeys
// error that points at the check for a ClientKeySource of the
// application's own.
const clientKeySourceContractHint = "; check a source of your own with keystest.TestClientKeySourceContract, which tests that it keeps each client's keys to that client"

// withClientKeySourceHint adds to err, a refused client key source,
// the bundled sources that production assurance accepts, and extra.
func withClientKeySourceHint(err error, extra string) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%w (keys.StaticClientKeys and keys.NewClientJWKSSource's ClientJWKSSource over a hardened fetcher declare it)%s", err, extra)
}

// checkNotifierAssurance requires notifier to implement
// BackchannelNotifierAssurance and to declare OutboundHardened.
func checkNotifierAssurance(notifier BackchannelNotifier) error {
	asserter, ok := notifier.(BackchannelNotifierAssurance)
	if !ok {
		return fmt.Errorf("server: Dependencies.BackchannelNotifier must implement server.BackchannelNotifierAssurance under AssuranceProduction (backchannelhttp.Notifier does)")
	}
	if !asserter.BackchannelNotifierCapabilities().OutboundHardened {
		return fmt.Errorf("server: Dependencies.BackchannelNotifier must declare OutboundHardened capability under AssuranceProduction: send through a client fapihttp.NewHTTPClient built, with no loopback exception, as backchannelhttp.Notifier does")
	}
	return nil
}

// AccessTokenIssuerAssurance is implemented by an AccessTokenIssuer of
// the application's own to declare, under AssuranceProduction, what it
// relies on, so New can check it the way it checks JWTAccessTokens and
// OpaqueAccessTokens. New refuses any other AccessTokenIssuer under
// AssuranceProduction: an issuer it can't see into would otherwise skip
// the key custody and store checks entirely.
//
// A type embedding JWTAccessTokens or OpaqueAccessTokens must implement
// it too. The embedded Keys or Store describe what the embedded type's
// own IssueAccessToken relies on; a wrapper overriding IssueAccessToken
// may sign with other keys or keep tokens in another store, which only
// the wrapper can declare, so New never checks an embedded type's
// dependencies in its place. A wrapper that still relies on exactly what
// it embeds declares that in one line, returning
// AccessTokenAssurance{SigningKeys: w.Keys} (or Store: w.Store).
type AccessTokenIssuerAssurance interface {
	AccessTokenAssurance() AccessTokenAssurance
}

// AccessTokenAssurance is what a custom AccessTokenIssuer relies on. At
// least one field must be set.
type AccessTokenAssurance struct {
	// SigningKeys signs the access tokens, if they're signed. Under
	// AssuranceProduction it must implement keys.KeyCustodyAssurance and
	// declare Durable key custody (and CrossInstanceConsistent with
	// DeploymentHorizontallyScaled), as Dependencies.Keys must.
	SigningKeys keys.KeyManager

	// Store keeps the access tokens, if they're kept (opaque tokens).
	// Under AssuranceProduction it must implement storage.StoreAssurance
	// and declare Durable (and CrossInstanceConsistent with
	// DeploymentHorizontallyScaled), as OpaqueAccessTokens.Store must.
	Store any
}

// productionAccessTokenAssurance returns what issuer relies on, for the
// AssuranceProduction checks: JWTAccessTokens' signing keys and
// OpaqueAccessTokens' store, by value or pointer, or a custom issuer's
// own AccessTokenIssuerAssurance declaration. Any other issuer is
// refused, including one only embedding JWTAccessTokens or
// OpaqueAccessTokens (see AccessTokenIssuerAssurance).
func productionAccessTokenAssurance(issuer AccessTokenIssuer) (AccessTokenAssurance, error) {
	switch t := issuer.(type) {
	case JWTAccessTokens:
		return AccessTokenAssurance{SigningKeys: t.Keys}, nil
	case *JWTAccessTokens:
		if t == nil {
			return AccessTokenAssurance{}, fmt.Errorf("server: Dependencies.AccessTokens is a nil *JWTAccessTokens")
		}
		return AccessTokenAssurance{SigningKeys: t.Keys}, nil
	case OpaqueAccessTokens:
		return AccessTokenAssurance{Store: t.Store}, nil
	case *OpaqueAccessTokens:
		if t == nil {
			return AccessTokenAssurance{}, fmt.Errorf("server: Dependencies.AccessTokens is a nil *OpaqueAccessTokens")
		}
		return AccessTokenAssurance{Store: t.Store}, nil
	case AccessTokenIssuerAssurance:
		declared := t.AccessTokenAssurance()
		if declared.SigningKeys == nil && declared.Store == nil {
			return AccessTokenAssurance{}, fmt.Errorf("server: Dependencies.AccessTokens' AccessTokenAssurance() must name its SigningKeys or Store under AssuranceProduction")
		}
		return declared, nil
	}
	return AccessTokenAssurance{}, fmt.Errorf("server: Dependencies.AccessTokens must be JWTAccessTokens, OpaqueAccessTokens, or implement server.AccessTokenIssuerAssurance under AssuranceProduction")
}

// accessTokenAssuranceField names the field of issuer, Dependencies.AccessTokens,
// that AssuranceProduction checks: builtIn of JWTAccessTokens or
// OpaqueAccessTokens (Keys, Store), or declared, the method of a custom
// issuer that says what it relies on (AccessTokenAssurance().SigningKeys,
// AccessTokenSigningKeys()).
func accessTokenAssuranceField(issuer AccessTokenIssuer, builtIn, declared string) string {
	switch issuer.(type) {
	case JWTAccessTokens, *JWTAccessTokens:
		return "Dependencies.AccessTokens: JWTAccessTokens." + builtIn
	case OpaqueAccessTokens, *OpaqueAccessTokens:
		return "Dependencies.AccessTokens: OpaqueAccessTokens." + builtIn
	}
	return "Dependencies.AccessTokens' " + declared
}

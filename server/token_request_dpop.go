package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/depcheck"
	"go.idfoundry.dev/fapigo/internal/dpop"
	"go.idfoundry.dev/fapigo/internal/dpopnonce"
	"go.idfoundry.dev/fapigo/storage"
)

// TokenRequestDPoPLimits bounds a TokenRequestDPoPVerifier's DPoP proof
// checks. Each field is the Limits field of the same name, with the
// same bounds at each assurance level. None has an implicit default
// except MinRSAModulusBits, whose zero means 2048: the same fields of
// RecommendedLimits are a starting point.
type TokenRequestDPoPLimits struct {
	// MaxDPoPProofAge bounds how old a proof's iat may be, as
	// Limits.MaxDPoPProofAge. Required; at most 5 minutes under
	// AssuranceProduction (RFC 9449 §11.1).
	MaxDPoPProofAge time.Duration

	// MaxClockSkew bounds how far in the future a proof's iat may be, as
	// Limits.MaxClockSkew. Not negative; 10 to 60 seconds under
	// AssuranceProduction.
	MaxClockSkew time.Duration

	// DPoPNonceLifetime bounds how long an issued DPoP nonce is valid, as
	// Limits.DPoPNonceLifetime. Required when
	// TokenRequestDPoPDependencies.Nonces is a nonce store; at most 15
	// minutes under AssuranceProduction, set or not.
	DPoPNonceLifetime time.Duration

	// MinRSAModulusBits is the shortest RSA modulus a proof's jwk may
	// have, as Limits.MinRSAModulusBits: zero means 2048, otherwise it
	// must be from 2048 to 4096.
	MinRSAModulusBits int
}

// TokenRequestDPoPConfig configures a TokenRequestDPoPVerifier. Its
// shape follows resource.Config, and each field corresponds to a Config
// field, checked as New checks that one.
type TokenRequestDPoPConfig struct {
	// Limits corresponds to Config.Limits' DPoP fields.
	Limits TokenRequestDPoPLimits

	// TokenEndpoint is the token endpoint's URL, which a proof's htu must
	// name, as Config.Endpoints.Token. Required; a URL parsed with
	// fapi.AllowLoopbackHTTP is refused under AssuranceProduction.
	//
	// There is no mTLS alias (Config.MTLSEndpoints.Token): a request
	// routed to MTLSEndpointAlias is refused as a server_error, as by a
	// Server configuring no alias.
	TokenEndpoint fapi.URL

	// DPoPProofAlgorithms is every algorithm a proof may be signed with,
	// as Config.Algorithms.DPoPProof: empty (the default) means ES256,
	// PS256 and EdDSA, the last under both of its names (EdDSA and
	// Ed25519). ES384 and ES512 need ExtensionAlgorithms.
	// ML-DSA-65 and ML-DSA-87 are refused: this module accepts them for
	// client assertions, request objects and ID tokens only.
	DPoPProofAlgorithms AlgorithmSet

	// ExtensionAlgorithms permits DPoPProofAlgorithms to list an
	// algorithm outside FAPI 2.0 Security Profile §5.4.1, as
	// Config.ExtensionAlgorithms.
	ExtensionAlgorithms bool

	// Assurance is AssuranceDevelopment or AssuranceProduction, as
	// Config.Assurance; see NewTokenRequestDPoPVerifier for what
	// AssuranceProduction checks. Required.
	Assurance AssuranceLevel

	// Deployment is whether one instance, or a fleet, uses Replay and
	// Nonces, as Config.Deployment. Required under AssuranceProduction.
	Deployment Deployment
}

// TokenRequestDPoPDependencies are a TokenRequestDPoPVerifier's
// dependencies, each the Dependencies field of the same name, used for
// the same purpose.
type TokenRequestDPoPDependencies struct {
	// Replay records each proof's jti until the proof can no longer be
	// accepted. Required.
	Replay storage.ReplayStore

	// Nonces persists the DPoP nonces the verifier issues and checks
	// (RFC 9449 §8): nil, or NoDPoPNonces{}, declines them, and
	// AssuranceProduction refuses nil. Never share it with a resource
	// server's resource.Dependencies.Nonces.
	Nonces storage.NonceStore

	// Clock is the time proofs and nonces are checked against. Required.
	Clock Clock

	// Random is the source of the nonces the verifier issues. As
	// resource.Dependencies.Random, it is required only when Nonces is a
	// nonce store, since nothing else reads it; under
	// AssuranceProduction it must then be crypto/rand.Reader itself.
	Random io.Reader

	// Audit records an AuditEventVerifyTokenRequestDPoP for every
	// Verify, best-effort (see AuditSink). Required under
	// AssuranceProduction, as Dependencies.Audit is.
	Audit AuditSink
}

// TokenRequestDPoPVerifier verifies a token request's DPoP proof (RFC
// 9449 §4.3) for a grant without an authenticated client, at a token
// endpoint no Server serves: that of a Credential Issuer that serves
// only the OpenID4VCI 1.0 pre-authorized code grant, say, as its own
// authorization server for that grant alone, which has none of the
// clients, pushed requests, grants or signing keys New requires.
//
// Where a Server serves the token endpoint, call its
// VerifyTokenRequestDPoP instead, never a second verifier beside it:
// VerifyTokenRequestDPoP is this type's Verify, for the verifier the
// Server builds from its own Config and Dependencies and checks its
// own token requests' proofs with, so a proof is checked once, against
// one replay record.
//
// No Server.Metadata describes this endpoint, so publish
// dpop_signing_alg_values_supported (RFC 9449 §5.1) yourself, listing
// DPoPProofAlgorithms, or ES256, PS256, EdDSA and Ed25519 when that's
// empty.
//
// Construct one with NewTokenRequestDPoPVerifier. It is safe for
// concurrent use.
type TokenRequestDPoPVerifier struct {
	check         *dpopProofCheck
	tokenEndpoint fapi.URL
	// mtlsTokenEndpoint is a Server's Config.MTLSEndpoints.Token; zero for
	// NewTokenRequestDPoPVerifier's.
	mtlsTokenEndpoint fapi.URL
	audit             AuditSink
}

// NewTokenRequestDPoPVerifier validates cfg and deps and returns a
// TokenRequestDPoPVerifier.
//
// It applies the checks New applies to the Config or Dependencies field
// each field corresponds to, through New's own helpers, and nothing New
// checks of clients, grants or keys; its errors name this type's
// fields. Under AssuranceProduction, that is:
// MaxClockSkew from 10 to 60 seconds, MaxDPoPProofAge at most 5 minutes
// and DPoPNonceLifetime at most 15; an https TokenEndpoint; Replay
// declaring storage.StoreAssurance with Durable and AtomicConsume, and
// Nonces present (NoDPoPNonces{} to decline) and, when a store,
// declaring Durable, both also CrossInstanceConsistent with
// DeploymentHorizontallyScaled; Audit present; Clock declaring
// ClockAssurance and reading within MaxClockSkew of the system's time;
// and Random, with a nonce store, crypto/rand.Reader itself.
//
// It returns the first error it finds among cfg's checks, then deps',
// then the algorithm opt-ins'. Under AssuranceProduction, cfg's limits
// outside their production bounds are one error, joined, before a
// loopback TokenEndpoint, and deps' production shortfalls are one
// error, joined.
func NewTokenRequestDPoPVerifier(cfg TokenRequestDPoPConfig, deps TokenRequestDPoPDependencies) (*TokenRequestDPoPVerifier, error) {
	cfg.DPoPProofAlgorithms = slices.Clone(cfg.DPoPProofAlgorithms)
	if err := validateTokenRequestDPoPConfig(cfg); err != nil {
		return nil, err
	}
	if err := validateTokenRequestDPoPDependencies(cfg, deps); err != nil {
		return nil, err
	}
	if !cfg.ExtensionAlgorithms {
		if err := refuseConfigExtensionAlgorithms("TokenRequestDPoPConfig", cfg); err != nil {
			return nil, err
		}
	}
	if err := refuseConfigRestrictedAlgorithms("TokenRequestDPoPConfig", cfg); err != nil {
		return nil, err
	}
	return newTokenRequestDPoPVerifier(tokenRequestDPoPProofCheck(cfg, deps), cfg.TokenEndpoint, fapi.URL{}, deps.Audit), nil
}

// tokenRequestDPoPProofCheck is the dpopProofCheck cfg and deps
// configure, once NewTokenRequestDPoPVerifier has checked them.
func tokenRequestDPoPProofCheck(cfg TokenRequestDPoPConfig, deps TokenRequestDPoPDependencies) *dpopProofCheck {
	return &dpopProofCheck{
		algorithms:        dpopProofAlgorithmsOr(cfg.DPoPProofAlgorithms),
		minRSAModulusBits: rsaModulusFloor(cfg.Limits.MinRSAModulusBits),
		maxProofAge:       cfg.Limits.MaxDPoPProofAge,
		maxClockSkew:      cfg.Limits.MaxClockSkew,
		replay:            deps.Replay,
		clock:             deps.Clock,
		nonces:            newDPoPNonces(dpopnonce.Active[NoDPoPNonces](deps.Nonces), deps.Random, cfg.Limits.DPoPNonceLifetime),
		noAliasCause:      "a TokenRequestDPoPVerifier has no mTLS alias",
	}
}

// newTokenRequestDPoPVerifier is the verifier at tokenEndpoint (and its
// mTLS alias, if any), checking proofs with check:
// NewTokenRequestDPoPVerifier's, and the one New builds over a Server's
// own dpopProofCheck.
func newTokenRequestDPoPVerifier(check *dpopProofCheck, tokenEndpoint, mtlsTokenEndpoint fapi.URL, audit AuditSink) *TokenRequestDPoPVerifier {
	return &TokenRequestDPoPVerifier{check: check, tokenEndpoint: tokenEndpoint, mtlsTokenEndpoint: mtlsTokenEndpoint, audit: audit}
}

// Verify verifies req's DPoP proof (RFC 9449 §4.3): exactly one DPoP
// proof, for POST to TokenEndpoint, signed under one of
// DPoPProofAlgorithms with the key its jwk header names (an RSA key at
// least MinRSAModulusBits long), within MaxDPoPProofAge and
// MaxClockSkew, not seen before in Replay, and, when Nonces is a nonce
// store, carrying a current nonce: otherwise the error is
// ErrorUseDPoPNonce, carrying a fresh one for its DPoP-Nonce header, as
// WriteJSON sends it. A request without a proof is refused with
// invalid_request.
//
// It checks only the proof: a request that authenticates a client — one
// carrying a client_assertion or client attestation, say — is the
// caller's to refuse when the grant expected none, as is the grant
// itself. Errors are *Error, as at a Server's token endpoint. Every call
// records an AuditEventVerifyTokenRequestDPoP, with no client ID.
func (v *TokenRequestDPoPVerifier) Verify(ctx context.Context, req TokenEndpointRequest) (DPoPProofBinding, error) {
	binding, err := v.verifyClientless(ctx, req)
	if err != nil {
		v.recordAudit(ctx, AuditOutcomeFailure, string(err.Code()), auditCause(err.Error()))
		return DPoPProofBinding{}, err
	}
	v.recordAudit(ctx, AuditOutcomeSuccess, "", "")
	return binding, nil
}

func (v *TokenRequestDPoPVerifier) verifyClientless(ctx context.Context, req TokenEndpointRequest) (DPoPProofBinding, *Error) {
	proof, err := resolveDPoPProof(req.parts.get().DPoPProofs)
	if err != nil {
		return DPoPProofBinding{}, err
	}
	verified, err := v.verifyProof(ctx, proof, req.parts.get().HTTP.EndpointRoute)
	if err != nil {
		return DPoPProofBinding{}, err
	}
	nextNonce, err := v.check.nextNonce(ctx, v.check.clock.Now())
	if err != nil {
		return DPoPProofBinding{}, err
	}
	return DPoPProofBinding{Thumbprint: verified.Thumbprint.String(), NextDPoPNonce: nextNonce}, nil
}

// verifyProof verifies one token request's DPoP proof, received at
// route: every token request a Server or a TokenRequestDPoPVerifier
// checks a proof for, with or without a client, comes here.
func (v *TokenRequestDPoPVerifier) verifyProof(ctx context.Context, proof string, route EndpointRoute) (dpop.VerifiedProof, *Error) {
	if proof == "" {
		return dpop.VerifiedProof{}, newError(ErrorInvalidRequest, 400, "DPoP proof is required", nil)
	}
	return v.check.verify(ctx, proof, v.tokenEndpoint, v.mtlsTokenEndpoint, route)
}

func (v *TokenRequestDPoPVerifier) recordAudit(ctx context.Context, outcome AuditOutcome, description, cause string) {
	if v.audit == nil {
		return
	}
	_ = v.audit.Record(ctx, AuditEvent{
		Type:        AuditEventVerifyTokenRequestDPoP,
		Time:        v.check.clock.Now(),
		Outcome:     outcome,
		Description: description,
		Cause:       cause,
	})
}

func validateTokenRequestDPoPConfig(cfg TokenRequestDPoPConfig) error {
	if err := validateAssuranceLevel("TokenRequestDPoPConfig", cfg.Assurance); err != nil {
		return err
	}
	if err := validateDeployment("TokenRequestDPoPConfig", cfg.Assurance, cfg.Deployment); err != nil {
		return err
	}
	if cfg.TokenEndpoint.IsZero() {
		return fmt.Errorf("server: TokenRequestDPoPConfig.TokenEndpoint is required")
	}
	if err := checkEndpointScheme("TokenRequestDPoPConfig.TokenEndpoint", cfg.TokenEndpoint); err != nil {
		return err
	}
	l := cfg.Limits
	if err := validateDPoPProofLimits(tokenRequestDPoPLimits, l.MaxDPoPProofAge, l.MaxClockSkew, l.MinRSAModulusBits); err != nil {
		return err
	}
	if err := validateDPoPProofAlgorithms("TokenRequestDPoPConfig.DPoPProofAlgorithms", cfg.DPoPProofAlgorithms); err != nil {
		return err
	}
	if cfg.Assurance != AssuranceProduction {
		return nil
	}
	if err := errors.Join(
		productionClockSkewError(tokenRequestDPoPLimits, l.MaxClockSkew),
		productionDPoPProofAgeError(tokenRequestDPoPLimits, l.MaxDPoPProofAge),
		productionDPoPNonceLifetimeError(tokenRequestDPoPLimits, l.DPoPNonceLifetime),
	); err != nil {
		return err
	}
	return rejectLoopbackURL("TokenRequestDPoPConfig.TokenEndpoint", cfg.TokenEndpoint)
}

// tokenRequestDPoPLimits is TokenRequestDPoPConfig.Limits as an error
// names it.
const tokenRequestDPoPLimits = "TokenRequestDPoPConfig.Limits"

func validateTokenRequestDPoPDependencies(cfg TokenRequestDPoPConfig, deps TokenRequestDPoPDependencies) error {
	if found, ok := depcheck.FindTypedNil(deps); ok {
		return fmt.Errorf("server: %s is a nil %s", found.Name, found.Type)
	}
	if deps.Replay == nil {
		return fmt.Errorf("server: TokenRequestDPoPDependencies.Replay is required")
	}
	if deps.Clock == nil {
		return fmt.Errorf("server: TokenRequestDPoPDependencies.Clock is required")
	}
	if err := validateDPoPNonceLifetime(tokenRequestDPoPLimits, "TokenRequestDPoPDependencies", deps.Nonces, cfg.Limits.DPoPNonceLifetime); err != nil {
		return err
	}
	noncesActive := dpopnonce.Active[NoDPoPNonces](deps.Nonces) != nil
	if noncesActive && deps.Random == nil {
		return fmt.Errorf("server: TokenRequestDPoPDependencies.Random is required when TokenRequestDPoPDependencies.Nonces is set")
	}
	if cfg.Assurance != AssuranceProduction {
		return nil
	}
	scaled := cfg.Deployment == DeploymentHorizontallyScaled
	errs := []error{
		checkProductionReplay("TokenRequestDPoPDependencies", deps.Replay, scaled),
		checkProductionNonces("TokenRequestDPoPDependencies", tokenRequestDPoPLimits, deps.Nonces, scaled),
		checkClock("TokenRequestDPoPDependencies", tokenRequestDPoPLimits, deps.Clock, cfg.Limits.MaxClockSkew),
	}
	if deps.Audit == nil {
		errs = append(errs, productionAuditRequired("TokenRequestDPoPDependencies"))
	}
	if noncesActive {
		errs = append(errs, checkRandom("TokenRequestDPoPDependencies", deps.Random))
	}
	return errors.Join(errs...)
}

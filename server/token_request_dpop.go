package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	fapi "github.com/idfoundry/fapigo"
	"github.com/idfoundry/fapigo/internal/depcheck"
	"github.com/idfoundry/fapigo/internal/dpop"
	"github.com/idfoundry/fapigo/internal/dpopnonce"
	"github.com/idfoundry/fapigo/storage"
)

// TokenRequestDPoPConfig configures a TokenRequestDPoPVerifier. As with
// Config, nothing has an implicit default: NewTokenRequestDPoPVerifier
// refuses a missing or out-of-range value.
type TokenRequestDPoPConfig struct {
	// Assurance is AssuranceDevelopment or AssuranceProduction, as
	// Config.Assurance; see NewTokenRequestDPoPVerifier for what
	// AssuranceProduction checks. Required.
	Assurance AssuranceLevel

	// Deployment is whether one instance, or a fleet, uses Replay and
	// Nonces, as Config.Deployment. Required under AssuranceProduction.
	Deployment Deployment

	// TokenEndpoint is the token endpoint's URL, which a proof's htu must
	// name for a request received at PrimaryEndpoint (or with no route):
	// the token_endpoint metadata clients send their requests to, as
	// Config.Endpoints.Token. Required.
	TokenEndpoint fapi.URL

	// MTLSTokenEndpoint is the token endpoint's RFC 8705 §5 mTLS alias,
	// which a proof's htu must name for a request received at
	// MTLSEndpointAlias (TokenEndpointRequest.SetEndpointRoute), as
	// Config.MTLSEndpoints.Token. Optional: zero configures none, and a
	// request routed to the alias is then refused as a server_error.
	MTLSTokenEndpoint fapi.URL

	// MaxDPoPProofAge, MaxClockSkew and DPoPNonceLifetime are the
	// Limits fields of the same names, bounded the same way, with
	// AssuranceProduction's bounds in parentheses: MaxDPoPProofAge
	// positive (at most 5 minutes), MaxClockSkew not negative (from 10
	// to 60 seconds), and DPoPNonceLifetime positive when
	// TokenRequestDPoPDependencies.Nonces is a nonce store (at most 15
	// minutes, set or not). RecommendedLimits has a value for each.
	MaxDPoPProofAge   time.Duration
	MaxClockSkew      time.Duration
	DPoPNonceLifetime time.Duration
}

// TokenRequestDPoPDependencies are a TokenRequestDPoPVerifier's
// dependencies: the Dependencies fields of the same names, used for the
// same purposes.
type TokenRequestDPoPDependencies struct {
	// Replay records each proof's jti until the proof can no longer be
	// accepted. A Server and a TokenRequestDPoPVerifier given the same
	// store share one replay record, so a proof is accepted by only one
	// of them. Required.
	Replay storage.ReplayStore

	// Nonces persists the DPoP nonces the verifier issues and checks
	// (RFC 9449 §8), as Dependencies.Nonces: nil, or NoDPoPNonces{},
	// declines them, and AssuranceProduction refuses nil. Never share it
	// with a resource server's resource.Dependencies.Nonces.
	Nonces storage.NonceStore

	// Clock is the time proofs and nonces are checked against. Required.
	Clock Clock

	// Random is the source of the nonces the verifier issues: required
	// when Nonces is a nonce store, and unused otherwise. Under
	// AssuranceProduction it must be crypto/rand.Reader itself.
	Random io.Reader

	// Audit records an AuditEventVerifyTokenRequestDPoP for every
	// Verify, best-effort (see AuditSink). Required under
	// AssuranceProduction, optional otherwise.
	Audit AuditSink
}

// TokenRequestDPoPVerifier verifies a token request's DPoP proof (RFC
// 9449 §4.3) for a grant without an authenticated client, without a
// Server: for a Credential Issuer that serves only the OpenID4VCI 1.0
// pre-authorized code grant, as its own authorization server for that
// grant alone, say, which has no clients, pushed requests, grants or
// signing keys for New to check. A Server's VerifyTokenRequestDPoP, and
// the DPoP check of its own token requests, are this verifier, built
// from its Config and Dependencies.
//
// Construct one with NewTokenRequestDPoPVerifier. It is safe for
// concurrent use.
type TokenRequestDPoPVerifier struct {
	tokenEndpoint, mtlsTokenEndpoint fapi.URL
	// aliasesAdvertised is whether the deployment advertises an mTLS
	// alias for any endpoint (see endpointDPoPTarget).
	aliasesAdvertised bool

	maxProofAge, maxClockSkew time.Duration
	replay                    storage.ReplayStore
	clock                     Clock
	// nonces is nil when nonce challenges are declined.
	nonces *dpopNonces
	audit  AuditSink
}

// NewTokenRequestDPoPVerifier validates cfg and deps and returns a
// TokenRequestDPoPVerifier.
//
// Under AssuranceProduction it checks what New checks of the same
// fields, and nothing else: Replay declaring storage.StoreAssurance with
// Durable and AtomicConsume, Nonces (or NoDPoPNonces{}) present and,
// when a store, declaring Durable, both also CrossInstanceConsistent
// with DeploymentHorizontallyScaled; Audit present; Clock declaring
// ClockAssurance and reading within MaxClockSkew of the system's time;
// Random, when Nonces is a store, crypto/rand.Reader itself; the limit
// bounds TokenRequestDPoPConfig lists; and https TokenEndpoint and
// MTLSTokenEndpoint (one parsed with fapi.AllowLoopbackHTTP is
// refused). It reports every one that falls short at once, joined.
func NewTokenRequestDPoPVerifier(cfg TokenRequestDPoPConfig, deps TokenRequestDPoPDependencies) (*TokenRequestDPoPVerifier, error) {
	if err := validateTokenRequestDPoPConfig(cfg); err != nil {
		return nil, err
	}
	if err := validateTokenRequestDPoPDependencies(cfg, deps); err != nil {
		return nil, err
	}
	nonces := dpopnonce.Active[NoDPoPNonces](deps.Nonces)
	return &TokenRequestDPoPVerifier{
		tokenEndpoint:     cfg.TokenEndpoint,
		mtlsTokenEndpoint: cfg.MTLSTokenEndpoint,
		aliasesAdvertised: !cfg.MTLSTokenEndpoint.IsZero(),
		maxProofAge:       cfg.MaxDPoPProofAge,
		maxClockSkew:      cfg.MaxClockSkew,
		replay:            deps.Replay,
		clock:             deps.Clock,
		nonces:            newDPoPNonces(nonces, deps.Random, cfg.DPoPNonceLifetime),
		audit:             deps.Audit,
	}, nil
}

// newServerTokenRequestDPoPVerifier is the verifier s's token endpoint
// uses, from its already validated Config and Dependencies, sharing its
// nonces so every endpoint of s hands out one current nonce.
func newServerTokenRequestDPoPVerifier(s *Server) *TokenRequestDPoPVerifier {
	return &TokenRequestDPoPVerifier{
		tokenEndpoint:     s.cfg.Endpoints.Token,
		mtlsTokenEndpoint: s.cfg.MTLSEndpoints.Token,
		aliasesAdvertised: !s.cfg.MTLSEndpoints.IsZero(),
		maxProofAge:       s.cfg.Limits.MaxDPoPProofAge,
		maxClockSkew:      s.cfg.Limits.MaxClockSkew,
		replay:            s.deps.Replay,
		clock:             s.deps.Clock,
		nonces:            s.nonces,
		audit:             s.deps.Audit,
	}
}

// Verify verifies req's DPoP proof (RFC 9449 §4.3): exactly one DPoP
// proof, for POST to TokenEndpoint, or MTLSTokenEndpoint for a request
// received there (TokenEndpointRequest.SetEndpointRoute), signed with
// the key its jwk header names under ES256, PS256 or EdDSA (the
// dpop_signing_alg_values_supported Metadata lists), within
// MaxDPoPProofAge and MaxClockSkew, not seen before in Replay, and, when
// Nonces is set, carrying a current nonce: otherwise the error is
// ErrorUseDPoPNonce, carrying a fresh one for its DPoP-Nonce header, as
// WriteJSON sends it. A request without a proof is refused with
// invalid_request.
//
// It checks only the proof: a request that authenticates a client — one
// carrying a client_assertion or client attestation, say — is the
// caller's to refuse when the grant expected none, as is the grant
// itself. Errors are *Error, as at a Server's token endpoint. Every call
// records an AuditEventVerifyTokenRequestDPoP, with no client ID, when
// Audit is set.
func (v *TokenRequestDPoPVerifier) Verify(ctx context.Context, req TokenEndpointRequest) (DPoPProofBinding, error) {
	binding, err := v.verifyClientless(ctx, req)
	if err != nil {
		v.recordAudit(ctx, AuditOutcomeFailure, string(err.Code()))
		return DPoPProofBinding{}, err
	}
	v.recordAudit(ctx, AuditOutcomeSuccess, "")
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
	nextNonce, err := v.nextNonce(ctx, v.clock.Now())
	if err != nil {
		return DPoPProofBinding{}, err
	}
	return DPoPProofBinding{Thumbprint: verified.Thumbprint.String(), NextDPoPNonce: nextNonce}, nil
}

// verifyProof verifies one token request's DPoP proof, received at
// route: every token request this package verifies a proof for, with or
// without a client, comes here.
func (v *TokenRequestDPoPVerifier) verifyProof(ctx context.Context, proof string, route EndpointRoute) (dpop.VerifiedProof, *Error) {
	if proof == "" {
		return dpop.VerifiedProof{}, newError(ErrorInvalidRequest, 400, "DPoP proof is required", nil)
	}
	verified, err := verifyEndpointDPoP(ctx, dpop.VerifyRequest{
		Proof:        proof,
		Method:       "POST",
		Now:          v.clock.Now(),
		MaxProofAge:  v.maxProofAge,
		MaxClockSkew: v.maxClockSkew,
		Replay:       dpopReplayChecker{store: v.replay},
	}, v.tokenEndpoint, v.mtlsTokenEndpoint, v.aliasesAdvertised, route)
	if err != nil {
		return dpop.VerifiedProof{}, err
	}
	if v.nonces != nil {
		if challenge := v.nonces.check(ctx, verified.Nonce, v.clock.Now()); challenge != nil {
			return dpop.VerifiedProof{}, challenge
		}
	}
	return verified, nil
}

// nextNonce is the DPoP-Nonce the token endpoint's next DPoP proof
// should carry, or "" when nonces are declined.
func (v *TokenRequestDPoPVerifier) nextNonce(ctx context.Context, now time.Time) (string, *Error) {
	if v.nonces == nil {
		return "", nil
	}
	nextNonce, err := v.nonces.current(ctx, now)
	if err != nil {
		return "", newError(ErrorServerError, 500, "failed to issue dpop nonce", err)
	}
	return nextNonce, nil
}

func (v *TokenRequestDPoPVerifier) recordAudit(ctx context.Context, outcome AuditOutcome, description string) {
	if v.audit == nil {
		return
	}
	_ = v.audit.Record(ctx, AuditEvent{
		Type:        AuditEventVerifyTokenRequestDPoP,
		Time:        v.clock.Now(),
		Outcome:     outcome,
		Description: description,
	})
}

func validateTokenRequestDPoPConfig(cfg TokenRequestDPoPConfig) error {
	if cfg.Assurance != AssuranceDevelopment && cfg.Assurance != AssuranceProduction {
		return fmt.Errorf("server: config: assurance level is invalid")
	}
	if err := validateDeployment(Config{Assurance: cfg.Assurance, Deployment: cfg.Deployment}); err != nil {
		return err
	}
	if cfg.TokenEndpoint.IsZero() {
		return fmt.Errorf("server: config: token_endpoint is required")
	}
	if cfg.MaxDPoPProofAge <= 0 {
		return fmt.Errorf("server: config: max_dpop_proof_age must be positive")
	}
	if cfg.MaxClockSkew < 0 {
		return fmt.Errorf("server: config: max_clock_skew must not be negative")
	}
	if cfg.Assurance != AssuranceProduction {
		return nil
	}
	var errs []error
	if cfg.MaxClockSkew < fapiMinClockSkew || cfg.MaxClockSkew > fapiMaxClockSkew {
		errs = append(errs, fmt.Errorf("server: config: max_clock_skew must be between %v and %v under AssuranceProduction (FAPI 2.0 §5.3.2.1)", fapiMinClockSkew, fapiMaxClockSkew))
	}
	if cfg.MaxDPoPProofAge > fapiMaxDPoPProofAge {
		errs = append(errs, fmt.Errorf("server: config: max_dpop_proof_age must be at most %v under AssuranceProduction (RFC 9449 §11.1)", fapiMaxDPoPProofAge))
	}
	if cfg.DPoPNonceLifetime > fapiMaxDPoPNonceLifetime {
		errs = append(errs, fmt.Errorf("server: config: dpop_nonce_lifetime must be at most %v under AssuranceProduction", fapiMaxDPoPNonceLifetime))
	}
	errs = append(errs, rejectLoopbackURL("token_endpoint", cfg.TokenEndpoint), rejectLoopbackURL("mtls_token_endpoint", cfg.MTLSTokenEndpoint))
	return errors.Join(errs...)
}

func validateTokenRequestDPoPDependencies(cfg TokenRequestDPoPConfig, deps TokenRequestDPoPDependencies) error {
	if found, ok := depcheck.FindTypedNil(deps, nil); ok {
		return fmt.Errorf("server: dependencies: %s is a nil %s", found.Name, found.Type)
	}
	if deps.Replay == nil {
		return fmt.Errorf("server: dependencies: replay is required")
	}
	if deps.Clock == nil {
		return fmt.Errorf("server: dependencies: clock is required")
	}
	noncesActive := dpopnonce.Active[NoDPoPNonces](deps.Nonces) != nil
	if noncesActive && cfg.DPoPNonceLifetime <= 0 {
		return fmt.Errorf("server: config: dpop_nonce_lifetime must be positive when dependencies.nonces is set")
	}
	if noncesActive && deps.Random == nil {
		return fmt.Errorf("server: dependencies: random is required when nonces is set")
	}
	if cfg.Assurance != AssuranceProduction {
		return nil
	}
	scaled := cfg.Deployment == DeploymentHorizontallyScaled
	errs := []error{
		checkStoreAssurance("replay", deps.Replay, true, scaled),
		checkClock(deps.Clock, cfg.MaxClockSkew),
	}
	if deps.Audit == nil {
		errs = append(errs, fmt.Errorf("server: dependencies: audit is required under AssuranceProduction"))
	}
	switch {
	case deps.Nonces == nil:
		errs = append(errs, errors.New("server: dependencies: nonces is required under AssuranceProduction (pass a storage.NonceStore, with dpop_nonce_lifetime, to challenge DPoP proofs for a server nonce, or NoDPoPNonces{} to explicitly decline)"))
	case noncesActive:
		errs = append(errs, checkStoreAssurance("nonces", deps.Nonces, false, scaled), checkRandom(deps.Random))
	}
	return errors.Join(errs...)
}

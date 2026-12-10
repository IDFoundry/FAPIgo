package resource

import (
	"fmt"
	"slices"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/depcheck"
	"go.idfoundry.dev/fapigo/internal/dpopnonce"
	"go.idfoundry.dev/fapigo/internal/extalg"
	"go.idfoundry.dev/fapigo/internal/jose"
)

// Verifier is a FAPI 2.0 resource-server engine: it verifies incoming
// access tokens and their DPoP sender-constraint proofs. It is entirely
// unexported — construct one with NewVerifier.
type Verifier struct {
	cfg          Config
	deps         Dependencies
	resourceURLs []resourceURL

	// dpopAlgorithms is Config.DPoPProofAlgorithms, or
	// defaultDPoPProofAlgorithms when that's empty; dpopAlgs is the same
	// set as a DPoP challenge's algs parameter.
	dpopAlgorithms []fapi.SignatureAlgorithm
	dpopAlgs       string

	// nonces holds the DPoP nonce this Verifier currently hands out,
	// when deps.Nonces is set.
	nonces dpopnonce.Rotator
}

// AssuranceLevel returns the level checked by NewVerifier at construction.
func (v *Verifier) AssuranceLevel() AssuranceLevel {
	return v.cfg.Assurance
}

// NewVerifier validates cfg and deps and returns a Verifier.
// Construction fails unless every configuration value and dependency is
// present and valid — see Config, Limits and Dependencies for what "no
// implicit fallback" means for each field.
func NewVerifier(cfg Config, deps Dependencies) (*Verifier, error) {
	if err := validateConfig(cfg, deps); err != nil {
		return nil, err
	}
	if !cfg.ExtensionAlgorithms {
		if path, alg, found := extalg.Find(cfg); found {
			return nil, extalg.Refused("resource: config", path, alg)
		}
		if path, alg, found := extalg.Find(deps.AccessTokens); found {
			return nil, extalg.Refused("resource: dependencies", "access_tokens."+path, alg)
		}
	}
	// A resource server verifies access tokens and DPoP proofs, neither
	// of which may be ML-DSA-65.
	if path, alg, found := extalg.FindInboundOnly(cfg); found {
		return nil, extalg.InboundOnlyRefused("resource: config", path, alg)
	}
	if path, alg, found := extalg.FindInboundOnly(deps.AccessTokens); found {
		return nil, extalg.InboundOnlyRefused("resource: dependencies", "access_tokens."+path, alg)
	}
	if err := validateDependencies(deps); err != nil {
		return nil, err
	}
	if err := validateAssurance(cfg, deps); err != nil {
		return nil, err
	}
	// NoDPoPNonces declines nonces as nil does; Verify tests
	// deps.Nonces against nil.
	deps.Nonces = dpopnonce.Active[NoDPoPNonces](deps.Nonces)
	resourceURLs, err := prepareResourceURLs(cfg)
	if err != nil {
		return nil, err
	}
	cfg.ResourceURLs = append([]fapi.URL(nil), cfg.ResourceURLs...)
	cfg.DPoPProofAlgorithms = slices.Clone(cfg.DPoPProofAlgorithms)
	dpopAlgorithms := defaultDPoPProofAlgorithms
	if len(cfg.DPoPProofAlgorithms) > 0 {
		dpopAlgorithms = cfg.DPoPProofAlgorithms
	}
	return &Verifier{cfg: cfg, deps: deps, resourceURLs: resourceURLs, dpopAlgorithms: dpopAlgorithms, dpopAlgs: algsParameter(dpopAlgorithms)}, nil
}

func validateConfig(cfg Config, deps Dependencies) error {
	if cfg.Limits.MaxDPoPProofAge <= 0 {
		return fmt.Errorf("resource: config: limits.max_dpop_proof_age must be positive")
	}
	if cfg.Limits.MaxClockSkew < 0 {
		return fmt.Errorf("resource: config: limits.max_clock_skew must not be negative")
	}
	if _, err := jose.RSAModulusFloor(cfg.Limits.MinRSAModulusBits); err != nil {
		return fmt.Errorf("resource: config: limits.min_rsa_modulus_bits %w", err)
	}
	for _, a := range cfg.DPoPProofAlgorithms {
		if !a.IsValid() {
			return fmt.Errorf("resource: config: dpop_proof_algorithms contains an invalid algorithm")
		}
	}
	if dpopnonce.Active[NoDPoPNonces](deps.Nonces) != nil && cfg.Limits.DPoPNonceLifetime <= 0 {
		return fmt.Errorf("resource: config: limits.dpop_nonce_lifetime must be positive when dependencies.nonces is set")
	}
	if (deps.PairwiseSubjects != nil) != cfg.PairwisePrefix.IsSet() {
		return fmt.Errorf("resource: config: pairwise_prefix is required with dependencies.pairwise_subjects, and must be left zero without it (pairwise.NewPrefix, which accepts \"\")")
	}
	return validatePairwiseResolution(cfg, deps)
}

// validatePairwiseResolution refuses an unknown Config.PairwiseResolution,
// and PairwiseClientSubjectsOnly together with anything that maps a
// pairwise sub back: a verifier either resolves pairwise subs or doesn't.
func validatePairwiseResolution(cfg Config, deps Dependencies) error {
	switch {
	case !cfg.PairwiseResolution.IsValid():
		return fmt.Errorf("resource: config: pairwise_resolution is invalid")
	case cfg.PairwiseResolution == PairwiseClientSubjectsOnly &&
		(deps.PairwiseSubjects != nil || deps.PairwiseSubjectResolver != nil || cfg.PairwisePrefix.IsSet()):
		return fmt.Errorf("resource: config: pairwise_resolution PairwiseClientSubjectsOnly can't be combined with dependencies.pairwise_subjects, dependencies.pairwise_subject_resolver or pairwise_prefix: a resource server either maps pairwise subs back or doesn't")
	}
	return nil
}

func validateDependencies(deps Dependencies) error {
	// A typed nil (a nil *memstore.ReplayStore, say) isn't == nil, so it
	// would pass every check below and fail only on the first request.
	if found, ok := depcheck.FindTypedNil(deps, nil); ok {
		return fmt.Errorf("resource: dependencies: %s is a nil %s", found.Name, found.Type)
	}
	if deps.AccessTokens == nil {
		return fmt.Errorf("resource: dependencies: access tokens is required (pass JWTAccessTokens{...} or OpaqueAccessTokens{...})")
	}
	if err := validateBundledResolver(deps.AccessTokens); err != nil {
		return err
	}
	if deps.Replay == nil {
		return fmt.Errorf("resource: dependencies: replay is required")
	}
	if deps.Revocation == nil {
		return fmt.Errorf("resource: dependencies: revocation is required (pass NoRevocation{} to explicitly decline, or NoRevocationUntilExpiry under AssuranceProduction)")
	}
	if embedsNilUnrevocable(deps.Revocation) {
		return fmt.Errorf("resource: dependencies: revocation embeds a nil *NoRevocationUntilExpiry: embed it by value, or set the pointer")
	}
	if lifetime, ok := unrevocableLifetime(deps.Revocation); ok && lifetime <= 0 {
		return fmt.Errorf("resource: dependencies: revocation's NoRevocationUntilExpiry.MaxTokenLifetime must be positive")
	}
	if deps.Clock == nil {
		return fmt.Errorf("resource: dependencies: clock is required")
	}
	if dpopnonce.Active[NoDPoPNonces](deps.Nonces) != nil && deps.Random == nil {
		return fmt.Errorf("resource: dependencies: random is required when nonces is set")
	}
	return nil
}

// validateBundledResolver checks a JWTAccessTokens or OpaqueAccessTokens
// (or a pointer to one) the way its constructor does, so a literal
// missing a field is refused here rather than failing — or, for a nil
// key source or store, panicking — on every request. Any other
// AccessTokenResolver is the application's own to validate.
func validateBundledResolver(r AccessTokenResolver) error {
	var name string
	var err error
	switch t := r.(type) {
	case JWTAccessTokens:
		name, err = "JWTAccessTokens", t.validate()
	case *JWTAccessTokens:
		if t == nil {
			return fmt.Errorf("resource: dependencies: access_tokens is a nil *JWTAccessTokens")
		}
		name, err = "JWTAccessTokens", t.validate()
	case OpaqueAccessTokens:
		name, err = "OpaqueAccessTokens", t.validate()
	case *OpaqueAccessTokens:
		if t == nil {
			return fmt.Errorf("resource: dependencies: access_tokens is a nil *OpaqueAccessTokens")
		}
		name, err = "OpaqueAccessTokens", t.validate()
	}
	if err != nil {
		return fmt.Errorf("resource: dependencies: access_tokens (%s): %w", name, err)
	}
	return nil
}

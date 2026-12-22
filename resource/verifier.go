package resource

import (
	"slices"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/depcheck"
	"go.idfoundry.dev/fapigo/internal/dpopnonce"
	"go.idfoundry.dev/fapigo/internal/extalg"
	"go.idfoundry.dev/fapigo/internal/fieldpath"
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
			return nil, extalg.Refused("resource", "Config."+path, "Config.ExtensionAlgorithms", alg)
		}
		if path, alg, found := extalg.Find(deps.AccessTokens); found {
			return nil, extalg.Refused("resource", "Dependencies.AccessTokens: "+extalg.TypeName(deps.AccessTokens)+"."+path, "Config.ExtensionAlgorithms", alg)
		}
	}
	// A resource server verifies access tokens and DPoP proofs, neither
	// of which may be ML-DSA.
	if path, alg, found := extalg.FindRestricted(cfg); found {
		return nil, extalg.RestrictedRefused("resource", "Config."+path, alg)
	}
	if path, alg, found := extalg.FindRestricted(deps.AccessTokens); found {
		return nil, extalg.RestrictedRefused("resource", "Dependencies.AccessTokens: "+extalg.TypeName(deps.AccessTokens)+"."+path, alg)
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
		return fieldpath.Errorf("resource", "%v must be positive", fieldpath.Path("Config.Limits.MaxDPoPProofAge"))
	}
	if cfg.Limits.MaxClockSkew < 0 {
		return fieldpath.Errorf("resource", "%v must not be negative", fieldpath.Path("Config.Limits.MaxClockSkew"))
	}
	if _, err := jose.RSAModulusFloor(cfg.Limits.MinRSAModulusBits); err != nil {
		return fieldpath.Errorf("resource", "%v %w", fieldpath.Path("Config.Limits.MinRSAModulusBits"), err)
	}
	for _, a := range cfg.DPoPProofAlgorithms {
		if !a.IsValid() {
			return fieldpath.Errorf("resource", "%v contains an invalid algorithm", fieldpath.Path("Config.DPoPProofAlgorithms"))
		}
	}
	if dpopnonce.Active[NoDPoPNonces](deps.Nonces) != nil && cfg.Limits.DPoPNonceLifetime <= 0 {
		return fieldpath.Errorf("resource", "%v must be positive when %v is set", fieldpath.Path("Config.Limits.DPoPNonceLifetime"), fieldpath.Path("Dependencies.Nonces"))
	}
	if (deps.PairwiseSubjects != nil) != cfg.PairwisePrefix.IsSet() {
		return fieldpath.Errorf("resource", "%v is required with %v, and must be left zero without it (pairwise.NewPrefix, which accepts \"\")", fieldpath.Path("Config.PairwisePrefix"), fieldpath.Path("Dependencies.PairwiseSubjects"))
	}
	return validatePairwiseResolution(cfg, deps)
}

// validatePairwiseResolution refuses an unknown Config.PairwiseResolution,
// and PairwiseClientSubjectsOnly together with anything that maps a
// pairwise sub back: a verifier either resolves pairwise subs or doesn't.
func validatePairwiseResolution(cfg Config, deps Dependencies) error {
	switch {
	case !cfg.PairwiseResolution.IsValid():
		return fieldpath.Errorf("resource", "%v is invalid", fieldpath.Path("Config.PairwiseResolution"))
	case cfg.PairwiseResolution == PairwiseClientSubjectsOnly &&
		(deps.PairwiseSubjects != nil || deps.PairwiseSubjectResolver != nil || cfg.PairwisePrefix.IsSet()):
		return fieldpath.Errorf("resource", "%v PairwiseClientSubjectsOnly can't be combined with %v, %v or %v: a resource server either maps pairwise subs back or doesn't", fieldpath.Path("Config.PairwiseResolution"), fieldpath.Path("Dependencies.PairwiseSubjects"), fieldpath.Path("Dependencies.PairwiseSubjectResolver"), fieldpath.Path("Config.PairwisePrefix"))
	}
	return nil
}

// accessTokensField is Dependencies.AccessTokens as an error names it.
const accessTokensField = fieldpath.Path("Dependencies.AccessTokens")

func validateDependencies(deps Dependencies) error {
	// A typed nil (a nil *memstore.ReplayStore, say) isn't == nil, so it
	// would pass every check below and fail only on the first request.
	if found, ok := depcheck.FindTypedNil(deps); ok {
		return fieldpath.Errorf("resource", "%v is a nil %s", fieldpath.Path(found.Name), found.Type)
	}
	if deps.AccessTokens == nil {
		return fieldpath.Errorf("resource", "%v is required (pass JWTAccessTokens{...} or OpaqueAccessTokens{...})", accessTokensField)
	}
	if err := validateBundledResolver(deps.AccessTokens); err != nil {
		return err
	}
	if deps.Replay == nil {
		return fieldpath.Errorf("resource", "%v is required", fieldpath.Path("Dependencies.Replay"))
	}
	if deps.Revocation == nil {
		return fieldpath.Errorf("resource", "%v is required (pass NoRevocation{} to explicitly decline, or NoRevocationUntilExpiry under AssuranceProduction)", fieldpath.Path("Dependencies.Revocation"))
	}
	if embedsNilUnrevocable(deps.Revocation) {
		return fieldpath.Errorf("resource", "%v embeds a nil *NoRevocationUntilExpiry: embed it by value, or set the pointer", fieldpath.Path("Dependencies.Revocation"))
	}
	if lifetime, ok := unrevocableLifetime(deps.Revocation); ok && lifetime <= 0 {
		return fieldpath.Errorf("resource", "%v must be positive", fieldpath.Path("Dependencies.Revocation: NoRevocationUntilExpiry.MaxTokenLifetime"))
	}
	if deps.Clock == nil {
		return fieldpath.Errorf("resource", "%v is required", fieldpath.Path("Dependencies.Clock"))
	}
	if dpopnonce.Active[NoDPoPNonces](deps.Nonces) != nil && deps.Random == nil {
		return fieldpath.Errorf("resource", "%v is required when %v is set", fieldpath.Path("Dependencies.Random"), fieldpath.Path("Dependencies.Nonces"))
	}
	return nil
}

// validateBundledResolver checks a JWTAccessTokens or OpaqueAccessTokens
// (or a pointer to one) the way its constructor does, so a literal
// missing a field is refused here rather than failing — or, for a nil
// key source or store, panicking — on every request. Any other
// AccessTokenResolver is the application's own to validate.
func validateBundledResolver(r AccessTokenResolver) error {
	switch t := r.(type) {
	case JWTAccessTokens:
		return t.validate("resource", jwtAccessTokensDependency)
	case *JWTAccessTokens:
		if t == nil {
			return fieldpath.Errorf("resource", "%v is a nil *JWTAccessTokens", accessTokensField)
		}
		return t.validate("resource", jwtAccessTokensDependency)
	case OpaqueAccessTokens:
		return t.validate("resource", opaqueAccessTokensDependency)
	case *OpaqueAccessTokens:
		if t == nil {
			return fieldpath.Errorf("resource", "%v is a nil *OpaqueAccessTokens", accessTokensField)
		}
		return t.validate("resource", opaqueAccessTokensDependency)
	}
	return nil
}

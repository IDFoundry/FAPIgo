package fedregistration

import (
	"context"
	"fmt"
	"slices"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/federation"
	"go.idfoundry.dev/fapigo/storage"
)

// validateEntityRequirements refuses an algorithm that isn't one this
// module implements.
func validateEntityRequirements(r federation.EntityRequirements) error {
	for _, set := range []struct {
		name string
		algs []fapi.SignatureAlgorithm
	}{
		{"client_assertion", r.ClientAssertion},
		{"request_object", r.RequestObject},
		{"id_token", r.IDToken},
		{"jarm", r.JARM},
		{"user_info", r.UserInfo},
	} {
		for _, alg := range set.algs {
			if !alg.IsValid() {
				return fmt.Errorf("entity requirements: %s: invalid algorithm %v", set.name, alg)
			}
		}
	}
	return nil
}

// signingChoice is one purpose whose algorithm automatic registration
// chooses from the Relying Party's metadata: the parameters it reads,
// the OP's own algorithms for it, and what may narrow them.
type signingChoice struct {
	// single and plural name the Relying Party's parameters, for errors.
	single, plural string
	// what says what the OP does with the algorithm, for errors.
	what string

	offered   []fapi.SignatureAlgorithm // the OP's algorithms, in its order of preference
	required  []fapi.SignatureAlgorithm // EntityRequirements' set, empty when unbounded
	permitted *permittedValues          // the metadata policy on single and plural
}

// permits reports whether alg is one c may register: one of the OP's,
// within the Relying Party's requirements and the metadata policy.
func (c signingChoice) permits(alg fapi.SignatureAlgorithm) bool {
	return slices.Contains(c.offered, alg) &&
		(len(c.required) == 0 || slices.Contains(c.required, alg)) &&
		c.permitted.allows(alg.String())
}

// choose returns the algorithm c registers for a Relying Party whose
// metadata has declared, its single-valued parameter ("" when absent),
// and supported, its RP Metadata Choices 1.0 list (nil when absent):
//
//   - declared, when present, must be among supported, when that is
//     present too (§2);
//   - declared, when c permits it;
//   - otherwise the first of the OP's algorithms that supported lists
//     and c permits: a preference the OP can't honour isn't an error
//     when there is an alternative (§4);
//   - with neither parameter present, the first algorithm c permits when
//     pinAbsent is set, and none otherwise.
//
// With no algorithm left, the Relying Party isn't registered (§4): it
// is never given one it didn't list, or one c doesn't permit. An empty
// supported list lists nothing, so it is refused like one with nothing
// usable, never read as absent.
func (c signingChoice) choose(declared string, supported []string, pinAbsent bool) (fapi.SignatureAlgorithm, error) {
	if declared != "" && supported != nil && !slices.Contains(supported, declared) {
		return 0, fmt.Errorf("%s %q is not among %s", c.single, declared, c.plural)
	}
	if declared != "" {
		if alg, err := fapi.ParseSignatureAlgorithm(declared); err == nil && c.permits(alg) {
			return alg, nil
		}
	}
	if declared == "" && supported == nil {
		if !pinAbsent {
			return 0, nil
		}
		return c.pin()
	}
	for _, alg := range c.offered {
		if slices.Contains(supported, alg.String()) && c.permits(alg) {
			return alg, nil
		}
	}
	return 0, fmt.Errorf("no algorithm %s or %s names is one this OP %s, permitted by the entity's requirements and the metadata policy", c.single, c.plural, c.what)
}

// pin returns the first algorithm c permits, for a Relying Party whose
// metadata names none.
func (c signingChoice) pin() (fapi.SignatureAlgorithm, error) {
	for _, alg := range c.offered {
		if c.permits(alg) {
			return alg, nil
		}
	}
	return 0, fmt.Errorf("%s is absent, and no algorithm this OP %s is permitted by the entity's requirements and the metadata policy", c.single, c.what)
}

// requirementsFor returns the EntityRequirements id is held to: those
// AutomaticRegistrationConfig.EntityRequirements returns, or none when
// it is unset.
func (a *AutomaticClientRepository) requirementsFor(ctx context.Context, id fapi.ClientID) (federation.EntityRequirements, error) {
	if a.cfg.EntityRequirements == nil {
		return federation.EntityRequirements{}, nil
	}
	req, err := a.cfg.EntityRequirements(ctx, string(id))
	if err != nil {
		return federation.EntityRequirements{}, fmt.Errorf("entity requirements: %w", err)
	}
	if err := validateEntityRequirements(req); err != nil {
		return federation.EntityRequirements{}, err
	}
	return req, nil
}

// applySigningAlgorithms registers cfg's request object, ID token, JARM
// and UserInfo algorithms from m, each chosen by signingChoice.choose
// from the OP's algorithms for it, within req and limits, and records
// them in algs. A purpose the OP has no algorithms for is left
// unregistered, and its parameters unread, except a UserInfo algorithm
// the Relying Party declares: it asks for signed UserInfo responses,
// which an OP signing none can't give it.
func (a *AutomaticClientRepository) applySigningAlgorithms(cfg *storage.RegisteredClientConfig, algs *federation.RegisteredAlgorithms, m relyingPartyMetadata, req federation.EntityRequirements, limits choiceLimits) error {
	if m.UserInfoSignedResponseAlg != "" && len(a.cfg.UserInfoSigningAlgorithms) == 0 {
		return fmt.Errorf("userinfo_signed_response_alg %q is requested, but this OP doesn't sign UserInfo responses", m.UserInfoSignedResponseAlg)
	}
	for _, p := range []struct {
		choice    signingChoice
		declared  string
		supported []string
		// pinAbsent registers an algorithm for a Relying Party naming
		// none: the OP signs its ID tokens and authorization responses
		// whatever it names, while it sends request objects and gets
		// signed UserInfo responses only if it asks.
		pinAbsent bool
		dst       *fapi.SignatureAlgorithm
		record    *federation.AlgorithmChoice
	}{
		{
			choice: signingChoice{
				single: "request_object_signing_alg", plural: "request_object_signing_alg_values_supported",
				what:    "accepts request objects signed with",
				offered: a.cfg.RequestObjectAlgorithms, required: req.RequestObject, permitted: limits.requestObjectAlgs,
			},
			declared: m.RequestObjectSigningAlg, supported: m.RequestObjectSigningAlgValuesSupported,
			dst: &cfg.RequestObjectAlgorithm, record: &algs.RequestObject,
		},
		{
			choice: signingChoice{
				single: "id_token_signed_response_alg", plural: "id_token_signing_alg_values_supported",
				what:    "signs ID tokens with",
				offered: a.cfg.IDTokenSigningAlgorithms, required: req.IDToken, permitted: limits.idTokenAlgs,
			},
			declared: m.IDTokenSignedResponseAlg, supported: m.IDTokenSigningAlgValuesSupported,
			pinAbsent: true, dst: &cfg.IDTokenSigningAlgorithm, record: &algs.IDToken,
		},
		{
			choice: signingChoice{
				single: "authorization_signed_response_alg", plural: "authorization_signing_alg_values_supported",
				what:    "signs authorization responses with",
				offered: a.cfg.AuthorizationResponseSigningAlgorithms, required: req.JARM, permitted: limits.jarmAlgs,
			},
			declared: m.AuthorizationSignedResponseAlg, supported: m.AuthorizationSigningAlgValuesSupported,
			pinAbsent: true, dst: &cfg.AuthorizationResponseSigningAlgorithm, record: &algs.JARM,
		},
		{
			choice: signingChoice{
				single: "userinfo_signed_response_alg", plural: "userinfo_signing_alg_values_supported",
				what:    "signs UserInfo responses with",
				offered: a.cfg.UserInfoSigningAlgorithms, required: req.UserInfo, permitted: limits.userInfoAlgs,
			},
			declared: m.UserInfoSignedResponseAlg, supported: m.UserInfoSigningAlgValuesSupported,
			dst: &cfg.UserInfoSigningAlgorithm, record: &algs.UserInfo,
		},
	} {
		*p.record = federation.AlgorithmChoice{Declared: p.declared, Supported: p.supported}
		if len(p.choice.offered) == 0 {
			continue
		}
		alg, err := p.choice.choose(p.declared, p.supported, p.pinAbsent)
		if err != nil {
			return err
		}
		*p.dst = alg
		if alg != 0 {
			p.record.Registered = []fapi.SignatureAlgorithm{alg}
		}
	}
	return nil
}

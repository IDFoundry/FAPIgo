package client

import (
	"context"
	"errors"
	"fmt"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/extalg"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/internal/nofollow"
	"go.idfoundry.dev/fapigo/keys"
)

// coreNames names the two structs passed to a constructor, other than
// New, that builds a Client for its machinery alone: the transport, the
// DPoP proofs and nonces, and the limits a PublicClient sends with. Its
// methods make New's checks of what that machinery uses, once for every
// such constructor, each error naming the field its caller set.
type coreNames struct {
	config string // PublicClientConfig, say
	deps   string // PublicClientDependencies
}

// limits is the configuration's Limits as an error names it.
func (n coreNames) limits() string { return n.config + ".Limits" }

// configPath names the configuration's field behind path, a field of the
// core Config built from it (as extalg reports one): Algorithms.DPoP is
// its DPoPAlgorithm, and every other field the core takes keeps its name.
func (n coreNames) configPath(path string) string {
	if path == "Algorithms.DPoP" {
		return n.config + ".DPoPAlgorithm"
	}
	return n.config + "." + path
}

// checkChoices requires a choice about Bearer tokens, a bound on each
// request and response, and an assurance level: none has a default.
func (n coreNames) checkChoices(bearer BearerTokens, limits Limits, assurance AssuranceLevel) error {
	switch {
	case bearer != BearerTokensRefused && bearer != BearerTokensAccepted:
		return fmt.Errorf("client: %s.BearerTokens must be BearerTokensRefused or BearerTokensAccepted", n.config)
	case limits.HTTPTimeout <= 0:
		return fmt.Errorf("client: %s.HTTPTimeout must be positive", n.limits())
	case limits.MaxHTTPResponseBytes <= 0:
		return fmt.Errorf("client: %s.MaxHTTPResponseBytes must be positive", n.limits())
	case assurance != AssuranceDevelopment && assurance != AssuranceProduction:
		return fmt.Errorf("client: %s.Assurance must be AssuranceDevelopment or AssuranceProduction", n.config)
	}
	return nil
}

// checkClockSkew holds core's Limits.MaxClockSkew to New's bounds, before
// checkClock compares the clock with it.
func (n coreNames) checkClockSkew(core Config) error {
	if err := negativeClockSkewError(n.limits(), core.Limits.MaxClockSkew); err != nil {
		return err
	}
	if core.Assurance == AssuranceProduction {
		return productionClockSkewError(n.limits(), core.Limits.MaxClockSkew)
	}
	return nil
}

// checkDPoPAlgorithm refuses an extension algorithm without
// ExtensionAlgorithms, ML-DSA, which doesn't sign DPoP proofs, and an
// algorithm this build can't sign with.
func (n coreNames) checkDPoPAlgorithm(core Config) error {
	if !core.ExtensionAlgorithms {
		if path, alg, found := extalg.Find(core); found {
			return extalg.Refused("client", n.configPath(path), n.config+".ExtensionAlgorithms", alg)
		}
	}
	if path, alg, found := extalg.FindRestricted(core); found {
		return extalg.RestrictedRefused("client", n.configPath(path), alg)
	}
	if err := jose.CheckAlgorithmAvailable(core.Algorithms.DPoP); err != nil {
		return fmt.Errorf("client: %s.DPoPAlgorithm: %w", n.config, err)
	}
	return nil
}

// newCore checks deps and returns the Client that sends as core says.
// Keys is checked, and must hold a key for core's DPoP algorithm, only
// when signsDPoP: a core that presents no DPoP proof needs none.
func (n coreNames) newCore(core Config, deps Dependencies, signsDPoP bool) (*Client, error) {
	if err := n.checkDependencies(core, deps, signsDPoP); err != nil {
		return nil, err
	}
	if signsDPoP {
		if err := n.checkDPoPKey(deps.Keys, core.Algorithms.DPoP, minRSAModulusBits(core)); err != nil {
			return nil, err
		}
	}
	deps.HTTP = nofollow.Client(deps.HTTP)
	if deps.DPoPNonceCache == nil {
		deps.DPoPNonceCache = NewInMemoryDPoPNonceCache()
	}
	return &Client{cfg: core, deps: deps, challenge: &latestChallenge{}}, nil
}

// checkDependencies requires HTTP, Clock and Random, and Keys when
// signsDPoP, and holds each to AssuranceProduction's rules, reporting
// every one that breaks them.
func (n coreNames) checkDependencies(core Config, deps Dependencies, signsDPoP bool) error {
	switch {
	case signsDPoP && deps.Keys == nil:
		return fmt.Errorf("client: %s.Keys is required", n.deps)
	case deps.HTTP == nil:
		return fmt.Errorf("client: %s.HTTP is required", n.deps)
	case deps.Clock == nil:
		return fmt.Errorf("client: %s.Clock is required", n.deps)
	case deps.Random == nil:
		return fmt.Errorf("client: %s.Random is required", n.deps)
	}
	if core.Assurance != AssuranceProduction {
		return nil
	}
	errs := []error{
		checkRandom(n.deps, deps.Random),
		checkClock(n.deps, n.limits(), deps.Clock, core.Limits.MaxClockSkew),
	}
	if signsDPoP {
		errs = append(errs, checkKeyCustody(n.deps+".Keys", deps.Keys))
	}
	return errors.Join(append(errs, checkHTTPHardening(n.deps, deps.HTTP))...)
}

// checkDPoPKey resolves manager's DPoP key for alg, as New does each key
// a Client signs with, so a missing or unsuitable one fails here rather
// than at the first request.
func (n coreNames) checkDPoPKey(manager keys.KeyManager, alg fapi.SignatureAlgorithm, minRSABits int) error {
	ctx, cancel := context.WithTimeout(context.Background(), keyCheckTimeout)
	defer cancel()
	if err := checkSigningKey(ctx, manager, signingKeyCheck{keys.DPoPProofSigning, alg}, minRSABits); err != nil {
		return fmt.Errorf("client: %s.Keys has no usable %v key for %v: %w", n.deps, keys.DPoPProofSigning, alg, err)
	}
	return nil
}

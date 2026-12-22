package server

import (
	"fmt"

	"go.idfoundry.dev/fapigo/internal/extalg"
	"go.idfoundry.dev/fapigo/internal/jose"
)

// checkExtensionAlgorithms refuses, unless cfg.ExtensionAlgorithms is
// set, any signature algorithm outside FAPI 2.0 (ES384, ES512) that cfg
// names, in any field, or that a JWTAccessTokens deps.AccessTokens signs
// with. Client records can't be checked here: one naming such an
// algorithm is refused when it's used, since the algorithm can't be in
// any of the server's sets.
func checkExtensionAlgorithms(cfg Config, deps Dependencies) error {
	if cfg.ExtensionAlgorithms {
		return nil
	}
	if err := refuseConfigExtensionAlgorithms("Config", cfg); err != nil {
		return err
	}
	if path, alg, found := extalg.Find(deps.AccessTokens); found {
		return extalg.Refused("server", "Dependencies.AccessTokens: "+extalg.TypeName(deps.AccessTokens)+"."+path, "Config.ExtensionAlgorithms", alg)
	}
	return nil
}

// restrictedAlgorithmFields are the Config fields that may name an
// algorithm this module accepts for client assertions, request objects
// and ID tokens only (extalg.Restricted): the two sets a client's own
// signatures are verified against, and the set this server signs ID
// tokens from.
var restrictedAlgorithmFields = []string{"Algorithms.ClientAssertion", "Algorithms.RequestObject", "Algorithms.IDToken"}

// checkRestrictedAlgorithms refuses ML-DSA in any field of cfg but
// Algorithms.ClientAssertion, Algorithms.RequestObject and
// Algorithms.IDToken, and as the algorithm a JWTAccessTokens
// deps.AccessTokens signs with. Where cfg does accept it, it checks this
// build can sign and verify it (jose.CheckAlgorithmAvailable), so a
// build on the FIPS 140-3 Go Cryptographic Module v1.0.0, which has no
// ML-DSA, fails here rather than at the first request.
func checkRestrictedAlgorithms(cfg Config, deps Dependencies) error {
	if err := refuseConfigRestrictedAlgorithms("Config", cfg, restrictedAlgorithmFields...); err != nil {
		return err
	}
	if path, alg, found := extalg.FindRestricted(deps.AccessTokens); found {
		return extalg.RestrictedRefused("server", "Dependencies.AccessTokens: "+extalg.TypeName(deps.AccessTokens)+"."+path, alg)
	}
	for _, set := range []struct {
		field string
		algs  AlgorithmSet
	}{
		{"Config.Algorithms.ClientAssertion", cfg.Algorithms.ClientAssertion},
		{"Config.Algorithms.RequestObject", cfg.Algorithms.RequestObject},
		{"Config.Algorithms.IDToken", cfg.Algorithms.IDToken},
	} {
		for _, alg := range set.algs {
			if err := jose.CheckAlgorithmAvailable(alg); err != nil {
				return fmt.Errorf("server: %s: %w", set.field, err)
			}
		}
	}
	return nil
}

// refuseConfigExtensionAlgorithms refuses any signature algorithm
// outside FAPI 2.0 that cfg, a Config or a TokenRequestDPoPConfig (root
// names which), names in any field: New's and
// NewTokenRequestDPoPVerifier's check when ExtensionAlgorithms is off.
func refuseConfigExtensionAlgorithms(root string, cfg any) error {
	if path, alg, found := extalg.Find(cfg); found {
		return extalg.Refused("server", root+"."+path, root+".ExtensionAlgorithms", alg)
	}
	return nil
}

// refuseConfigRestrictedAlgorithms refuses ML-DSA-65 and ML-DSA-87 in
// any field of cfg, a Config or a TokenRequestDPoPConfig (root names
// which), but the allowed ones.
func refuseConfigRestrictedAlgorithms(root string, cfg any, allowed ...string) error {
	if path, alg, found := extalg.FindRestricted(cfg, allowed...); found {
		return extalg.RestrictedRefused("server", root+"."+path, alg)
	}
	return nil
}

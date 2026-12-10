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
	if path, alg, found := extalg.Find(cfg); found {
		return extalg.Refused("server: config", path, alg)
	}
	if path, alg, found := extalg.Find(deps.AccessTokens); found {
		return extalg.Refused("server: dependencies", "access_tokens."+path, alg)
	}
	return nil
}

// inboundAlgorithmFields are the Config fields that may name an
// algorithm this module accepts for client assertions and request
// objects only (extalg.InboundOnly): the two sets a client's own
// signatures are verified against.
var inboundAlgorithmFields = []string{"Algorithms.ClientAssertion", "Algorithms.RequestObject"}

// checkInboundOnlyAlgorithms refuses ML-DSA-65 in any field of cfg but
// Algorithms.ClientAssertion and Algorithms.RequestObject, and as the
// algorithm a JWTAccessTokens deps.AccessTokens signs with: this server
// verifies it, but signs nothing with it. Where cfg does accept it, it
// checks this build can verify it (jose.CheckAlgorithmAvailable), so a
// build on the FIPS 140-3 Go Cryptographic Module v1.0.0, which has no
// ML-DSA, fails here rather than at the first client assertion.
func checkInboundOnlyAlgorithms(cfg Config, deps Dependencies) error {
	if path, alg, found := extalg.FindInboundOnly(cfg, inboundAlgorithmFields...); found {
		return extalg.InboundOnlyRefused("server: config", path, alg)
	}
	if path, alg, found := extalg.FindInboundOnly(deps.AccessTokens); found {
		return extalg.InboundOnlyRefused("server: dependencies", "access_tokens."+path, alg)
	}
	for _, set := range []AlgorithmSet{cfg.Algorithms.ClientAssertion, cfg.Algorithms.RequestObject} {
		for _, alg := range set {
			if err := jose.CheckAlgorithmAvailable(alg); err != nil {
				return fmt.Errorf("server: config: %w", err)
			}
		}
	}
	return nil
}

package server

import (
	"go.idfoundry.dev/fapigo/internal/extalg"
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

package server

import (
	"encoding/json"
	"fmt"
	"strings"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/storage"
)

// responseSigning is one kind of response this server signs for a
// client under an algorithm chosen per client — an ID token, a JARM
// authorization response or a UserInfo response (see
// AlgorithmPolicy.IDToken): what the response is called, for the public
// description of a failure; the storage.RegisteredClientConfig and
// AlgorithmPolicy fields the algorithm is chosen from, read and named
// for the failure's cause; and the key purpose it's signed under.
type responseSigning struct {
	response    string
	clientField string
	clientAlg   func(storage.RegisteredClient) fapi.SignatureAlgorithm
	serverField string
	serverSet   func(AlgorithmPolicy) AlgorithmSet
	purpose     keys.SigningPurpose
}

// The three kinds of response this server signs per client.
var (
	idTokenSigning = responseSigning{
		response:    "ID token",
		clientField: "IDTokenSigningAlgorithm",
		clientAlg:   storage.RegisteredClient.IDTokenSigningAlgorithm,
		serverField: "Config.Algorithms.IDToken",
		serverSet:   func(p AlgorithmPolicy) AlgorithmSet { return p.IDToken },
		purpose:     keys.IDTokenSigning,
	}
	jarmSigning = responseSigning{
		response:    "authorization response",
		clientField: "AuthorizationResponseSigningAlgorithm",
		clientAlg:   storage.RegisteredClient.AuthorizationResponseSigningAlgorithm,
		serverField: "Config.Algorithms.JARM",
		serverSet:   func(p AlgorithmPolicy) AlgorithmSet { return p.JARM },
		purpose:     keys.JARMSigning,
	}
	userInfoSigning = responseSigning{
		response:    "UserInfo response",
		clientField: "UserInfoSigningAlgorithm",
		clientAlg:   storage.RegisteredClient.UserInfoSigningAlgorithm,
		serverField: "Config.Algorithms.UserInfo",
		serverSet:   func(p AlgorithmPolicy) AlgorithmSet { return p.UserInfo },
		purpose:     keys.UserInfoSigning,
	}
)

// signingAlgorithm chooses the algorithm kind's response is signed with
// for client — the one place that choice is made, wherever such a
// response is signed or checked for in advance (see
// AlgorithmPolicy.IDToken):
//
//  1. the algorithm the client chose, which must be in the server's
//     set;
//  2. with none chosen, the set's only entry;
//  3. with none chosen and several in the set, nothing: the client has
//     to choose.
//
// Nothing is a server_error naming the response, with a cause naming the
// client's field and the server's: the two disagree, which the request
// can't change, only whoever configures them. No other algorithm is
// ever tried in the chosen one's place.
func (s *Server) signingAlgorithm(kind responseSigning, client storage.RegisteredClient) (fapi.SignatureAlgorithm, *Error) {
	chosen, set := kind.clientAlg(client), kind.serverSet(s.cfg.Algorithms)
	if chosen != 0 {
		if !set.Contains(chosen) {
			return 0, newError(ErrorServerError, 500, fmt.Sprintf("the client's %s signing algorithm is not one this server signs with", kind.response),
				fmt.Errorf("the client's %s %v isn't in %s %v", kind.clientField, chosen, kind.serverField, set.Strings()))
		}
		return chosen, nil
	}
	if len(set) != 1 {
		return 0, newError(ErrorServerError, 500, fmt.Sprintf("the client has no %s signing algorithm, and this server signs with more than one", kind.response),
			fmt.Errorf("the client sets no %s, and %s %v doesn't hold exactly one algorithm to sign with instead", kind.clientField, kind.serverField, set.Strings()))
	}
	return set[0], nil
}

// checkPARSigningAlgorithms chooses, for a pushed authorization request
// from client with the validated parameters params, the algorithm each
// response it will lead to is signed with — the authorization response,
// under ProfileFAPISecurityWithMessageSigning, and the ID token, when its
// scope asks for one (signingAlgorithm) — so a client none can be
// chosen for is refused here, before its end user is asked anything,
// rather than once they have been. For the ID token it also checks the
// encryption pair the client registered, if any, against the server's
// sets (checkIDTokenAlgorithms). Each is checked again when it's
// signed: the client's registration may change in between.
func (s *Server) checkPARSigningAlgorithms(client storage.RegisteredClient, params map[string]json.RawMessage) *Error {
	if s.cfg.Profile == ProfileFAPISecurityWithMessageSigning {
		if _, err := s.signingAlgorithm(jarmSigning, client); err != nil {
			return err
		}
	}
	// validateAuthorizationParameters checked scope is a string, and
	// that it asks for openid only when this server issues ID tokens.
	scope, _ := optionalJSONString(params, "scope")
	if !s.cfg.OAuthOnly && containsScope(strings.Fields(scope), "openid") {
		return s.checkIDTokenAlgorithms(client)
	}
	return nil
}

// clientSigningAlgorithmProblem is, for CheckClientRegistration, the
// cause of the first failure signingAlgorithm would have for a response
// this server signs for client: an ID token, when the client may ask for
// openid; an authorization response, under
// ProfileFAPISecurityWithMessageSigning, when it uses the authorization
// code grant; a UserInfo response, when the client chose an algorithm
// for it or this server signs UserInfo responses at all (whether one is
// signed is the embedder's UserInfo handler's decision, so a client
// whose handler never signs one may be reported needlessly). nil means
// none.
func (s *Server) clientSigningAlgorithmProblem(client storage.RegisteredClient) error {
	kinds := []struct {
		kind responseSigning
		used bool
	}{
		{idTokenSigning, s.clientAllowsScope(client, "openid")},
		{jarmSigning, s.cfg.Profile == ProfileFAPISecurityWithMessageSigning && client.AllowsAuthorizationCodeGrant()},
		{userInfoSigning, client.UserInfoSigningAlgorithm() != 0 || len(s.cfg.Algorithms.UserInfo) > 0},
	}
	for _, k := range kinds {
		if !k.used {
			continue
		}
		if _, err := s.signingAlgorithm(k.kind, client); err != nil {
			return fmt.Errorf("no %s signing algorithm can be chosen for it: %w", k.kind.response, err.Unwrap())
		}
	}
	return nil
}

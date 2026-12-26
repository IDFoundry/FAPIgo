package server

import (
	"fmt"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/storage"
)

// responseEncryption is one kind of response this server encrypts for a
// client that registered for it: an ID token (OpenID Connect Core 1.0
// §2) or a UserInfo response (§5.3.2). response is what it's called,
// for errors; field the prefix shared by the
// storage.RegisteredClientConfig pair and the AlgorithmPolicy sets it
// must be in (IDTokenEncryption: IDTokenEncryptionKeyManagement and
// IDTokenEncryptionContentEncryption), for the cause of a failure;
// clientPair reads the client's pair, and keyManagement and
// contentEncryption the server's sets.
type responseEncryption struct {
	response          string
	field             string
	clientPair        func(storage.RegisteredClient) (fapi.KeyManagementAlgorithm, fapi.ContentEncryptionAlgorithm, bool)
	keyManagement     func(AlgorithmPolicy) KeyManagementAlgorithmSet
	contentEncryption func(AlgorithmPolicy) ContentEncryptionAlgorithmSet
}

// The two kinds of response this server encrypts per client.
var (
	idTokenEncryption = responseEncryption{
		response:          "ID token",
		field:             "IDTokenEncryption",
		clientPair:        storage.RegisteredClient.IDTokenEncryption,
		keyManagement:     func(p AlgorithmPolicy) KeyManagementAlgorithmSet { return p.IDTokenEncryptionKeyManagement },
		contentEncryption: func(p AlgorithmPolicy) ContentEncryptionAlgorithmSet { return p.IDTokenEncryptionContentEncryption },
	}
	userInfoEncryption = responseEncryption{
		response:          "UserInfo response",
		field:             "UserInfoEncryption",
		clientPair:        storage.RegisteredClient.UserInfoEncryption,
		keyManagement:     func(p AlgorithmPolicy) KeyManagementAlgorithmSet { return p.UserInfoEncryptionKeyManagement },
		contentEncryption: func(p AlgorithmPolicy) ContentEncryptionAlgorithmSet { return p.UserInfoEncryptionContentEncryption },
	}
)

// encryptionPairProblem is why this server can't encrypt kind's
// responses for client with the pair client registered for them: its
// key management or content encryption algorithm is outside the
// server's set (an empty set, the default, holds neither), naming the
// client's field and the server's. nil when client registered for no
// encryption of kind, or for a pair both sets hold.
//
// It compares the registration with the configuration, nothing more:
// whether Dependencies.ClientEncryptionKeys resolves a key for the
// client is found out only when a response is encrypted
// (encryptIDToken, encryptUserInfoResponse), which checks the sets
// again, as the client's registration may have changed since. Automatic
// registration has already required a federated Relying Party's key.
func (s *Server) encryptionPairProblem(kind responseEncryption, client storage.RegisteredClient) error {
	keyManagement, contentEncryption, encrypted := kind.clientPair(client)
	if !encrypted {
		return nil
	}
	if set := kind.keyManagement(s.cfg.Algorithms); !set.Contains(keyManagement) {
		return fmt.Errorf("the client's %sKeyManagement %v isn't in Config.Algorithms.%sKeyManagement %v", kind.field, keyManagement, kind.field, set.Strings())
	}
	if set := kind.contentEncryption(s.cfg.Algorithms); !set.Contains(contentEncryption) {
		return fmt.Errorf("the client's %sContentEncryption %v isn't in Config.Algorithms.%sContentEncryption %v", kind.field, contentEncryption, kind.field, set.Strings())
	}
	return nil
}

// checkIDTokenAlgorithms refuses, with server_error, a request from
// client that leads to an ID token — a pushed authorization request
// asking for openid, or any CIBA request — when no ID token could be
// issued to it: no signing algorithm can be chosen for it
// (signingAlgorithm), or it registered for encrypted ID tokens with a
// pair this server doesn't encrypt with (encryptionPairProblem). It
// runs before the end user is asked anything, so the request fails
// before an authorization code or auth_req_id exists to be spent on it.
// Both are checked again when the ID token is issued, as the client's
// registration may change in between, and only then is the client's
// encryption key resolved.
func (s *Server) checkIDTokenAlgorithms(client storage.RegisteredClient) *Error {
	if _, err := s.signingAlgorithm(idTokenSigning, client); err != nil {
		return err
	}
	if err := s.encryptionPairProblem(idTokenEncryption, client); err != nil {
		return newError(ErrorServerError, 500, "the client's ID token encryption algorithms are not ones this server encrypts with", err)
	}
	return nil
}

// clientEncryptionPairProblem is, for CheckClientRegistration, the
// first encryption pair client registered that this server can't
// encrypt with (encryptionPairProblem): its ID token pair, when the
// client may ask for openid, then its UserInfo pair (encrypted whenever
// the embedder's UserInfo handler signs one with SignUserInfoResponse).
// nil means none.
func (s *Server) clientEncryptionPairProblem(client storage.RegisteredClient) error {
	kinds := []struct {
		kind responseEncryption
		used bool
	}{
		{idTokenEncryption, s.clientAllowsScope(client, "openid")},
		{userInfoEncryption, true},
	}
	for _, k := range kinds {
		if !k.used {
			continue
		}
		if err := s.encryptionPairProblem(k.kind, client); err != nil {
			return fmt.Errorf("its %ss can't be encrypted as it registered: %w", k.kind.response, err)
		}
	}
	return nil
}

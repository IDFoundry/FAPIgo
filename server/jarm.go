package server

import (
	"context"
	"encoding/json"
	"fmt"

	"go.idfoundry.dev/fapigo/internal/jarm"
	"go.idfoundry.dev/fapigo/storage"
)

// jarmSigningFailed is the error_description when a response can't be
// signed.
const jarmSigningFailed = "failed to sign authorization response"

// signJARMResponse signs an authorization response for client carrying
// params as top-level claims, under the algorithm chosen for it
// (signingAlgorithm) — chosen afresh here, whatever was chosen when the
// request was pushed, as the client's registration may have changed
// since. None to choose is the server_error signingAlgorithm returns. A
// key or signer failure is an error too, never a retry under another
// algorithm. It returns the key the response was signed with.
func (s *Server) signJARMResponse(ctx context.Context, client storage.RegisteredClient, params map[string]string) (string, signedKey, *Error) {
	alg, algErr := s.signingAlgorithm(jarmSigning, client)
	if algErr != nil {
		return "", signedKey{}, algErr
	}
	signer, kid, err := s.newSigner(ctx, jarmSigning.purpose, alg)
	if err != nil {
		return "", signedKey{}, newError(ErrorServerError, 500, jarmSigningFailed, err)
	}

	jsonParams := make(map[string]json.RawMessage, len(params))
	for k, v := range params {
		if v == "" {
			continue
		}
		encoded, err := json.Marshal(v)
		if err != nil {
			return "", signedKey{}, newError(ErrorServerError, 500, jarmSigningFailed, fmt.Errorf("marshal %q: %w", k, err))
		}
		jsonParams[k] = encoded
	}

	signed, err := jarm.Create(jarm.CreateParams{
		Signer:     signer,
		Algorithm:  alg,
		KeyID:      kid,
		Issuer:     s.cfg.Issuer.String(),
		Audience:   client.ID().String(),
		Now:        s.deps.Clock.Now(),
		Lifetime:   s.cfg.Limits.JARMResponseLifetime,
		Parameters: jsonParams,
	})
	if err != nil {
		return "", signedKey{}, newError(ErrorServerError, 500, jarmSigningFailed, err)
	}
	return signed, signedKey{algorithm: alg, keyID: kid}, nil
}

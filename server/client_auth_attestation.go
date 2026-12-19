package server

import (
	"context"
	"errors"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/clientassertion"
	"go.idfoundry.dev/fapigo/internal/clientattestation"
	"go.idfoundry.dev/fapigo/storage"
)

// resolveAttestationHeaders reduces attestations/pops — a request's own
// ClientAttestations/ClientAttestationPoPs fields — down to the single
// pair of values this package's attestation verification expects, per
// draft-ietf-oauth-attestation-based-client-auth-12 §7.1 rule 1 and §7.2
// rule 1 ("There is precisely one OAuth-Client-Attestation HTTP request
// header field", and one OAuth-Client-Attestation-PoP). Mirrors
// resolveDPoPProof's own "reject more than one, regardless of whether
// any individual value would otherwise have verified" stance. Returns
// ("", "", nil) when neither header was sent at all — a caller uses that
// to fall through to another client authentication mechanism, the same
// way an absent client_assertion does.
func resolveAttestationHeaders(attestations, pops []string) (attestation, pop string, err *Error) {
	if len(attestations) == 0 && len(pops) == 0 {
		return "", "", nil
	}
	if len(attestations) != 1 {
		return "", "", newError(ErrorInvalidClient, 401, "exactly one OAuth-Client-Attestation header is required", nil)
	}
	if len(pops) != 1 {
		return "", "", newError(ErrorInvalidClient, 401, "exactly one OAuth-Client-Attestation-PoP header is required", nil)
	}
	return attestations[0], pops[0], nil
}

// authenticateClientViaAttestation verifies attestation/pop (OAuth 2.0
// Attestation-Based Client Authentication, draft-12, also accepting
// draft-07's shape) and resolves the registered client the Client
// Attestation's sub claim names. formClientID is the request's own
// client_id parameter, if any: it must name that same client (§7.1 rule
// 7, §7.5), as a client_assertion's must. Once the attestation and its
// PoP have verified, checkAttestationStillValid asks whether the
// attester has withdrawn either since.
func (s *Server) authenticateClientViaAttestation(ctx context.Context, formClientID, attestation, pop string) (storage.RegisteredClient, clientassertion.VerifiedAssertion, *Error) {
	if !s.cfg.AttestationBasedClientAuthentication {
		return storage.RegisteredClient{}, clientassertion.VerifiedAssertion{},
			newError(ErrorInvalidClient, 401, "attestation-based client authentication is not enabled", nil)
	}

	parsedAttestation, err := clientattestation.Parse(attestation)
	if err != nil {
		return storage.RegisteredClient{}, clientassertion.VerifiedAssertion{},
			newError(ErrorInvalidClient, 401, "malformed client attestation", err)
	}
	parsedPoP, err := clientattestation.ParsePoP(pop)
	if err != nil {
		return storage.RegisteredClient{}, clientassertion.VerifiedAssertion{},
			newError(ErrorInvalidClient, 401, "malformed client attestation pop", err)
	}
	if formClientID != "" && formClientID != parsedAttestation.ClaimedSubject() {
		return storage.RegisteredClient{}, clientassertion.VerifiedAssertion{},
			newError(ErrorInvalidClient, 401, "client_id does not match the client attestation's subject", nil)
	}

	client, err := s.deps.Clients.ResolveClient(ctx, fapi.ClientID(parsedAttestation.ClaimedSubject()))
	if err != nil {
		return storage.RegisteredClient{}, clientassertion.VerifiedAssertion{}, unresolvedClientError(ctx, err)
	}
	if !client.AllowsClientAuthMethod(storage.ClientAuthMethodAttestation) {
		return storage.RegisteredClient{}, clientassertion.VerifiedAssertion{},
			newError(ErrorInvalidClient, 401, "client is not registered for attestation-based client authentication", nil)
	}

	verifiedAttestation, signer, attErr := s.verifyClientAttestation(ctx, client, parsedAttestation)
	if attErr != nil {
		return storage.RegisteredClient{}, clientassertion.VerifiedAssertion{}, attErr
	}

	if !s.cfg.Algorithms.ClientAttestationPoP.Contains(parsedPoP.Algorithm()) {
		return storage.RegisteredClient{}, clientassertion.VerifiedAssertion{},
			newError(ErrorInvalidClient, 401, "client attestation pop algorithm is not permitted", nil)
	}

	verifiedPoP, err := parsedPoP.Verify(ctx, verifiedAttestation.ConfirmationJWK, clientattestation.PoPVerifyPolicy{
		ClientID:          client.ID().String(),
		RequireIssuer:     s.cfg.RequireClientAttestationIssuers,
		ExpectedAudience:  s.cfg.Issuer.String(),
		Now:               s.deps.Clock.Now(),
		MaxAge:            s.cfg.Limits.MaxClientAttestationPoPAge,
		MaxClockSkew:      s.cfg.Limits.MaxClockSkew,
		MinRSAModulusBits: s.minRSAModulusBits(),
		Replay:            s.clientAttestationPoPReplayChecker(client.ID()),
	})
	if err != nil {
		return storage.RegisteredClient{}, clientassertion.VerifiedAssertion{},
			storeFailure(ctx, err, "failed to check client attestation pop replay", newError(ErrorInvalidClient, 401, "client attestation pop verification failed", err))
	}
	instanceKey := verifiedPoP.InstanceKey.String()
	if stillErr := s.checkAttestationStillValid(ctx, client, verifiedAttestation, signer, instanceKey); stillErr != nil {
		return storage.RegisteredClient{}, clientassertion.VerifiedAssertion{}, stillErr
	}

	return client, clientassertion.VerifiedAssertion{
		ClientID:    verifiedPoP.ClientID,
		ExpiresAt:   verifiedAttestation.ExpiresAt,
		InstanceKey: instanceKey,
		Algorithm:   parsedPoP.Algorithm(),
	}, nil
}

// verifyClientAttestation verifies a client's Client Attestation with
// the key Dependencies.AttesterTrust establishes for the client's
// registered attester. An attestation whose signature verifies but that
// has expired is ErrorUseFreshAttestation (draft-12 §7.4: it "MUST be
// used when the Client Attestation JWT is deemed to be not fresh
// enough"); every other failure is invalid_client. It also returns
// what established the attester's key, for checkAttestationStillValid.
func (s *Server) verifyClientAttestation(ctx context.Context, client storage.RegisteredClient, attestation clientattestation.Attestation) (clientattestation.VerifiedAttestation, attesterSigner, *Error) {
	if !s.cfg.Algorithms.ClientAttestation.Contains(client.ClientAttestationAlgorithm()) {
		return clientattestation.VerifiedAttestation{}, attesterSigner{}, newError(ErrorInvalidClient, 401, "client attestation algorithm is not permitted", nil)
	}
	signer, err := s.deps.AttesterTrust.attesterKey(ctx, s, client, attestation)
	if err != nil {
		return clientattestation.VerifiedAttestation{}, attesterSigner{}, newError(ErrorInvalidClient, 401, "no matching attester key", err)
	}
	verified, err := attestation.Verify(signer.key, clientattestation.VerifyPolicy{
		RequireIssuer:   s.cfg.RequireClientAttestationIssuers,
		RequireIssuedAt: s.cfg.RequireClientAttestationIssuedAt,
		ExpectedIssuer:  client.ExpectedAttesterIssuer(),
		ExpectedSubject: client.ID().String(),
		Algorithm:       client.ClientAttestationAlgorithm(),
		Now:             s.deps.Clock.Now(),
		MaxLifetime:     s.cfg.Limits.MaxClientAttestationLifetime,
		MaxClockSkew:    s.cfg.Limits.MaxClockSkew,
	})
	switch {
	case errors.Is(err, clientattestation.ErrExpired):
		return clientattestation.VerifiedAttestation{}, attesterSigner{}, newError(ErrorUseFreshAttestation, 400, "client attestation has expired", err)
	case errors.Is(err, clientattestation.ErrMalformedClaims):
		// A required claim missing (iat, under
		// RequireClientAttestationIssuedAt) is described as Parse's are.
		return clientattestation.VerifiedAttestation{}, attesterSigner{}, newError(ErrorInvalidClient, 401, "malformed client attestation", err)
	case err != nil:
		return clientattestation.VerifiedAttestation{}, attesterSigner{}, newError(ErrorInvalidClient, 401, "client attestation verification failed", err)
	}
	return verified, signer, nil
}

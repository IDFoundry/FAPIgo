package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/claimnames"
	"go.idfoundry.dev/fapigo/internal/jose"
	"go.idfoundry.dev/fapigo/internal/jwe"
	"go.idfoundry.dev/fapigo/internal/strictjson"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/pairwise"
	"go.idfoundry.dev/fapigo/storage"
)

// SignUserInfoResponse signs claims as a JWS (OIDC Core §5.3.2) for the
// client clientID, and — if that client registered for encrypted
// UserInfo responses — wraps it in a JWE, for an embedder's own UserInfo
// HTTP handler to serve directly.
// This package never implements a UserInfo endpoint itself (see
// identity_claims.go); this method only gives that handler a ready-made
// signed (and optionally encrypted) artifact, the same way issueIDToken
// already does for the token endpoint.
//
// clientID is the client the access token was issued to
// (resource.AuthorizationContext.ClientID). The server looks it up
// itself, as its endpoints do, so a client registered automatically
// through OpenID Federation (Config.AutomaticRegistration), which
// Dependencies.Clients doesn't hold, is found too. A client it doesn't
// know is ErrorInvalidClient, 401: the token is for a client no longer
// registered, which a UserInfo endpoint answers with invalid_token. A
// lookup that couldn't be made, one that timed out included, is
// ErrorServerError.
//
// It always adds "iss" (Config.Issuer) and "aud" (clientID) to the
// signed payload itself, on top of whatever claims is passed in — OIDC
// Core §5.3.2: "If signed, the UserInfo Response MUST contain the
// Claims iss (issuer) and aud (audience) as members. The iss value
// MUST be the OP's Issuer Identifier URL. The aud value MUST be or
// include the RP's Client ID value." Requiring every embedder's own
// UserInfo handler to remember to set these itself is exactly the kind
// of caller mistake this package avoids everywhere else it issues a
// signed artifact (IssueIDToken/IssueAccessToken own their own
// standard claims the same way) — and, unlike those two, is not merely
// hypothetical: cmd/conformance-as's own UserInfo handler omitted them
// until this method started setting them itself.
//
// It signs with the algorithm chosen for client from
// Config.Algorithms.UserInfo — the one its
// storage.RegisteredClientConfig.UserInfoSigningAlgorithm names, or,
// when it names none, the set's only entry (see
// AlgorithmPolicy.IDToken) — and fails with ErrorServerError when the
// set is empty, since calling this without configuring a UserInfo
// signing algorithm is a caller mistake, not a silent fall-through to
// plain JSON (the embedder specifically opted into calling it), or when
// no algorithm can be chosen for client from it: never with another
// algorithm in its place. It also fails if claims uses a name reserved
// for a signed UserInfo response (internal/claimnames, the same policy
// ID tokens and access tokens follow): "iss" and "aud", which it sets
// itself; _claim_names, _claim_sources, sub_jwk and events, which
// change how a relying party processes the response; azp, nonce,
// at_hash, c_hash and s_hash, which belong to an ID token; and code,
// state and error, by whose presence a relying party tells a JARM
// response from another JWT of the same issuer and audience. And it
// fails if a claim's value repeats a member with differing copies, or
// as a case variant, at any depth, or two claim names differ only in
// case: relying parties, this module's client included, refuse such a
// response, and readers keeping the first copy and the last would take
// different claims from it.
//
// claims must carry "sub", a non-empty string: OIDC Core §5.3.2 says it
// "MUST always be returned in the UserInfo Response". For a client that
// gets pairwise subs, claims' "sub" must be the one
// the client was given (resource.AuthorizationContext.ClientSubject),
// never the user's internal subject (AuthorizationContext.InternalSubject): it
// must carry Config.Subjects' Prefix and a well-formed body. A non-empty
// Prefix is what tells the two apart, since no internal subject beginning
// with it gets a grant at a pairwise client (see SubjectConfig). For a
// grant made before that rule, the sub is also refused when
// Dependencies.PairwiseSubjects is pairwise.NewHMAC's or
// pairwise.NewReversible's deriver and the body isn't the length that
// deriver always derives (so is a grant's sub from an earlier deriver
// whose bodies have another length). With a deriver that has no fixed
// body length (pairwise.NewMapping, or one of your own), such an earlier
// grant's internal subject is not caught here. A prefixed sub is never
// required to map back, so signed UserInfo keeps working for a grant
// issued before its client's sector changed. With an empty Prefix, which
// can't tell the two apart, the sub must be one
// Dependencies.PairwiseSubjects (or the resolver) maps back under the
// client's current sector, so after a client's sector changes, signed
// UserInfo for a grant issued under the old one fails closed until the
// client authorizes again. Anything else fails with ErrorServerError.
// This is a backstop: compare the sub with the access token's
// ClientSubject before calling it, as serverresource.SignUserInfoResponse
// does.
func (s *Server) SignUserInfoResponse(ctx context.Context, clientID fapi.ClientID, claims map[string]json.RawMessage) (string, error) {
	if len(s.cfg.Algorithms.UserInfo) == 0 {
		return "", newError(ErrorServerError, 500, "userinfo signing is not configured", nil)
	}
	client, err := s.deps.Clients.ResolveClient(ctx, clientID)
	if err != nil {
		// A timeout of the lookup's own counts as an outage here, unlike
		// at an endpoint authenticating the client (unresolvedClientError):
		// the token was issued to this client, so nothing suggests it
		// doesn't exist.
		return "", storeFailure(ctx, err, "failed to look up the client", newError(ErrorInvalidClient, 401, "unknown client", err))
	}
	// Returned as an error only when there is one: a nil *Error in an
	// error is not nil.
	signed, signErr := s.signUserInfoResponse(ctx, client, claims)
	if signErr != nil {
		return "", signErr
	}
	return signed, nil
}

// signUserInfoResponse is SignUserInfoResponse for client, once looked
// up.
func (s *Server) signUserInfoResponse(ctx context.Context, client storage.RegisteredClient, claims map[string]json.RawMessage) (string, *Error) {
	alg, algErr := s.signingAlgorithm(userInfoSigning, client)
	if algErr != nil {
		return "", algErr
	}
	for name := range claims {
		if claimnames.Reserved(claimnames.UserInfo, claimnames.Embedder, name) {
			return "", newError(ErrorServerError, 500, fmt.Sprintf("userinfo claims must not set reserved claim %q", name), nil)
		}
	}
	// A relying party, this module's client included, refuses a UserInfo
	// response repeating a member with differing copies, or as a case
	// variant, at any depth.
	if name, err := strictjson.CheckConflictingObject(claims); err != nil {
		return "", newError(ErrorServerError, 500, fmt.Sprintf("userinfo claim %q conflicts with another member of the same name: JSON members may repeat only with identical values, and never in another case", name), err)
	}
	if subErr := s.checkUserInfoSubject(ctx, client, claims["sub"]); subErr != nil {
		return "", subErr
	}

	signer, kid, err := s.newSigner(ctx, userInfoSigning.purpose, alg)
	if err != nil {
		return "", newError(ErrorServerError, 500, "failed to resolve userinfo signing key", err)
	}
	issJSON, err := json.Marshal(s.cfg.Issuer.String())
	if err != nil {
		return "", newError(ErrorServerError, 500, "failed to encode userinfo iss", err)
	}
	audJSON, err := json.Marshal(client.ID().String())
	if err != nil {
		return "", newError(ErrorServerError, 500, "failed to encode userinfo aud", err)
	}
	signedClaims := make(map[string]json.RawMessage, len(claims))
	for k, v := range claims {
		signedClaims[k] = v
	}
	signedClaims["iss"] = issJSON
	signedClaims["aud"] = audJSON
	payload, err := json.Marshal(signedClaims)
	if err != nil {
		return "", newError(ErrorServerError, 500, "failed to marshal userinfo claims", err)
	}
	signedJWT, err := jose.Sign(signer, jose.Header{Algorithm: alg, KeyID: kid}, payload)
	if err != nil {
		return "", newError(ErrorServerError, 500, "failed to sign userinfo response", err)
	}

	keyManagement, contentEncryption, encrypted := client.UserInfoEncryption()
	if !encrypted {
		return signedJWT, nil
	}
	encryptedJWT, err := s.encryptUserInfoResponse(ctx, client.ID(), keyManagement, contentEncryption, signedJWT)
	if err != nil {
		return "", newError(ErrorServerError, 500, "failed to encrypt userinfo response", err)
	}
	return encryptedJWT, nil
}

// encryptUserInfoResponse wraps signedJWT in a JWE (sign-then-encrypt,
// OIDC Core §5.3.2) for a client that registered for encrypted UserInfo
// responses. Mirrors encryptIDToken (idtoken_encryption.go) exactly,
// parameterized on keys.UserInfoEncryption instead of
// keys.IDTokenEncryption and checked against
// Algorithms.UserInfoEncryptionKeyManagement/ContentEncryption instead
// of the ID token pair — a client's own registration is not itself
// authority to use an algorithm the operator hasn't enabled server-wide.
func (s *Server) encryptUserInfoResponse(ctx context.Context, clientID fapi.ClientID, keyManagement fapi.KeyManagementAlgorithm, contentEncryption fapi.ContentEncryptionAlgorithm, signedJWT string) (string, error) {
	if !s.cfg.Algorithms.UserInfoEncryptionKeyManagement.Contains(keyManagement) {
		return "", fmt.Errorf("server: userinfo encryption key management algorithm %v is not permitted", keyManagement)
	}
	if !s.cfg.Algorithms.UserInfoEncryptionContentEncryption.Contains(contentEncryption) {
		return "", fmt.Errorf("server: userinfo encryption content encryption algorithm %v is not permitted", contentEncryption)
	}

	key, err := s.resolveClientEncryptionKey(ctx, clientID, keys.UserInfoEncryption, keyManagement)
	if err != nil {
		return "", fmt.Errorf("resolve client encryption key: %w", err)
	}

	compact, err := jwe.Encrypt(jwe.EncryptRequest{
		Algorithm: keyManagement, Encryption: contentEncryption,
		RecipientKey: key.PublicKey, KeyID: key.KeyID,
		// "JWT" (RFC 7519 §5.2's canonical form) — the nested payload is
		// itself a signed JWT, not the UserInfo claims re-encoded.
		ContentType: "JWT",
		Random:      s.deps.Random, Plaintext: []byte(signedJWT),
	})
	if err != nil {
		return "", fmt.Errorf("encrypt userinfo response: %w", err)
	}
	return compact, nil
}

// checkUserInfoSubject refuses a UserInfo "sub" (raw, nil when absent)
// that is missing or not a non-empty string, and, when client gets
// pairwise subs, one that can't be a pairwise sub this server issued to
// client (see SignUserInfoResponse): signing the user's internal subject
// to a pairwise client would give away exactly what its pairwise sub
// hides. A public client's sub isn't checked further.
func (s *Server) checkUserInfoSubject(ctx context.Context, client storage.RegisteredClient, raw json.RawMessage) *Error {
	// OIDC Core §5.3.2: "The sub (subject) Claim MUST always be returned
	// in the UserInfo Response", for every subject type.
	var anySub string
	if err := json.Unmarshal(raw, &anySub); err != nil || anySub == "" {
		return newError(ErrorServerError, 500, "userinfo claims must carry the user's sub, a non-empty string (OIDC Core section 5.3.2)", err)
	}
	subjectType, typeErr := s.subjectTypeFor(client)
	if typeErr != nil {
		return typeErr
	}
	if subjectType != fapi.SubjectTypePairwise {
		return nil
	}
	var sub string
	if err := json.Unmarshal(raw, &sub); err != nil || sub == "" {
		return userInfoSubNotIssued(err)
	}
	body, hasPrefix := strings.CutPrefix(sub, effectiveSubjects(s.cfg).Prefix.String())
	if !hasPrefix {
		return userInfoSubNotIssued(nil)
	}
	if err := pairwise.CheckBody(body); err != nil {
		return userInfoSubNotIssued(err)
	}
	if effectiveSubjects(s.cfg).Prefix.String() != "" {
		// The prefix tells a pairwise sub from an internal one, since
		// clientSubjectFor gives no internal subject beginning with it a
		// pairwise sub. A grant's sub was derived for the sector its
		// client had then, so it can't be required to resolve under the
		// client's current one.
		return s.checkPairwiseBodyLength(body)
	}
	// With an empty prefix (allowed only when subs can be mapped back),
	// only a lookup can tell; it uses the client's current sector, so
	// after a sector change a grant's earlier sub fails here.
	if _, err := s.internalSubjectFor(ctx, client, sub); err != nil && !errors.Is(err, ErrNoPairwiseSubjectLookup) {
		return userInfoSubNotIssued(err)
	}
	return nil
}

// checkPairwiseBodyLength refuses body, the body of a pairwise client's
// sub after Config.Subjects' non-empty Prefix, when
// Dependencies.PairwiseSubjects is one of package pairwise's fixed-length
// derivers and body isn't the length it always derives. That catches the
// internal subject of a grant made before clientSubjectFor refused one
// beginning with the Prefix. A deriver with no fixed body length
// (pairwise.NewMapping, or the embedder's own) isn't checked, so such an
// earlier grant's internal subject isn't caught with it; clientSubjectFor
// stops new ones.
func (s *Server) checkPairwiseBodyLength(body string) *Error {
	if want := pairwiseBodyLength(s.deps.PairwiseSubjects); want != 0 && len(body) != want {
		return userInfoSubNotIssued(fmt.Errorf("the body is %d bytes, and %T derives %d", len(body), s.deps.PairwiseSubjects, want))
	}
	return nil
}

// pairwiseBodyLength is the length of every body deriver derives when it
// is one of package pairwise's fixed-length derivers (NewHMAC's and
// NewReversible's, with their With variants), or 0: a mapping deriver's
// store, or a deriver of the embedder's own, may hold bodies of any
// length.
func pairwiseBodyLength(deriver pairwise.Deriver) int {
	switch deriver.(type) {
	case *pairwise.HMACDeriver:
		return pairwise.HMACBodyLength
	case *pairwise.ReversibleDeriver:
		return pairwise.ReversibleBodyLength
	}
	return 0
}

// userInfoSubNotIssued is checkUserInfoSubject's refusal of a pairwise
// client's sub that can't be one this server issued to it.
func userInfoSubNotIssued(cause error) *Error {
	return newError(ErrorServerError, 500, "userinfo sub must be the client's pairwise sub (resource.AuthorizationContext.ClientSubject), not the user's internal subject", cause)
}

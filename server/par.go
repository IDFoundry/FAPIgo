package server

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/extension"
	"go.idfoundry.dev/fapigo/internal/clientassertion"
	"go.idfoundry.dev/fapigo/internal/par"
	"go.idfoundry.dev/fapigo/internal/pkce"
	"go.idfoundry.dev/fapigo/internal/redact"
	"go.idfoundry.dev/fapigo/internal/requestobject"
	"go.idfoundry.dev/fapigo/internal/validation"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/storage"
)

// coreAuthorizationParameters are the standard OAuth/OIDC/PKCE
// authorization request parameters this package understands natively —
// excluded from Config.Extensions' unregistered-parameter check, since
// they are not custom parameters.
var coreAuthorizationParameters = map[string]struct{}{
	"response_type": {}, "client_id": {}, "redirect_uri": {}, "scope": {},
	"state": {}, "nonce": {}, "code_challenge": {}, "code_challenge_method": {},
	"login_hint": {},

	// id_token_hint (OIDC Core §3.1.2.1) names the end user the request
	// is for, as an ID token this server issued to the client; see
	// Server.requiredSubject.
	"id_token_hint": {},

	// dpop_jkt (RFC 9449 §10) lets a client declare, at authorization
	// time, which DPoP key it intends to bind the eventual tokens to —
	// checked against the actual DPoP proof presented at the token
	// endpoint (server/complete_authorization.go carries it into the
	// stored authorization code; server/token.go enforces the match).
	"dpop_jkt": {},

	// claims (OIDC Core §5.5) lets a client request specific identity
	// claims for the id_token and/or userinfo. Beyond the claim names
	// it requests, this package honours only an essential "acr" (see
	// essentialACRValues) and a "sub" value (see claimsSubValue).
	// Whatever identity claims a deployment actually returns comes from
	// Dependencies.IdentityClaimsSource, which is free to ignore this
	// parameter's other specifics (permitted: OIDC Core §5.5 lets a
	// server return more, or fewer, claims than requested).
	"claims": {},

	// prompt (OIDC Core §3.1.2.1) lets a client request specific
	// re-authentication/consent behavior — "none" (no UI at all),
	// "login" (authenticate again), "consent" (ask again, most commonly
	// with offline_access), "select_account". BeginAuthorization always
	// produces InteractionRequired, so what to show is the application's
	// decision: it reads the values in InteractionRequest.Prompt, and
	// answers a "none" it can't satisfy with InteractionNeeded. The
	// pushed authorization request only checks its form (see
	// requestedPrompt).
	"prompt": {},

	// authorization_details (Rich Authorization Requests, RFC 9396 §2) is
	// excluded here for the same reason as "claims": this package doesn't
	// treat it as an ordinary extension.Definition-backed parameter — it's
	// validated against Config.RAR, a structurally distinct registry for
	// bounded, typed detail-object arrays (see checkExtensions' own use of
	// parseRequestedAuthorizationDetails). Excluding it from
	// Config.Extensions' unregistered-parameter check just keeps that
	// registry from rejecting it outright before RAR-specific validation
	// ever runs.
	"authorization_details": {},

	// response_mode (OAuth Multiple Response Type Encoding Practices;
	// mandatory as "jwt" for a JARM/message-signing client) never decides
	// how a response is encoded — that is entirely Config.Profile-driven
	// (ProfileFAPISecurityWithMessageSigning always uses JARM;
	// ProfileFAPISecurity never does) — but a value that names another
	// encoding is refused (see checkResponseMode), so a client isn't
	// left waiting for a response that won't come the way it asked.
	"response_mode": {},

	// acr_values (OIDC Core §3.1.2.1) lets a client request one or more
	// Authentication Context Class References, surfaced to the
	// application as InteractionRequest.ACRValues (and, for CIBA, as
	// BackchannelInteractionRequest.ACRValues).
	"acr_values": {},

	// max_age (OIDC Core §3.1.2.1) is the most time that may have passed
	// since the user last actively authenticated: validated here,
	// surfaced as InteractionRequest.MaxAge, and enforced by
	// CompleteAuthorization.
	"max_age": {},

	// ui_locales, claims_locales (OIDC Core §3.1.2.1, §5.2) and display
	// (§3.1.2.1) are preferences for how to present the interaction,
	// surfaced as InteractionRequest.UILocales, ClaimsLocales and
	// Display. Never validated: OIDC Core §15.1 has them never cause an
	// error, so a malformed value is just dropped on the way there.
	"ui_locales": {}, "claims_locales": {}, "display": {},
}

// FormParameter is one name/value pair from a form-encoded request body,
// in the order it appeared on the wire. It prints and logs its value
// only for a parameter that carries no credential (grant_type, scope,
// redirect_uri and the like), and [REDACTED] for every other one: a
// code, a token, a client assertion, a request object, an extension
// parameter's value. Value itself is the raw value: never log the
// field.
type FormParameter struct {
	Name  string
	Value string
}

// FormRequest is the raw, lossless representation of an inbound
// application/x-www-form-urlencoded request this package's endpoints
// accept. It is lossless specifically so this package — not an HTTP
// adapter — detects duplicate or malformed parameters, rather than
// trusting a pre-parsed url.Values that may already have collapsed
// them. It prints and logs each parameter as FormParameter does.
//
// The request types holding one (PushAuthorizationRequest,
// AuthorizationCodeExchangeRequest and the rest) print and log it so
// too, with their DPoP proofs and client attestations as [REDACTED]
// and a TLS client certificate as its subject. Their fields hold every
// value raw, as they must, and fmt's reflection fallback (one of them
// in an unexported field, or under a verb fmt rejects for it) and the
// encoders print them as they print any exported field: log the
// request itself, never its fields or their JSON.
type FormRequest struct {
	Parameters []FormParameter

	// EndpointRoute is the public route the request was received at,
	// which decides the URL a DPoP proof sent with it must name: the
	// endpoint's Config.Endpoints URL for PrimaryEndpoint or the zero
	// route, its Config.MTLSEndpoints alias for MTLSEndpointAlias (see
	// EndpointRoute). Set it from the listener or trusted proxy route,
	// never from the proof or a header; FormRequestFromHTTP takes it
	// from WithEndpointRoute. Left unset at an mTLS alias, a proof
	// naming the alias is refused as invalid_dpop_proof.
	EndpointRoute EndpointRoute
}

// Get returns the first value of name in f, or "" if absent — for an
// adapter that needs to inspect a single parameter (e.g. "grant_type",
// to pick which Server method to call) before this package's own
// validation runs. Unlike this package's internal parameter handling,
// Get does not reject a duplicated name; it silently returns the
// first occurrence, matching net/url.Values.Get's own first-match
// semantics. That's fine for routing on a value's mere presence, but
// never a substitute for actually calling the Server method that
// value routes to — every real validation (including duplicate
// rejection) happens there.
func (f FormRequest) Get(name string) string {
	for _, p := range f.Parameters {
		if p.Name == name {
			return p.Value
		}
	}
	return ""
}

// PushAuthorizationRequest is the input to Server.PushAuthorizationRequest.
type PushAuthorizationRequest struct {
	HTTP FormRequest

	// DPoPProofs is every "DPoP" header value the request carried, in
	// receipt order — see AuthorizationCodeExchangeRequest.DPoPProofs'
	// own doc comment for why this is a slice, not a single string. A
	// DPoP proof at the PAR endpoint is optional (RFC 9449 §10) — empty
	// means the client didn't send one. From a DPoP-bound client
	// (storage.SenderConstrainDPoP) a proof is verified and binds the
	// authorization code to its key.
	//
	// From a client registered storage.SenderConstrainMTLS, whose tokens
	// are bound to its certificate, a proof is ignored, as the token
	// endpoint ignores one: it isn't verified, and the code isn't bound
	// to its key. Such a client's dpop_jkt parameter is refused with
	// invalid_request: the token endpoint never looks for its codes under
	// a DPoP key, so a code bound to one could never be redeemed. More
	// than one value is refused from any client.
	DPoPProofs []string

	// ClientAttestations/ClientAttestationPoPs are every
	// "OAuth-Client-Attestation"/"OAuth-Client-Attestation-PoP" header
	// value the request carried, in receipt order — see
	// AuthorizationCodeExchangeRequest.ClientAttestations' own doc
	// comment. Empty means the client didn't authenticate via
	// ClientAuthMethodAttestation.
	ClientAttestations    []string
	ClientAttestationPoPs []string

	// PeerCertificate is the TLS client certificate presented on the
	// connection this request arrived on, if any — required when the
	// client authenticates via ClientAuthMethodSelfSignedTLSClientAuth
	// or ClientAuthMethodTLSClientAuth (RFC 8705 §2). An HTTP adapter
	// reads this straight from the connection's own TLS state (e.g.
	// Go's *http.Request.TLS.PeerCertificates[0]); this package never
	// terminates TLS itself.
	PeerCertificate *x509.Certificate
}

// PushAuthorizationResult is returned by a successful
// PushAuthorizationRequest. It prints and logs its RequestURI as
// [REDACTED]; WriteJSON writes the request_uri itself, for the client.
type PushAuthorizationResult struct {
	RequestURI RequestURI
	ExpiresIn  time.Duration

	// NextDPoPNonce is the DPoP nonce this server currently hands out
	// (replaced before half its lifetime has passed), which the caller
	// should set as this response's own DPoP-Nonce header, so a
	// subsequent PAR or token request already carries a valid one — set
	// unconditionally
	// once Dependencies.Nonces is configured, regardless of whether this
	// particular PAR call itself presented a DPoP proof, so a client can
	// pick one up as early as PAR. Always "" when nonce challenges are
	// declined (Dependencies.Nonces nil or NoDPoPNonces{}).
	NextDPoPNonce string
}

// WriteJSON writes r as a complete RFC 9126 §2.2 PAR response to w: the
// DPoP-Nonce header when NextDPoPNonce is non-empty (RFC 9449 §8), the
// "application/json" Content-Type, HTTP 201 Created (§2.2's own
// required status), and a {"request_uri": ..., "expires_in": ...}
// body. Every r this package's own PushAuthorizationRequest returns is
// safe to pass here — RequestURI is only ever non-empty (there is no
// exported way to construct a RequestURI otherwise) and ExpiresIn only
// ever positive on a genuinely successful result.
//
// Must be called before anything else writes to w — like every
// http.ResponseWriter header/status call, it has no effect once a
// prior write has already sent the response's status line.
func (r PushAuthorizationResult) WriteJSON(w http.ResponseWriter) {
	// par.EncodeResult's own validation cannot fail for a legitimately
	// successful r — see this method's own doc comment.
	body, _ := par.EncodeResult(par.PushResult{RequestURI: r.RequestURI.String(), ExpiresIn: r.ExpiresIn})
	if r.NextDPoPNonce != "" {
		w.Header().Set("DPoP-Nonce", r.NextDPoPNonce)
	}
	// request_uri is a credential for the pushed request: RFC 6749 §5.1's
	// caching rule for "credentials, or other sensitive information".
	setNoStore(w)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write(body)
}

// PushAuthorizationRequest authenticates the client, verifies either its
// signed request object or its plain authorization parameters (per
// Config.Profile), validates them against the client's registration, and
// stores them for later retrieval at the authorization endpoint. A
// client that no algorithm can be chosen for to sign the authorization
// response or the ID token the request leads to (see
// AlgorithmPolicy.IDToken) is refused with server_error, before its end
// user is asked anything.
func (s *Server) PushAuthorizationRequest(ctx context.Context, req PushAuthorizationRequest) (PushAuthorizationResult, error) {
	formParams, formResources := s.takeResourceParameters(req.HTTP.Parameters)
	params, err := formParametersToMap(formParams)
	if err != nil {
		return s.parFail(ctx, "", newError(ErrorInvalidRequest, 400, "the request's parameters are duplicated, too many, or too large", err))
	}
	// PAR accepts no endpoint-URL audience at all — only the issuer
	// identifier — see acceptableClientAssertionAudiences's own doc
	// comment for why.
	client, dpopProof, authn, authErr := s.authenticateRequest(ctx, params, requestCredentials{
		PeerCertificate: req.PeerCertificate, DPoPProofs: req.DPoPProofs, ClientAttestations: req.ClientAttestations, ClientAttestationPoPs: req.ClientAttestationPoPs,
	}, nil, nil)
	if authErr != nil {
		var clientID fapi.ClientID
		return s.parFail(ctx, clientID, authErr)
	}
	if subjectErr := s.checkClientSubjectIssuable(client); subjectErr != nil {
		return s.parFail(ctx, client.ID(), subjectErr)
	}
	// Before the request object, which records its jti: see
	// verifyOptionalDPoPProof.
	dpopThumbprint, dpopErr := s.verifyOptionalDPoPProof(ctx, client, dpopProof, s.cfg.Endpoints.PushedAuthorizationRequest, s.cfg.MTLSEndpoints.PushedAuthorizationRequest, req.HTTP.EndpointRoute)
	if dpopErr != nil {
		return s.parFail(ctx, client.ID(), dpopErr)
	}

	authParams, tokenClaims, requestedResources, resolveErr := s.resolveAuthorizationParameters(ctx, params, formResources, client)
	if resolveErr != nil {
		return s.parFail(ctx, client.ID(), resolveErr)
	}

	validated, resources, validateErr := s.validateAuthorizationRequest(ctx, authParams, requestedResources, client)
	if validateErr != nil {
		return s.parFail(ctx, client.ID(), validateErr)
	}
	if signingErr := s.checkPARSigningAlgorithms(client, validated); signingErr != nil {
		return s.parFail(ctx, client.ID(), signingErr)
	}

	requiredSubject, subjectErr := s.requiredSubject(ctx, validated, client.ID())
	if subjectErr != nil {
		return s.parFail(ctx, client.ID(), subjectErr)
	}
	requiredInternal, _, mapErr := s.requiredInternalSubject(ctx, client, requiredSubject)
	if mapErr != nil {
		return s.parFail(ctx, client.ID(), mapErr)
	}

	if jktErr := refuseDPoPJKTFromMTLSClient(client, validated); jktErr != nil {
		return s.parFail(ctx, client.ID(), jktErr)
	}
	validated, bindErr := reconcileParDPoPBinding(dpopThumbprint, validated)
	if bindErr != nil {
		return s.parFail(ctx, client.ID(), bindErr)
	}

	source := extension.SourcePlainParameter
	if _, hasRequestObject := params["request"]; hasRequestObject {
		source = extension.SourceRequestObject
	}
	essentialACR, _ := essentialACRValues(validated)
	return s.storePushedRequest(ctx, client.ID(), clientKey(authn), requestRecord{Parameters: validated, TokenClaims: tokenClaims, ExtensionSource: source, EssentialACRValues: essentialACR, RequiredSubject: requiredSubject, RequiredInternalSubject: requiredInternal, Resources: resources, ClientInstanceKey: authn.InstanceKey})
}

// storePushedRequest stores record, a pushed request
// PushAuthorizationRequest validated, under a new request_uri, and is
// PushAuthorizationRequest's result for it: with the DPoP nonce this
// server hands out, once nonces are configured, and audited as a
// success, recording authenticatedWith, the key of the JWT the client
// authenticated with.
//
// The nonce comes first, before the request_uri is generated, so a
// nonce the store can't issue fails the request with nothing stored.
// Asked for once the request was stored, it would leave a pushed
// request behind a request_uri never delivered, which no one can use
// but which stays in the TransactionStore until it expires. The nonce
// is the server's current one (dpopNonces.current), whatever the
// request, so asking for it first changes nothing in the response.
func (s *Server) storePushedRequest(ctx context.Context, clientID fapi.ClientID, authenticatedWith signedKey, record requestRecord) (PushAuthorizationResult, error) {
	now := s.deps.Clock.Now()
	nextNonce, nonceErr := s.dpop.nextNonce(ctx, now)
	if nonceErr != nil {
		return s.parFail(ctx, clientID, nonceErr)
	}

	requestURI, err := par.GenerateRequestURI(s.deps.Random)
	if err != nil {
		return s.parFail(ctx, clientID, newError(ErrorServerError, 500, "failed to generate request_uri", err))
	}
	reference, _ := par.SplitRequestURI(requestURI)
	record.PushedAt = &now
	request, err := s.encodeRequestRecord(record)
	if err != nil {
		return s.parFail(ctx, clientID, newError(ErrorServerError, 500, "failed to encode pushed authorization request", err))
	}
	if err := s.deps.Transactions.CreatePAR(ctx, storage.NewPARRecord{
		Reference: parReferenceKey(s.cfg.Issuer.String(), clientID, reference),
		ClientID:  clientID,
		Request:   request,
		ExpiresAt: now.Add(s.cfg.Limits.PushedRequestLifetime),
	}); err != nil {
		return s.parFail(ctx, clientID, newError(ErrorServerError, 500, "failed to persist pushed authorization request", err))
	}

	s.auditDetailed(ctx, AuditEventPushAuthorizationRequest, clientID, AuditOutcomeSuccess, "", auditDetails{keys: auditKeys{client: authenticatedWith}})
	return PushAuthorizationResult{
		RequestURI:    RequestURI{value: redact.MakeHandle(requestURI)},
		ExpiresIn:     s.cfg.Limits.PushedRequestLifetime,
		NextDPoPNonce: nextNonce,
	}, nil
}

// validateAuthorizationRequest is validateAuthorizationParameters, then
// checkRequestedResources for the resource indicators the request
// named.
func (s *Server) validateAuthorizationRequest(ctx context.Context, params map[string]json.RawMessage, requestedResources []string, client storage.RegisteredClient) (map[string]json.RawMessage, []string, *Error) {
	validated, err := s.validateAuthorizationParameters(params, client)
	if err != nil {
		return nil, nil, err
	}
	resources, err := s.checkRequestedResources(ctx, client, requestedResources)
	if err != nil {
		return nil, nil, err
	}
	return validated, resources, nil
}

// authenticateClient authenticates the request's client — via a Client
// Attestation/PoP header pair (OAuth 2.0 Attestation-Based Client
// Authentication draft-12, for a client registered under
// ClientAuthMethodAttestation), a signed client_assertion (RFC 7523),
// or, for a client registered under
// ClientAuthMethodSelfSignedTLSClientAuth/ClientAuthMethodTLSClientAuth,
// via a plain client_id form parameter plus peerCert (RFC 8705 §2) — and
// resolves the registered client it identifies.
//
// attestation/attestationPoP are the request's already-reduced-to-one
// OAuth-Client-Attestation/OAuth-Client-Attestation-PoP header values
// (see resolveAttestationHeaders) — both empty means neither header was
// sent.
//
// endpoints/mtlsEndpoints list every endpoint URL (and its RFC 8705 §5
// mTLS alias, if any) a CIBA client's client_assertion may name as its
// "aud" under Config.CIBAEndpointURLAudiences, in addition to the issuer
// identifier itself, for the specific physical endpoint this call is
// authenticating a request for; see acceptableClientAssertionAudiences's
// own doc comment for when they apply, and why they're scoped per
// endpoint rather than accepted for any of them interchangeably. Pass
// nil for both when the calling endpoint accepts no endpoint-URL
// audience at all (PAR, the authorization code and client_credentials
// grants, and revocation).
//
// RFC 6749 §2.3: a client "MUST NOT use more than one authentication
// method in each request", so a request carrying both attestation
// headers and a client_assertion/client_assertion_type is refused with
// invalid_request rather than authenticated by whichever one is checked
// first. Draft-12 §7.6's use of an attestation as an additional signal
// beside another method is not supported. A peer certificate alone is not a second method: an mTLS
// connection presents one on every request, including a
// private_key_jwt or attestation client's in an mTLS-sender-constrained
// deployment, and it authenticates the client only when neither of the
// other two is present.
func (s *Server) authenticateClient(ctx context.Context, params map[string]string, peerCert *x509.Certificate, attestation, attestationPoP string, endpoints, mtlsEndpoints []fapi.URL) (storage.RegisteredClient, clientassertion.VerifiedAssertion, *Error) {
	carriesAttestation := attestation != "" || attestationPoP != ""
	carriesAssertion := params["client_assertion"] != "" || params["client_assertion_type"] != ""
	switch {
	case carriesAttestation && carriesAssertion:
		return storage.RegisteredClient{}, clientassertion.VerifiedAssertion{},
			newError(ErrorInvalidRequest, 400, "a client attestation cannot be combined with another client authentication method", nil)
	case carriesAttestation:
		return s.authenticateClientViaAttestation(ctx, params["client_id"], attestation, attestationPoP)
	case params["client_assertion"] != "":
		return s.authenticateClientViaAssertion(ctx, params, endpoints, mtlsEndpoints)
	case params["client_id"] != "":
		return s.authenticateClientViaCertificate(ctx, fapi.ClientID(params["client_id"]), peerCert)
	default:
		return storage.RegisteredClient{}, clientassertion.VerifiedAssertion{},
			newError(ErrorInvalidClient, 401, "client authentication is required", nil)
	}
}

// requestCredentials is the raw, not-yet-validated client credential
// material a grant endpoint's request carries — the fields every
// *Request type shares for authenticateRequest's purposes.
type requestCredentials struct {
	PeerCertificate       *x509.Certificate
	DPoPProofs            []string
	ClientAttestations    []string
	ClientAttestationPoPs []string
}

// authenticateRequest resolves a request's DPoP proof and attestation
// headers and authenticates its client with them — the three checks
// (resolveDPoPProof, resolveAttestationHeaders, authenticateClient)
// every grant endpoint performs together, in this order, before doing
// anything else with the request. Collapsing them into one call (and
// one error check) at each call site, instead of three, is what keeps
// endpoint methods like RefreshAccessToken from tripping a cognitive-
// complexity limit on their own sequential guard clauses.
//
// It returns the client, the request's DPoP proof, and the client's
// authentication: its InstanceKey is what a refresh token issued to a
// client authenticated by Client Attestation is bound to.
func (s *Server) authenticateRequest(ctx context.Context, params map[string]string, creds requestCredentials, endpoints, mtlsEndpoints []fapi.URL) (storage.RegisteredClient, string, clientassertion.VerifiedAssertion, *Error) {
	dpopProof, dpopErr := resolveDPoPProof(creds.DPoPProofs)
	if dpopErr != nil {
		return storage.RegisteredClient{}, "", clientassertion.VerifiedAssertion{}, dpopErr
	}
	attestation, attestationPoP, attErr := resolveAttestationHeaders(creds.ClientAttestations, creds.ClientAttestationPoPs)
	if attErr != nil {
		return storage.RegisteredClient{}, "", clientassertion.VerifiedAssertion{}, attErr
	}
	client, verified, authErr := s.authenticateClient(ctx, params, creds.PeerCertificate, attestation, attestationPoP, endpoints, mtlsEndpoints)
	if authErr != nil {
		return storage.RegisteredClient{}, "", clientassertion.VerifiedAssertion{}, authErr
	}
	return client, dpopProof, verified, nil
}

// authenticateClientViaAssertion verifies the request's client_assertion
// and resolves the registered client it identifies. endpoints/mtlsEndpoints
// are authenticateClient's own — see its doc comment.
func (s *Server) authenticateClientViaAssertion(ctx context.Context, params map[string]string, endpoints, mtlsEndpoints []fapi.URL) (storage.RegisteredClient, clientassertion.VerifiedAssertion, *Error) {
	assertionRaw := params["client_assertion"]
	if params["client_assertion_type"] != clientassertion.AssertionType {
		return storage.RegisteredClient{}, clientassertion.VerifiedAssertion{},
			newError(ErrorInvalidClient, 401, "unsupported client_assertion_type", nil)
	}

	assertion, err := clientassertion.Parse(assertionRaw)
	if err != nil {
		return storage.RegisteredClient{}, clientassertion.VerifiedAssertion{},
			newError(ErrorInvalidClient, 401, "malformed client assertion", err)
	}

	// RFC 7521 §4.2: a client_id sent alongside the assertion must
	// identify the same client. Nothing downstream reads it — the
	// authenticated client comes from the assertion — but a request
	// naming two different clients is malformed, not ambiguous.
	if formClientID := params["client_id"]; formClientID != "" && formClientID != assertion.ClaimedSubject() {
		return storage.RegisteredClient{}, clientassertion.VerifiedAssertion{},
			newError(ErrorInvalidClient, 401, "client_id does not match the client assertion's subject", nil)
	}

	client, err := s.deps.Clients.ResolveClient(ctx, fapi.ClientID(assertion.ClaimedSubject()))
	if err != nil {
		return storage.RegisteredClient{}, clientassertion.VerifiedAssertion{}, unresolvedClientError(ctx, err)
	}

	// A client registered for certificate-based authentication must not
	// also be authenticatable via a signed assertion — a client's
	// registered method is the sole credential shape that proves its
	// identity, in either direction (see
	// authenticateClientViaCertificate's own symmetric check).
	if !client.AllowsClientAuthMethod(storage.ClientAuthMethodPrivateKeyJWT) {
		return storage.RegisteredClient{}, clientassertion.VerifiedAssertion{},
			newError(ErrorInvalidClient, 401, "client is not registered for private_key_jwt client authentication", nil)
	}

	// The header's alg only selects among the algorithms both this client
	// registered and the server allows; the assertion is then verified
	// strictly under that one.
	alg := assertion.Algorithm()
	if !client.AllowsClientAssertionAlgorithm(alg) || !s.cfg.Algorithms.ClientAssertion.Contains(alg) {
		return storage.RegisteredClient{}, clientassertion.VerifiedAssertion{},
			newError(ErrorInvalidClient, 401, "client assertion algorithm is not permitted", nil)
	}

	candidates, err := s.resolveClientKeys(ctx, client.ID(), keys.ClientAssertionVerification, alg, assertion.KeyID())
	if err != nil {
		return storage.RegisteredClient{}, clientassertion.VerifiedAssertion{},
			unresolvedClientKeysError(ctx, err, newError(ErrorInvalidClient, 401, "no matching client key", err))
	}

	audiences := s.acceptableClientAssertionAudiences(client, assertion, endpoints, mtlsEndpoints)
	policy := clientassertion.VerifyPolicy{
		ExpectedClientID:  client.ID().String(),
		ExpectedAudiences: audiences,
		Algorithm:         alg,
		Now:               s.deps.Clock.Now(),
		MaxLifetime:       s.cfg.Limits.MaxClientAssertionLifetime,
		MaxClockSkew:      s.cfg.Limits.MaxClockSkew,
		Replay:            s.clientSignedJWTReplayChecker(client.ID()),
	}
	verified, err := verifyWithCandidates(candidates, func(pub crypto.PublicKey) (clientassertion.VerifiedAssertion, error) {
		return assertion.Verify(ctx, pub, policy)
	})
	if err != nil {
		return storage.RegisteredClient{}, clientassertion.VerifiedAssertion{},
			storeFailure(ctx, err, "failed to check client assertion replay", newError(ErrorInvalidClient, 401, clientAssertionFailureDescription(err, audiences), err))
	}

	return client, verified, nil
}

// issuerAudienceDescription is the error_description of the
// invalid_client for a client assertion whose aud isn't the issuer
// identifier, where nothing else is accepted.
const issuerAudienceDescription = "client assertion aud must be the authorization server's issuer identifier"

// clientAssertionFailureDescription returns the invalid_client
// error_description for a client assertion that failed verification.
// An aud mismatch gets its own: client libraries commonly default aud
// to the token endpoint URL, as RFC 7523 §3 allowed, which RFC 10070 §4
// and FAPI 2.0 Security Profile Final §5.3.2.1 no longer accept, and the
// generic description gives such a client no hint why it was refused.
// Naming the accepted audience reveals only the issuer identifier (and,
// under Config.CIBAEndpointURLAudiences, this server's own endpoint
// URLs), all of which discovery already publishes; and Verify checks aud
// only after the signature, so only a holder of the client's key ever
// sees it. Every other failure stays generic.
func clientAssertionFailureDescription(err error, audiences []string) string {
	if !errors.Is(err, clientassertion.ErrAudienceMismatch) {
		return "client assertion verification failed"
	}
	if len(audiences) == 1 {
		return issuerAudienceDescription
	}
	return "client assertion aud must be the authorization server's issuer identifier or this endpoint's URL"
}

// acceptableClientAssertionAudiences returns the "aud" values this
// server accepts on assertion, client's assertion presented to one
// specific endpoint. By default that is only the issuer identifier, for
// every client at every endpoint: RFC 10070 §4 has the authorization
// server "reject any JWT that does not contain its issuer identifier as
// its sole audience value", and FAPI 2.0 Security Profile Final
// §5.3.2.1 has it "only accept its issuer identifier value ... as a
// string in the aud claim received in client authentication
// assertions", both narrowing RFC 7523 §3's older "the token endpoint
// URL ... MAY be used" allowance. Confirmed live via the OIDF suite's
// fapi2-security-profile-final-ensure-invalid-client-assertions-fail
// module, which (for the client_credentials variant, where the token
// endpoint is the first authenticated endpoint) requires a token
// endpoint URL "aud" to be rejected.
//
// An endpoint URL is what audience injection exploits. A client that
// uses one key with several authorization servers, and takes the aud
// for each from that server's metadata, signs for a malicious server an
// assertion naming whatever URL its metadata lists, one of this
// server's, and the malicious server presents the assertion here. That
// the URL names this server is no defence; only the issuer identifier,
// which the client checks against the metadata it fetched (RFC 8414
// §3.3), can't be planted that way.
//
// Under Config.CIBAEndpointURLAudiences, a client registered for CIBA
// (BackchannelAuthenticationRequestAlgorithm set) may also name the URLs
// endpoints lists, and, when it is registered SenderConstrainMTLS, their
// RFC 8705 §5 mTLS aliases (mtlsEndpoints, matched by position to
// endpoints). At the backchannel authentication endpoint, CIBA Core 1.0
// §7.1 says "the OP MUST accept its Issuer Identifier, Token Endpoint
// URL, or Backchannel Authentication Endpoint URL as values that
// identify it as an intended audience". The OIDF FAPI-CIBA-ID1 suite
// names the backchannel authentication endpoint URL at that endpoint
// (the issuer, or the token endpoint URL, in fapi-ciba-id1 and
// fapi-ciba-id1-refresh-token), and the token endpoint URL, or its mTLS
// alias, in its token requests, refresh included. §7.1 doesn't cover
// the token endpoint: the token endpoint URL is accepted there for the
// suite. Only CIBA's endpoints pass endpoints: the backchannel
// authentication endpoint, and the token endpoint for the CIBA grant
// and the refresh grant. A refresh can't tell a CIBA grant from another
// before the client is authenticated, so RefreshAccessToken checks the
// aud again once the refresh token is redeemed
// (checkRefreshAssertionAudience) and refuses an endpoint URL for any
// grant but a CIBA one. The URLs are accepted only while this server
// serves CIBA (Endpoints.BackchannelAuthentication set), and never from
// an assertion typed client-authentication+jwt
// (clientassertion.Assertion.ExplicitlyTyped): a client sends that typ
// to say it follows RFC 10070, which has it name the issuer alone, and
// CIBA Core 1.0's clients, the suite among them, send none.
//
// PAR never accepts an endpoint-URL audience, for any client —
// confirmed live via
// fapi2-security-profile-final-par-test-{par,token}-endpoint-url-as-audience-fails
// — and neither do the authorization code and client_credentials
// grants, which are FAPI 2.0's, or revocation, which CIBA Core doesn't
// name: each passes nil for both parameters.
func (s *Server) acceptableClientAssertionAudiences(client storage.RegisteredClient, assertion clientassertion.Assertion, endpoints, mtlsEndpoints []fapi.URL) []string {
	auds := []string{s.cfg.Issuer.String()}
	if !s.acceptsCIBAEndpointURLAudiences(client, assertion) {
		return auds
	}
	for _, u := range endpoints {
		if !u.IsZero() {
			auds = append(auds, u.String())
		}
	}
	if client.SenderConstrain() != storage.SenderConstrainMTLS {
		return auds
	}
	for _, u := range mtlsEndpoints {
		if !u.IsZero() {
			auds = append(auds, u.String())
		}
	}
	return auds
}

// acceptsCIBAEndpointURLAudiences reports whether assertion, client's,
// may name an endpoint URL its endpoint lists instead of the issuer
// identifier: only under Config.CIBAEndpointURLAudiences, while this
// server serves CIBA, for a client registered for CIBA, and from an
// assertion not typed client-authentication+jwt (see
// acceptableClientAssertionAudiences).
func (s *Server) acceptsCIBAEndpointURLAudiences(client storage.RegisteredClient, assertion clientassertion.Assertion) bool {
	if !s.cfg.CIBAEndpointURLAudiences || s.cfg.Endpoints.BackchannelAuthentication.IsZero() {
		return false
	}
	_, ciba := client.BackchannelAuthenticationRequestAlgorithm()
	return ciba && !assertion.ExplicitlyTyped()
}

// resolveAuthorizationParameters returns the pushed authorization
// request's parameters, either by verifying a signed request object (the
// "request" parameter) or, when Config.Profile permits it, by taking
// them directly from the plain form parameters — plus the subset of
// those parameters (extension.Definition.ReturnInTokenClaims) that
// should be copied into any token this authorization eventually issues,
// and the RFC 8707 resource indicators it names: formResources (the
// plain form's "resource" parameters) without a request object, and the
// request object's own "resource" member with one, where every other
// form parameter is ignored too.
func (s *Server) resolveAuthorizationParameters(ctx context.Context, params map[string]string, formResources []string, client storage.RegisteredClient) (map[string]json.RawMessage, map[string]json.RawMessage, []string, *Error) {
	// RFC 9126 §2.1 / PAR-2.1: "request_uri" is never a meaningful *input*
	// here, whether or not "request" is also present — PAR generates its
	// own request_uri as this call's *result*, and a client is never
	// meant to redeem one request_uri by presenting another. Checked
	// unconditionally, before branching on "request" below: the plain
	// (no "request" object) form parameters path used to only run this
	// check when "request" was also present, so a request_uri sent
	// *alone* fell through to plainParamsToJSON unrejected.
	if _, hasRequestURI := params["request_uri"]; hasRequestURI {
		return nil, nil, nil, newError(ErrorInvalidRequest, 400, "request_uri must not be present", nil)
	}

	requestParam, hasRequestParam := params["request"]

	if !hasRequestParam {
		plain, tokenClaims, err := s.resolvePlainAuthorizationParameters(ctx, params, client)
		if err != nil {
			return nil, nil, nil, err
		}
		return plain, tokenClaims, formResources, nil
	}

	alg, permitted := client.RequestObjectAlgorithm()
	if !permitted {
		return nil, nil, nil, newError(ErrorInvalidRequestObject, 400, "client is not permitted to submit request objects", nil)
	}
	if !s.cfg.Algorithms.RequestObject.Contains(alg) {
		return nil, nil, nil, newError(ErrorInvalidRequestObject, 400, "request object algorithm is not permitted", nil)
	}

	obj, err := requestobject.Parse(requestParam)
	if err != nil {
		return nil, nil, nil, newError(ErrorInvalidRequestObject, 400, "malformed request object", err)
	}

	candidates, err := s.resolveClientKeys(ctx, client.ID(), keys.RequestObjectVerification, alg, obj.KeyID())
	if err != nil {
		return nil, nil, nil, unresolvedClientKeysError(ctx, err, newError(ErrorInvalidRequestObject, 400, "no matching client key", err))
	}

	policy := requestobject.VerifyPolicy{
		ExpectedClientID: client.ID().String(),
		ExpectedAudience: s.cfg.Issuer.String(),
		Algorithm:        alg,
		Now:              s.deps.Clock.Now(),
		MaxLifetime:      s.cfg.Limits.MaxRequestObjectLifetime,
		MaxClockSkew:     s.cfg.Limits.MaxClockSkew,
		Replay:           s.clientSignedJWTReplayChecker(client.ID()),
		// FAPI 2.0 Message Signing Final §5.3.1 mandates nbf on a
		// request object; the base FAPI 2.0 Security Profile does not —
		// see requestobject.VerifyPolicy.RequireNotBefore's doc comment.
		RequireNotBefore: s.cfg.Profile == ProfileFAPISecurityWithMessageSigning,
		// OpenID Federation 1.0 §12.1.1's stricter aud/jti Request
		// Object rules apply only to a client resolved via Automatic
		// Registration (its no-sub rule applies to every client) — see
		// requestobject.VerifyPolicy.AutomaticFederationRegistration's
		// own doc comment.
		AutomaticFederationRegistration: client.AutomaticFederationRegistration(),
	}
	verified, err := verifyWithCandidates(candidates, func(pub crypto.PublicKey) (requestobject.VerifiedObject, error) {
		return obj.Verify(ctx, pub, policy)
	})
	if err != nil {
		return nil, nil, nil, storeFailure(ctx, err, "failed to check request object replay", newError(ErrorInvalidRequestObject, 400, "request object verification failed", err))
	}
	// RFC 9101 §4 ("request and request_uri parameters MUST NOT be
	// included in Request Objects"): the counterpart, inside the signed
	// request object, of the sibling-parameter check above. This can no longer rely on
	// checkExtensions'/Registry.Parse's own unregistered-parameter
	// handling to catch it: that now ignores (and strips) an unrecognized
	// name rather than rejecting the request over it (RFC 6749 §3.1), so
	// without this explicit check a request_uri smuggled inside the
	// object would be silently dropped and the request would succeed —
	// exactly what PAR-2.1 forbids.
	if _, hasRequestURI := verified.Parameters["request_uri"]; hasRequestURI {
		return nil, nil, nil, newError(ErrorInvalidRequestObject, 400, "request object must not contain request_uri", nil)
	}
	// The same rule for "request": a request object nested in another
	// would otherwise be stripped as an unrecognized parameter, and the
	// outer one accepted as though it carried no such member.
	if _, hasRequest := verified.Parameters["request"]; hasRequest {
		return nil, nil, nil, newError(ErrorInvalidRequestObject, 400, "request object must not contain request", nil)
	}
	// RFC 9101 §5 has the request's client_id match its request object's
	// own, and OpenID Federation 1.0 §12.1.1.1 requires one of a client
	// registered automatically, as the way it names its Entity
	// Identifier. A request object without one is refused from every
	// client: the client it names is otherwise only its iss, a claim the
	// same key signs for every kind of JWT the client issues.
	// requestobject.Parse already checked that one present equals iss.
	if _, hasClientID := verified.Parameters["client_id"]; !hasClientID {
		return nil, nil, nil, newError(ErrorInvalidRequestObject, 400, "request object must contain client_id", nil)
	}
	if err := checkParameterTypes(verified.Parameters, authorizationParameterTypes); err != nil {
		return nil, nil, nil, requestError(ErrorInvalidRequestObject, err)
	}
	resources, resourceErr := s.resourcesFromParameters(verified.Parameters)
	if resourceErr != nil {
		return nil, nil, nil, resourceErr
	}
	tokenClaims, checkErr := s.checkExtensions(ctx, client, verified.Parameters, extension.SourceRequestObject)
	if checkErr != nil {
		return nil, nil, nil, checkErr
	}
	return verified.Parameters, tokenClaims, resources, nil
}

// resolvePlainAuthorizationParameters is resolveAuthorizationParameters
// for a request without a request object: refused under
// ProfileFAPISecurityWithMessageSigning or a registration requiring JAR, otherwise the form parameters
// as JSON, with their extension claims.
func (s *Server) resolvePlainAuthorizationParameters(ctx context.Context, params map[string]string, client storage.RegisteredClient) (map[string]json.RawMessage, map[string]json.RawMessage, *Error) {
	if s.cfg.Profile == ProfileFAPISecurityWithMessageSigning || client.RequireSignedRequestObject() {
		return nil, nil, newError(ErrorInvalidRequest, 400, "a signed request object is required", nil)
	}
	if err := checkPlainClaimsParameter(params); err != nil {
		return nil, nil, requestError(ErrorInvalidRequest, err)
	}
	plain := plainParamsToJSON(params)
	tokenClaims, err := s.checkExtensions(ctx, client, plain, extension.SourcePlainParameter)
	if err != nil {
		return nil, nil, err
	}
	return plain, tokenClaims, nil
}

// checkExtensions validates every non-core parameter in params against
// Config.Extensions (Config.Extensions is never nil once New has run —
// see server.New), and returns the claims-eligible subset
// (ReturnInTokenClaims) ready to copy into a future access/ID token. A
// name with no registered Definition is not rejected — RFC 6749 §3.1 and
// RFC 9126 §2.1 require this package to accept an otherwise-valid
// request in spite of it — but Registry.Parse deletes it from params in
// place as it goes, so it is dropped, not silently forwarded into
// storage or a token claim; see Registry.Parse's own doc comment.
// request_uri is a case that still needs explicit rejection regardless
// of source — see the two dedicated checks in
// resolveAuthorizationParameters, one for a sibling form parameter and
// one for a claim inside a request object — since PAR-2.1's prohibition
// on it doesn't turn on whether this package happens to have a
// Definition registered for it.
//
// A recognized-but-invalid parameter is still rejected. That rejection
// uses ErrorInvalidRequestObject, not ErrorInvalidRequest, when source
// is extension.SourceRequestObject: the offending parameter came from
// inside a signed request object, not the outer form body, so JAR-6.2 is
// the applicable error family.
//
// Also runs Dependencies.AuthorizationCodeRARPolicy over any "authorization_details"
// the request carries, once it's passed structural validation — see
// RARPolicy's own doc comment for why this exists on top of the
// resource-owner grant step CompleteAuthorization already enforces. On
// success, params[authorizationDetailsParameter] is overwritten in place
// with the policy-narrowed value — params is the same map the caller
// (resolveAuthorizationParameters) goes on to persist as this PAR
// record's own Parameters, so this mutation is what makes the narrowed
// value the one a resource owner is ever shown.
func (s *Server) checkExtensions(ctx context.Context, client storage.RegisteredClient, params map[string]json.RawMessage, source extension.Source) (map[string]json.RawMessage, *Error) {
	values, err := s.cfg.Extensions.Parse(params, coreAuthorizationParameters, source)
	if err != nil {
		code := ErrorInvalidRequest
		if source == extension.SourceRequestObject {
			code = ErrorInvalidRequestObject
		}
		return nil, newError(code, 400, "request contains an invalid parameter", err)
	}
	requestedAuthorizationDetails, err := s.parseRequestedAuthorizationDetails(params)
	if err != nil {
		// RFC 9396 §5: a malformed authorization_details, or one of a
		// type this server doesn't support, is invalid_authorization_details.
		return nil, newError(ErrorInvalidAuthorizationDetails, 400, "authorization_details is invalid", err)
	}
	if len(requestedAuthorizationDetails) > 0 {
		granted, policyErr := s.applyRARPolicy(ctx, client, s.deps.AuthorizationCodeRARPolicy, "authorization_code", requestedAuthorizationDetails)
		if policyErr != nil {
			return nil, policyErr
		}
		params[authorizationDetailsParameter] = granted
	}
	return extension.AsParameters(values, s.cfg.Extensions.Definitions()...), nil
}

// validateAuthorizationParameters checks the FAPI-mandated authorization
// parameters (response_type, redirect_uri, PKCE, and scope if present)
// against client, and the core parameters' sizes
// (checkAuthorizationParameterSizes). It returns params on success with
// only an overlong ui_locales, claims_locales or display trimmed
// (boundPresentationPreferences); every other parameter is stored as-is
// for the authorization endpoint to interpret.
func (s *Server) validateAuthorizationParameters(params map[string]json.RawMessage, client storage.RegisteredClient) (map[string]json.RawMessage, *Error) {
	// RFC 6749 §4.1.2.1's unauthorized_client: a client with no
	// registered redirect URI (CIBA or client credentials only) can't
	// use the authorization code grant.
	if !client.AllowsAuthorizationCodeGrant() {
		return nil, newError(ErrorUnauthorizedClient, 400, "the client is not registered for the authorization code grant", nil)
	}
	if err := checkAuthorizationParameterSizes(params, client); err != nil {
		return nil, requestError(ErrorInvalidRequest, err)
	}
	boundPresentationPreferences(params)
	if err := s.checkResponseMode(params); err != nil {
		return nil, err
	}
	if err := validateResponseType(params); err != nil {
		return nil, err
	}

	redirectURI, err := jsonString(params, "redirect_uri")
	if err != nil {
		return nil, newError(ErrorInvalidRequest, 400, "redirect_uri is required", err)
	}
	if !client.HasRedirectURI(redirectURI) {
		return nil, newError(ErrorInvalidRequest, 400, "redirect_uri is not registered for this client", nil)
	}
	if _, err := s.parseRedirectURI(client, redirectURI); err != nil {
		return nil, newError(ErrorInvalidRequest, 400, "redirect_uri is not an acceptable redirect destination", err)
	}

	if err := validatePKCEParameters(params); err != nil {
		return nil, err
	}

	if _, _, err := requestedMaxAge(params); err != nil {
		return nil, newError(ErrorInvalidRequest, 400, "max_age must be a non-negative whole number of seconds", err)
	}
	if _, err := requestedPrompt(params); err != nil {
		return nil, requestError(ErrorInvalidRequest, err)
	}
	if err := validateClaimsParameter(params); err != nil {
		return nil, requestError(ErrorInvalidRequest, err)
	}
	if _, err := essentialACRValues(params); err != nil {
		return nil, requestError(ErrorInvalidRequest, err)
	}

	if err := s.checkPARScope(params, client); err != nil {
		return nil, err
	}

	return params, nil
}

// validateResponseType checks the request's response_type: present,
// and "code", the only response type this server supports.
func validateResponseType(params map[string]json.RawMessage) *Error {
	responseType, err := jsonString(params, "response_type")
	if err != nil || responseType == "" {
		return newError(ErrorInvalidRequest, 400, "response_type is required", err)
	}
	if responseType != "code" {
		// RFC 6749 §4.1.2.1.
		return newError(ErrorUnsupportedResponseType, 400, `response_type must be "code"`, nil)
	}
	return nil
}

// validatePKCEParameters checks the request's PKCE parameters (RFC 7636
// §4.3): a non-empty code_challenge, and code_challenge_method S256, the
// only method FAPI 2.0 allows.
func validatePKCEParameters(params map[string]json.RawMessage) *Error {
	codeChallenge, err := jsonString(params, "code_challenge")
	if err != nil {
		return newError(ErrorInvalidRequest, 400, "code_challenge is required", err)
	}
	if codeChallenge == "" {
		return newError(ErrorInvalidRequest, 400, "code_challenge must not be empty", nil)
	}
	codeChallengeMethod, err := jsonString(params, "code_challenge_method")
	if err != nil {
		return newError(ErrorInvalidRequest, 400, "code_challenge_method is required", err)
	}
	if _, err := pkce.ParseMethod(codeChallengeMethod); err != nil {
		return newError(ErrorInvalidRequest, 400, "code_challenge_method must be S256", err)
	}
	return nil
}

// verifyOptionalDPoPProof verifies the optional DPoP proof client
// presented to the PAR or backchannel authentication endpoint (RFC 9449
// §10) — proof of possession of the key, matching htm/htu, its own jti
// replay record — and, when Dependencies.Nonces is set, its nonce (§8).
// It returns the proof key's thumbprint, or "" when no proof was sent.
//
// A client registered storage.SenderConstrainMTLS gets "" whatever it
// sent, and its proof isn't looked at: the token endpoint ignores such
// a client's DPoP proofs (verifyTokenRequestBinding) and looks its
// codes and auth_req_ids up under no DPoP key (redeemAuthorizationCode,
// pollBackchannelAuthentication), so a request bound to the proof's key
// could never be redeemed. Ignoring the proof, rather than refusing
// it, is the token endpoint's own policy for such a client, and keeps
// one that attaches a DPoP header to every request it sends the
// authorization server (RFC 9449 §10.1) working.
//
// Both endpoints call it straight after client authentication, before
// the request object (or signed authentication request) is verified:
// verifying that records its single-use jti, so a nonce challenge
// issued after it would make the client's legitimate retry of the same
// signed request fail as a replay (§8 asks the client only to retry with
// the nonce, not to re-sign its request).
func (s *Server) verifyOptionalDPoPProof(ctx context.Context, client storage.RegisteredClient, proof string, endpoint, mtlsAlias fapi.URL, route EndpointRoute) (string, *Error) {
	if proof == "" || client.SenderConstrain() == storage.SenderConstrainMTLS {
		return "", nil
	}
	verified, err := s.dpop.verify(ctx, proof, endpoint, mtlsAlias, route)
	if err != nil {
		return "", err
	}
	return verified.Thumbprint.String(), nil
}

// mtlsClientDPoPJKTDescription is the error_description of the
// invalid_request refusing a dpop_jkt parameter from a client
// registered storage.SenderConstrainMTLS.
const mtlsClientDPoPJKTDescription = "dpop_jkt is not accepted from a client whose tokens are bound to its TLS client certificate"

// refuseDPoPJKTFromMTLSClient refuses, with invalid_request, a dpop_jkt
// parameter (RFC 9449 §10) in the validated parameters of client's
// pushed authorization or backchannel authentication request when
// client is registered storage.SenderConstrainMTLS. Its tokens are
// bound to its certificate, and the token endpoint looks its codes and
// auth_req_ids up under no DPoP key, so a request bound to the key
// dpop_jkt names could never be redeemed: the user would authenticate
// and consent for nothing.
func refuseDPoPJKTFromMTLSClient(client storage.RegisteredClient, params map[string]json.RawMessage) *Error {
	if _, declared := params["dpop_jkt"]; declared && client.SenderConstrain() == storage.SenderConstrainMTLS {
		return newError(ErrorInvalidRequest, 400, mtlsClientDPoPJKTDescription, nil)
	}
	return nil
}

// reconcileParDPoPBinding binds the pushed authorization request to the
// key of the optional DPoP proof presented alongside it (RFC 9449 §10),
// already verified by verifyOptionalDPoPProof — thumbprint is that
// proof's key thumbprint, or "" when the client sent no proof or is
// registered storage.SenderConstrainMTLS (whose dpop_jkt
// refuseDPoPJKTFromMTLSClient has already refused). With a proof, this
// server:
//   - rejects the request outright if an explicit dpop_jkt parameter
//     was also given and doesn't match the proof's key thumbprint, and
//   - otherwise derives an implicit dpop_jkt from the proof's own key
//     when the request carried none, so the resulting authorization
//     code ends up bound to whichever key the client actually
//     demonstrated possession of at PAR time — not just whichever key
//     later shows up at the token endpoint.
func reconcileParDPoPBinding(thumbprint string, params map[string]json.RawMessage) (map[string]json.RawMessage, *Error) {
	if thumbprint == "" {
		return params, nil
	}

	if declared, jsonErr := jsonString(params, "dpop_jkt"); jsonErr == nil && declared != "" {
		if declared != thumbprint {
			return nil, newError(ErrorInvalidRequest, 400, "dpop_jkt does not match the DPoP proof presented to the pushed authorization request endpoint", nil)
		}
		return params, nil
	}

	encoded, _ := json.Marshal(thumbprint) // marshaling a string cannot fail
	out := make(map[string]json.RawMessage, len(params)+1)
	for k, v := range params {
		out[k] = v
	}
	out["dpop_jkt"] = encoded
	return out, nil
}

// checkPARScope applies the registration before the request reaches storage.
func (s *Server) checkPARScope(params map[string]json.RawMessage, client storage.RegisteredClient) *Error {
	raw, present := params["scope"]
	if !present {
		return nil
	}
	scope, err := jsonStringValue(raw)
	if err != nil {
		return newError(ErrorInvalidRequest, 400, "scope must be a string", err)
	}
	if !s.cfg.IgnoreUnregisteredPARScopes {
		if err := s.validateScope(scope, client); err != nil {
			return newError(ErrorInvalidScope, 400, "scope is not valid for this client", err)
		}
		return nil
	}
	var allowed []string
	for value := range strings.SplitSeq(scope, " ") {
		if value == "" {
			continue
		}
		if !validation.ScopeToken(value) {
			return newError(ErrorInvalidScope, 400, "scope contains a malformed value", nil)
		}
		if s.clientAllowsScope(client, value) {
			allowed = append(allowed, value)
		}
	}
	switch {
	case len(allowed) > 0:
		params["scope"], _ = json.Marshal(strings.Join(allowed, " "))
	case requestsAuthorizationDetails(params):
		// Nothing of the scope is left, but the request still asks for
		// something: the scope is ignored whole, and the request goes on
		// as one that sent none (OpenID4VCI 1.0 §5.1.2).
		delete(params, "scope")
	default:
		return newError(ErrorInvalidScope, 400, "scope contains no permitted value", nil)
	}
	return nil
}

// requestsAuthorizationDetails reports whether params carries at least
// one authorization detail. By the time a request's scope is checked,
// checkExtensions has refused details that are malformed, of a type the
// client may not use, or none of which the policy grants.
func requestsAuthorizationDetails(params map[string]json.RawMessage) bool {
	var details []json.RawMessage
	return json.Unmarshal(params[authorizationDetailsParameter], &details) == nil && len(details) > 0
}

func (s *Server) validateScope(scope string, client storage.RegisteredClient) error {
	for _, tok := range strings.Fields(scope) {
		if !s.clientAllowsScope(client, tok) {
			return fmt.Errorf("scope %q is not permitted for this client", tok)
		}
	}
	return nil
}

// clientAllowsScope is the single choke point every scope check funnels
// through: client's own AllowedScopes, narrowed further by
// Config.OAuthOnly refusing "openid" universally — see its own doc
// comment. It runs where a grant is made (PAR, CIBA, client_credentials,
// IssueAccessToken) and again where tokens are later issued from a
// stored grant (the authorization code exchange, refresh, the CIBA token
// exchange; see checkGrantStillAllowed), since a registration or
// OAuthOnly can change in between. That's what keeps the openid-gated branches in token.go,
// refresh.go and backchannel_token.go from issuing an ID token or scope
// the current configuration no longer allows.
func (s *Server) clientAllowsScope(client storage.RegisteredClient, scope string) bool {
	if s.cfg.OAuthOnly && scope == "openid" {
		return false
	}
	return client.AllowsScope(scope)
}

// maxFormParameters and maxFormParameterBytes bound a FormRequest this
// package accepts from any caller — not only one built by
// FormRequestFromHTTP, whose own read limit (maxFormRequestBytes) a
// hand-built FormRequest never passes through. Every parameter's value
// can end up stored with the request or grant, so the bound belongs
// here. A real request carries a few dozen parameters at most.
// FormRequestFromHTTP, and BeginAuthorizationRequestFromHTTP for a
// query, also count against maxFormParameters while they parse
// (decodeFormParameters), refusing the parameter after the last before
// it is decoded, so a body of many tiny parameters never has them all
// built; the count here is what holds a hand-built FormRequest to it.
const (
	maxFormParameters     = 100
	maxFormParameterBytes = maxFormRequestBytes
)

// checkResponseMode refuses a response_mode this server won't answer
// in: under ProfileFAPISecurityWithMessageSigning, anything but "jwt" or
// "query.jwt" (JARM §2.3.4; the code flow's "jwt" default is
// "query.jwt"); otherwise anything but "query", the code flow's default
// (OAuth 2.0 Multiple Response Type Encoding Practices §2.1). These
// are what Metadata advertises. A request without one gets the
// profile's own.
func (s *Server) checkResponseMode(params map[string]json.RawMessage) *Error {
	if _, ok := params["response_mode"]; !ok {
		return nil
	}
	mode, err := jsonString(params, "response_mode")
	if err != nil {
		return newError(ErrorInvalidRequest, 400, "response_mode must be a string", err)
	}
	if s.cfg.Profile == ProfileFAPISecurityWithMessageSigning {
		if mode == "jwt" || mode == "query.jwt" {
			return nil
		}
		return newError(ErrorInvalidRequest, 400, `response_mode must be "jwt"`, nil)
	}
	if mode == "query" {
		return nil
	}
	return newError(ErrorInvalidRequest, 400, `response_mode must be "query"`, nil)
}

func formParametersToMap(params []FormParameter) (map[string]string, error) {
	if len(params) > maxFormParameters {
		return nil, fmt.Errorf("%d parameters, more than %d", len(params), maxFormParameters)
	}
	size := 0
	for _, p := range params {
		size += len(p.Name) + len(p.Value)
	}
	if size > maxFormParameterBytes {
		return nil, fmt.Errorf("parameters total %d bytes, more than %d", size, maxFormParameterBytes)
	}
	out := make(map[string]string, len(params))
	seen := make(map[string]struct{}, len(params))
	for _, p := range params {
		// RFC 6749 §3.1: "Request and response parameters MUST NOT be
		// included more than once" — an empty value included too, so
		// "client_id=&client_id=x" is refused rather than read as "x" by
		// one reader and as "" by another that takes the first value.
		if _, exists := seen[p.Name]; exists {
			return nil, fmt.Errorf("duplicate parameter %q", p.Name)
		}
		seen[p.Name] = struct{}{}
		if p.Value == "" {
			// RFC 6749 §3.1: "Parameters sent without a value MUST be
			// treated as if they were omitted from the request."
			continue
		}
		out[p.Name] = p.Value
	}
	return out, nil
}

// plainParamsToJSON converts the plain form parameters into the same
// map[string]json.RawMessage shape a verified request object's
// Parameters would have, excluding the client-authentication parameters
// that aren't authorization request parameters.
func plainParamsToJSON(params map[string]string) map[string]json.RawMessage {
	out := make(map[string]json.RawMessage, len(params))
	for k, v := range params {
		if k == "client_assertion" || k == "client_assertion_type" || k == "request" {
			continue
		}
		if k == authorizationDetailsParameter {
			// RFC 9396 §2: a plain "authorization_details" parameter's
			// value is itself JSON array text, unlike every other plain
			// parameter here, which is a bare string re-wrapped as a JSON
			// string claim below. Storing it as a raw message keeps its
			// shape identical to what a signed request object's own
			// "authorization_details" claim decodes to, so
			// parseRequestedAuthorizationDetails/RARRegistry.Parse never
			// need to know which path a request arrived by. Malformed
			// JSON here, a second value after the array included, is
			// caught by RARRegistry.Parse, not here.
			out[k] = json.RawMessage(v)
			continue
		}
		encoded, _ := json.Marshal(v) // marshaling a string cannot fail
		out[k] = encoded
	}
	return out
}

func jsonString(params map[string]json.RawMessage, key string) (string, error) {
	raw, ok := params[key]
	if !ok {
		return "", fmt.Errorf("missing %q", key)
	}
	return jsonStringValue(raw)
}

// optionalJSONString is jsonString for a parameter that may be absent:
// "" when it is, and an error only when it is present and not a string.
func optionalJSONString(params map[string]json.RawMessage, key string) (string, error) {
	if _, ok := params[key]; !ok {
		return "", nil
	}
	return jsonString(params, key)
}

func jsonStringValue(raw json.RawMessage) (string, error) {
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", fmt.Errorf("must be a string: %w", err)
	}
	return s, nil
}

func (s *Server) parFail(ctx context.Context, clientID fapi.ClientID, err *Error) (PushAuthorizationResult, error) {
	s.auditFailure(ctx, AuditEventPushAuthorizationRequest, clientID, auditedGrant{}, err)
	return PushAuthorizationResult{}, err
}

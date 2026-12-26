package server

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/extension"
	"go.idfoundry.dev/fapigo/internal/redact"
	"go.idfoundry.dev/fapigo/internal/requestobject"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/storage"
)

// coreBackchannelAuthenticationParameters are the standard CIBA
// backchannel authentication request parameters this package
// understands natively — excluded from Config.Extensions'
// unregistered-parameter check, mirroring coreAuthorizationParameters
// for PAR.
var coreBackchannelAuthenticationParameters = map[string]struct{}{
	"scope": {}, "login_hint": {}, "login_hint_token": {}, "id_token_hint": {},
	"acr_values": {}, "binding_message": {}, "client_notification_token": {},
	"requested_expiry": {}, "dpop_jkt": {},

	// claims (OIDC Core §5.5) mirrors coreAuthorizationParameters'
	// handling of the same parameter for PAR — see
	// BeginBackchannelAuthentication's own use of parseRequestedClaimNames.
	"claims": {},

	// authorization_details (RFC 9396 §2) mirrors coreAuthorizationParameters'
	// handling of the same parameter for PAR — see checkBackchannelExtensions'
	// own use of parseRequestedAuthorizationDetails.
	"authorization_details": {},
}

// BackchannelAuthenticationAction is a closed sum type returned by
// BeginBackchannelAuthentication, mirroring AuthorizationAction for the
// browser-based flow.
//
// Its variants are BackchannelInteractionRequired and
// BackchannelAuthenticationLocalError; switch on the concrete type.
type BackchannelAuthenticationAction interface {
	backchannelAuthenticationAction()
}

// BackchannelInteractionRequired means the embedding application must
// authenticate (and obtain consent from) the end user out-of-band
// before this request can be decided. Handle must be passed back to
// CompleteBackchannelAuthentication once that concludes. It prints and
// logs with its Handle and AuthReqID as [REDACTED].
type BackchannelInteractionRequired struct {
	Handle    BackchannelAuthenticationHandle
	AuthReqID AuthReqID
	ExpiresIn time.Duration

	// Interval is the minimum time the client must wait between token
	// endpoint polls (CIBA §7.3's "interval").
	Interval time.Duration

	Interaction BackchannelInteractionRequest
}

// Discriminator for BackchannelAuthenticationAction — deliberately empty.
func (BackchannelInteractionRequired) backchannelAuthenticationAction() {}

// WriteJSON writes a as a complete CIBA §7.3 backchannel
// authentication response (the successful authentication request
// acknowledgement) to w: the "application/json" Content-Type,
// HTTP 200, and a {"auth_req_id": ..., "expires_in": ..., "interval": ...}
// body. Every a BeginBackchannelAuthentication returns as this
// action is safe to pass here.
//
// Must be called before anything else writes to w — like every
// http.ResponseWriter header/status call, it has no effect once a
// prior write has already sent the response's status line.
func (a BackchannelInteractionRequired) WriteJSON(w http.ResponseWriter) {
	// auth_req_id redeems the tokens: RFC 6749 §5.1's caching rule for
	// "credentials, or other sensitive information".
	setNoStore(w)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	// Encoding a string and two ints cannot fail.
	_ = json.NewEncoder(w).Encode(struct {
		AuthReqID string `json:"auth_req_id"`
		ExpiresIn int64  `json:"expires_in"`
		Interval  int64  `json:"interval"`
	}{
		AuthReqID: a.AuthReqID.String(),
		ExpiresIn: int64(a.ExpiresIn / time.Second),
		Interval:  int64(a.Interval / time.Second),
	})
}

// BackchannelAuthenticationLocalError means the caller must report an
// error rather than issue an auth_req_id — CIBA has no redirect to
// carry an error in, so (unlike LocalErrorResponse's browser-flow
// contrast with a redirect) this is simply this method's one error
// shape.
type BackchannelAuthenticationLocalError struct {
	Error *Error
}

// Discriminator for BackchannelAuthenticationAction — deliberately empty.
func (BackchannelAuthenticationLocalError) backchannelAuthenticationAction() {}

// BeginBackchannelAuthenticationRequest is the input to
// Server.BeginBackchannelAuthentication.
type BeginBackchannelAuthenticationRequest struct {
	HTTP FormRequest

	// DPoPProofs is every "DPoP" header value the request carried, in
	// receipt order — see AuthorizationCodeExchangeRequest.DPoPProofs'
	// own doc comment for why this is a slice, not a single string.
	// Optional, mirroring PushAuthorizationRequest.DPoPProofs — see
	// reconcileBackchannelDPoPBinding. As there, a proof from a client
	// registered storage.SenderConstrainMTLS is ignored, never binding the
	// auth_req_id to its key, and such a client's dpop_jkt parameter is
	// refused with invalid_request.
	DPoPProofs []string

	// ClientAttestations/ClientAttestationPoPs mirror
	// AuthorizationCodeExchangeRequest's own fields — see its doc
	// comment.
	ClientAttestations    []string
	ClientAttestationPoPs []string

	// PeerCertificate is the TLS client certificate presented on the
	// connection this request arrived on, if any — required when the
	// client authenticates via ClientAuthMethodSelfSignedTLSClientAuth
	// or ClientAuthMethodTLSClientAuth (RFC 8705 §2), mirroring
	// PushAuthorizationRequest.PeerCertificate.
	PeerCertificate *x509.Certificate
}

// BeginBackchannelAuthentication authenticates the client, verifies its
// signed backchannel authentication request (FAPI-CIBA always requires
// one — there is no plain-parameter path, unlike PAR), validates it
// against the client's registration, and persists it for the
// embedder's own out-of-band authentication component to later decide
// via CompleteBackchannelAuthentication. A client that no algorithm can
// be chosen for to sign its ID token (see AlgorithmPolicy.IDToken) is
// refused with server_error, before its end user is asked anything. With
// Dependencies.BackchannelInbox set, it refuses a request that would
// leave its end user more pending requests than
// Limits.MaxPendingBackchannelAuthenticationRequests allows, or more
// from its client than MaxPendingBackchannelAuthenticationRequestsPerClient,
// with access_denied.
func (s *Server) BeginBackchannelAuthentication(ctx context.Context, req BeginBackchannelAuthenticationRequest) (BackchannelAuthenticationAction, error) {
	if s.cfg.Endpoints.BackchannelAuthentication.IsZero() {
		return s.backchannelBeginFail(ctx, "", newError(ErrorServerError, 500, "backchannel authentication is not configured", nil)), nil
	}

	// A "resource" outside the signed request is ignored, as every
	// other parameter there is; only the request object's own counts.
	formParams, _ := s.takeResourceParameters(req.HTTP.Parameters)
	params, err := formParametersToMap(formParams)
	if err != nil {
		return s.backchannelBeginFail(ctx, "", newError(ErrorInvalidRequest, 400, "the request's parameters are duplicated, too many, or too large", err)), nil
	}
	// Under Config.CIBAEndpointURLAudiences, CIBA Core 1.0 §7.1's widened
	// audiences for this endpoint: "the OP MUST accept its Issuer
	// Identifier, Token Endpoint URL, or Backchannel Authentication
	// Endpoint URL" — the OIDF conformance suite names this endpoint's
	// URL here, or, for the second client of fapi-ciba-id1/-refresh-token,
	// the token endpoint's. Without it, the issuer alone (see
	// acceptableClientAssertionAudiences).
	client, dpopProof, authn, authErr := s.authenticateRequest(ctx, params, requestCredentials{
		PeerCertificate: req.PeerCertificate, DPoPProofs: req.DPoPProofs, ClientAttestations: req.ClientAttestations, ClientAttestationPoPs: req.ClientAttestationPoPs,
	},
		[]fapi.URL{s.cfg.Endpoints.BackchannelAuthentication, s.cfg.Endpoints.Token},
		[]fapi.URL{s.cfg.MTLSEndpoints.BackchannelAuthentication, s.cfg.MTLSEndpoints.Token})
	if authErr != nil {
		return s.backchannelBeginFail(ctx, "", authErr), nil
	}
	// Before the signed authentication request, which records its jti:
	// see verifyOptionalDPoPProof. A client authenticating with its
	// certificate calls the mTLS alias (RFC 8705 §5), and its proof names
	// that URL, as at PAR and the token endpoint: req.HTTP.EndpointRoute
	// says which of the two received it.
	dpopThumbprint, dpopErr := s.verifyOptionalDPoPProof(ctx, client, dpopProof, s.cfg.Endpoints.BackchannelAuthentication, s.cfg.MTLSEndpoints.BackchannelAuthentication, req.HTTP.EndpointRoute)
	if dpopErr != nil {
		return s.backchannelBeginFail(ctx, client.ID(), dpopErr), nil
	}

	verified, resolveErr := s.resolveBackchannelAuthenticationParameters(ctx, params, client)
	if resolveErr != nil {
		return s.backchannelBeginFail(ctx, client.ID(), resolveErr), nil
	}

	validated, validateErr := s.validateBackchannelAuthenticationRequest(ctx, verified, client)
	if validateErr != nil {
		return s.backchannelBeginFail(ctx, client.ID(), validateErr), nil
	}
	// validateBackchannelAuthenticationParameters requires the openid
	// scope, so the request leads to an ID token: a client that no
	// signing algorithm can be chosen for, or whose encryption pair the
	// server doesn't encrypt with, is refused before its end user is
	// asked anything. Both are checked again when the ID token is issued,
	// as the client's registration may change in between.
	if idTokenErr := s.checkIDTokenAlgorithms(client); idTokenErr != nil {
		return s.backchannelBeginFail(ctx, client.ID(), idTokenErr), nil
	}

	subjects, subjectErr := s.backchannelSubjects(ctx, client, validated.params)
	requiredSubject, requiredInternal := subjects.required, subjects.internal
	if subjectErr != nil {
		return s.backchannelBeginFail(ctx, client.ID(), subjectErr), nil
	}

	if jktErr := refuseDPoPJKTFromMTLSClient(client, validated.params); jktErr != nil {
		return s.backchannelBeginFail(ctx, client.ID(), jktErr), nil
	}
	dpopJKT, bindErr := reconcileBackchannelDPoPBinding(dpopThumbprint, validated.params)
	if bindErr != nil {
		return s.backchannelBeginFail(ctx, client.ID(), bindErr), nil
	}

	interaction, err := s.backchannelInteraction(client, validated.params, validated.resources)
	if err != nil {
		return s.backchannelBeginFail(ctx, client.ID(), newError(ErrorServerError, 500, "validated extension parameters could not be read back", err)), nil
	}
	interaction.RequiredSubject = requestRecord{RequiredSubject: requiredSubject, RequiredInternalSubject: requiredInternal}.requiredSubjectForApplication()
	resolvedSubject, resolveSubjectErr := s.resolveBackchannelSubject(ctx, client.ID(), interaction.Hints, subjects.resolverMust)
	if resolveSubjectErr != nil {
		return s.backchannelBeginFail(ctx, client.ID(), resolveSubjectErr), nil
	}
	about := auditedGrant{subject: resolvedSubject}

	authReqIDRaw, err := generateAuthReqID(s.deps.Random)
	if err != nil {
		return s.backchannelBeginFailFor(ctx, client.ID(), about, newError(ErrorServerError, 500, "failed to generate auth_req_id", err)), nil
	}
	handleRaw, err := generateBackchannelAuthenticationHandle(s.deps.Random)
	if err != nil {
		return s.backchannelBeginFailFor(ctx, client.ID(), about, newError(ErrorServerError, 500, "failed to generate backchannel authentication handle", err)), nil
	}

	now := s.deps.Clock.Now()
	lifetime := s.backchannelAuthenticationLifetime(validated.params)
	expiresAt := now.Add(lifetime)

	// deliveryMode/notificationToken mirror client's own registered
	// BackchannelTokenDeliveryMode exactly — validateBackchannelAuthenticationParameters
	// already enforced that a "ping" client's request carries
	// client_notification_token and a "poll" client's doesn't, so
	// there's nothing left to branch on here beyond which value to
	// persist.
	deliveryMode := "poll"
	var notificationToken fapi.Secret
	var authReqIDForNotification string
	if client.BackchannelTokenDeliveryMode() == storage.BackchannelTokenDeliveryModePing {
		deliveryMode = "ping"
		tokenValue, _ := jsonStringValue(validated.params["client_notification_token"])
		notificationToken = fapi.NewSecret(tokenValue)
		// Retained in the clear (unlike AuthReqIDHash) only under ping —
		// CIBA §10.2 requires the notification body to carry this value
		// back later, so it can't be digest-only here, the same
		// exception ClientNotificationToken's own doc comment explains.
		authReqIDForNotification = authReqIDRaw
	}

	essentialACR, _ := essentialACRValues(validated.params)
	request, err := s.encodeRequestRecord(requestRecord{Parameters: validated.params, TokenClaims: validated.tokenClaims, DPoPJKT: dpopJKT, ExpiresAt: &expiresAt, EssentialACRValues: essentialACR, RequiredSubject: requiredSubject, RequiredInternalSubject: requiredInternal, ResolvedSubject: resolvedSubject, Resources: validated.resources, ClientInstanceKey: authn.InstanceKey})
	if err != nil {
		return s.backchannelBeginFailFor(ctx, client.ID(), about, newError(ErrorServerError, 500, "failed to encode backchannel authentication request", err)), nil
	}
	if storeErr := s.storeBackchannelRequest(ctx, handleRaw, resolvedSubject, storage.NewBackchannelAuthentication{
		AuthReqIDHash:           backchannelAuthReqIDHash(s.cfg.Issuer.String(), authReqIDRaw, authn.InstanceKey, dpopJKT),
		AuthReqID:               authReqIDForNotification,
		HandleHash:              sha256.Sum256([]byte(handleRaw)),
		ClientID:                client.ID(),
		Request:                 request,
		DeliveryMode:            deliveryMode,
		ClientNotificationToken: notificationToken,
		PollInterval:            s.cfg.Limits.BackchannelAuthenticationPollInterval,
		ExpiresAt:               expiresAt,
	}); storeErr != nil {
		return s.backchannelBeginFailFor(ctx, client.ID(), about, storeErr), nil
	}

	action := BackchannelInteractionRequired{
		Handle:      BackchannelAuthenticationHandle{value: redact.MakeHandle(handleRaw)},
		AuthReqID:   AuthReqID{value: redact.MakeHandle(authReqIDRaw)},
		ExpiresIn:   lifetime,
		Interval:    s.cfg.Limits.BackchannelAuthenticationPollInterval,
		Interaction: interaction,
	}
	s.auditDetailed(ctx, AuditEventBeginBackchannelAuthentication, client.ID(), AuditOutcomeSuccess, "", auditDetails{grant: about, keys: auditKeys{client: clientKey(authn)}})
	return action, nil
}

// verifiedBackchannelRequest is a backchannel authentication request's
// parameters, once its signature has been verified — the CIBA
// counterpart of the (map[string]json.RawMessage, map[string]json.RawMessage)
// pair resolveAuthorizationParameters returns for PAR.
type verifiedBackchannelRequest struct {
	params      map[string]json.RawMessage
	tokenClaims map[string]json.RawMessage
	// resources are the request object's RFC 8707 resource indicators:
	// as named by resolveBackchannelAuthenticationParameters, and
	// checked (checkRequestedResources) once
	// validateBackchannelAuthenticationRequest returns them.
	resources []string
}

// resolveBackchannelAuthenticationParameters verifies the request's
// signed backchannel authentication request object — FAPI-CIBA always
// requires one (confirmed by the OIDF FAPI-CIBA-ID1 conformance suite's
// own EnsureBackchannelAuthorizationRequestWithoutRequestFails negative
// test), unlike PAR's request object, whose signing is profile-dependent.
//
// Every rejection below uses ErrorInvalidRequest, never
// ErrorInvalidRequestObject: unlike PAR/authorize, where a malformed
// request object gets RFC 9101's own JAR-6.2 error family (see
// checkExtensions' own doc comment), CIBA Core 1.0 §13 defines no
// separate "invalid_request_object" error at all — every one of its
// request-object-related negative tests
// (AbstractFAPICIBAID1EnsureSendingInvalidBackchannelAuthorizationRequest,
// confirmed by disassembling its own checkErrorFromBackchannelAuthorizationRequestResponse)
// uniformly expects plain invalid_request, regardless of which claim
// is missing or malformed. The one exception is a client not permitted
// to use CIBA at all, checked first so it applies whether or not a
// request object was sent: that is a property of the client, not the
// request, and §13 gives it its own code — unauthorized_client, "The
// Client is not authorized to use this authentication flow" (§13's own
// example response is exactly this case). A client registered for ping
// delivery while Dependencies.BackchannelNotifier declines
// notifications gets the same code: its notification would never be
// sent.
func (s *Server) resolveBackchannelAuthenticationParameters(ctx context.Context, params map[string]string, client storage.RegisteredClient) (verifiedBackchannelRequest, *Error) {
	alg, permitted := client.BackchannelAuthenticationRequestAlgorithm()
	if !permitted {
		return verifiedBackchannelRequest{}, newError(ErrorUnauthorizedClient, 400, "client is not permitted to use CIBA", nil)
	}
	if client.BackchannelTokenDeliveryMode() == storage.BackchannelTokenDeliveryModePing && !s.backchannelPingSupported() {
		return verifiedBackchannelRequest{}, newError(ErrorUnauthorizedClient, 400, "client is registered for ping delivery, which this server doesn't support", nil)
	}

	requestParam, ok := params["request"]
	if !ok || requestParam == "" {
		return verifiedBackchannelRequest{}, newError(ErrorInvalidRequest, 400, "a signed backchannel authentication request is required", nil)
	}
	if !s.cfg.Algorithms.BackchannelAuthenticationRequest.Contains(alg) {
		return verifiedBackchannelRequest{}, newError(ErrorInvalidRequest, 400, "backchannel authentication request algorithm is not permitted", nil)
	}

	obj, err := requestobject.Parse(requestParam)
	if err != nil {
		return verifiedBackchannelRequest{}, newError(ErrorInvalidRequest, 400, "malformed backchannel authentication request", err)
	}

	candidates, err := s.resolveClientKeys(ctx, client.ID(), keys.BackchannelAuthenticationRequestVerification, alg, obj.KeyID())
	if err != nil {
		return verifiedBackchannelRequest{}, unresolvedClientKeysError(ctx, err, newError(ErrorInvalidRequest, 400, "no matching client key", err))
	}

	policy := requestobject.VerifyPolicy{
		ExpectedClientID: client.ID().String(),
		ExpectedAudience: s.cfg.Issuer.String(),
		Algorithm:        alg,
		Now:              s.deps.Clock.Now(),
		MaxLifetime:      s.cfg.Limits.MaxBackchannelAuthenticationRequestLifetime,
		MaxClockSkew:     s.cfg.Limits.MaxClockSkew,
		Replay:           s.clientSignedJWTReplayChecker(client.ID()),
		// Unlike PAR's request object (single-use via its own
		// request_uri wrapper — see requestobject.VerifyPolicy.Replay's
		// own doc comment for why nbf/jti are optional there), a CIBA
		// backchannel authentication request has no such wrapper of its
		// own, so the OIDF FAPI-CIBA-ID1 conformance suite mandates all
		// three unconditionally (nbf/jti already; iat confirmed by its
		// own EnsureRequestObjectMissingIatFails negative test).
		RequireNotBefore: true,
		RequireJTI:       true,
		RequireIssuedAt:  true,
	}
	verified, err := verifyWithCandidates(candidates, func(pub crypto.PublicKey) (requestobject.VerifiedObject, error) {
		return obj.Verify(ctx, pub, policy)
	})
	if err != nil {
		return verifiedBackchannelRequest{}, storeFailure(ctx, err, "failed to check backchannel authentication request replay", newError(ErrorInvalidRequest, 400, "backchannel authentication request verification failed", err))
	}
	// CIBA Core §13 has no invalid_request_object: a malformed member of
	// the signed request is invalid_request, as everywhere on this path.
	if err := checkParameterTypes(verified.Parameters, backchannelParameterTypes); err != nil {
		return verifiedBackchannelRequest{}, requestError(ErrorInvalidRequest, err)
	}
	resources, resourceErr := s.resourcesFromParameters(verified.Parameters)
	if resourceErr != nil {
		return verifiedBackchannelRequest{}, resourceErr
	}
	tokenClaims, checkErr := s.checkBackchannelExtensions(ctx, client, verified.Parameters)
	if checkErr != nil {
		return verifiedBackchannelRequest{}, checkErr
	}
	return verifiedBackchannelRequest{params: verified.Parameters, tokenClaims: tokenClaims, resources: resources}, nil
}

// checkBackchannelExtensions is checkExtensions' CIBA counterpart —
// same Config.Extensions registry, its own core-parameter allow-list,
// and the same Dependencies.CIBARARPolicy narrowing (see
// checkExtensions' own doc comment for the shared mechanism — params is
// mutated in place the same way).
func (s *Server) checkBackchannelExtensions(ctx context.Context, client storage.RegisteredClient, params map[string]json.RawMessage) (map[string]json.RawMessage, *Error) {
	values, err := s.cfg.Extensions.Parse(params, coreBackchannelAuthenticationParameters, extension.SourceRequestObject)
	if err != nil {
		return nil, newError(ErrorInvalidRequest, 400, "request contains an invalid parameter", err)
	}
	requestedAuthorizationDetails, err := s.parseRequestedAuthorizationDetails(params)
	if err != nil {
		// RFC 9396 §5.
		return nil, newError(ErrorInvalidAuthorizationDetails, 400, "authorization_details is invalid", err)
	}
	if len(requestedAuthorizationDetails) > 0 {
		granted, policyErr := s.applyRARPolicy(ctx, client, s.deps.CIBARARPolicy, requestedAuthorizationDetails)
		if policyErr != nil {
			return nil, newError(ErrorInvalidAuthorizationDetails, 400, "authorization_details is not permitted for this client", policyErr)
		}
		params[authorizationDetailsParameter] = granted
	}
	return extension.AsParameters(values, s.cfg.Extensions.Definitions()...), nil
}

// validateBackchannelAuthenticationRequest is
// validateBackchannelAuthenticationParameters, then
// checkRequestedResources for the resource indicators the request
// object named, which it returns checked.
func (s *Server) validateBackchannelAuthenticationRequest(ctx context.Context, verified verifiedBackchannelRequest, client storage.RegisteredClient) (verifiedBackchannelRequest, *Error) {
	validated, err := s.validateBackchannelAuthenticationParameters(verified, client)
	if err != nil {
		return verifiedBackchannelRequest{}, err
	}
	validated.resources, err = s.checkRequestedResources(ctx, client, verified.resources)
	if err != nil {
		return verifiedBackchannelRequest{}, err
	}
	return validated, nil
}

// validateBackchannelAuthenticationParameters checks the core
// parameters' sizes (checkBackchannelParameterSizes) first, then the
// CIBA-mandated parameters (scope and exactly one identity hint) against
// client, plus client_notification_token (see
// validateClientNotificationToken), binding_message and
// requested_expiry.
func (s *Server) validateBackchannelAuthenticationParameters(verified verifiedBackchannelRequest, client storage.RegisteredClient) (verifiedBackchannelRequest, *Error) {
	params := verified.params
	if err := checkBackchannelParameterSizes(params, client); err != nil {
		return verifiedBackchannelRequest{}, requestError(ErrorInvalidRequest, err)
	}

	scopeRaw, ok := params["scope"]
	if !ok {
		return verifiedBackchannelRequest{}, newError(ErrorInvalidRequest, 400, "scope is required", nil)
	}
	scope, err := jsonStringValue(scopeRaw)
	if err != nil {
		return verifiedBackchannelRequest{}, newError(ErrorInvalidRequest, 400, "scope must be a string", err)
	}
	if err := s.validateScope(scope, client); err != nil {
		return verifiedBackchannelRequest{}, newError(ErrorInvalidScope, 400, "scope is not valid for this client", err)
	}
	// CIBA is an OpenID Connect authentication flow: the request is for
	// an ID token, so it has to ask for one (CIBA §7.1, "scope" — the
	// openid scope value MUST be included).
	if !slices.Contains(strings.Fields(scope), "openid") {
		return verifiedBackchannelRequest{}, newError(ErrorInvalidScope, 400, "scope must include openid", nil)
	}

	if hintErr := validateBackchannelHints(params); hintErr != nil {
		return verifiedBackchannelRequest{}, hintErr
	}

	if validateErr := validateClientNotificationToken(params, client); validateErr != nil {
		return verifiedBackchannelRequest{}, validateErr
	}
	if err := validateClaimsParameter(params); err != nil {
		return verifiedBackchannelRequest{}, requestError(ErrorInvalidRequest, err)
	}
	if _, err := essentialACRValues(params); err != nil {
		return verifiedBackchannelRequest{}, requestError(ErrorInvalidRequest, err)
	}

	if bindingErr := validateBindingMessage(params, s.cfg.RequireBindingMessage); bindingErr != nil {
		return verifiedBackchannelRequest{}, bindingErr
	}
	if _, _, err := requestedExpiry(params); err != nil {
		return verifiedBackchannelRequest{}, requestError(ErrorInvalidRequest, err)
	}

	return verified, nil
}

// validateBackchannelHints checks params carries exactly one identity
// hint (CIBA §7.1): login_hint, login_hint_token or id_token_hint.
func validateBackchannelHints(params map[string]json.RawMessage) *Error {
	hints := 0
	for _, name := range [...]string{"login_hint", "login_hint_token", "id_token_hint"} {
		raw, ok := params[name]
		if !ok {
			continue
		}
		// The hint must be a non-empty string: one that isn't (a number,
		// an object, "") would otherwise count as the one hint here but
		// reach the application as no hint at all
		// (backchannelInteractionRequestFrom keeps only string values).
		if v, err := jsonStringValue(raw); err != nil || v == "" {
			return newError(ErrorInvalidRequest, 400, name+" must be a non-empty string", err)
		}
		hints++
	}
	if hints != 1 {
		return newError(ErrorInvalidRequest, 400, "exactly one of login_hint, login_hint_token, or id_token_hint is required", nil)
	}
	return nil
}

// validateBindingMessage checks params' binding_message, if any, is a
// string the authentication device can show (CIBA §7.1), and that there
// is one when required (Config.RequireBindingMessage). A required one
// must also show something: an empty, whitespace-only or invisible
// message gives the user nothing to compare with the consumption
// device, so it's refused as invalid_binding_message (CIBA §13), like
// any other message this server can't display faithfully.
func validateBindingMessage(params map[string]json.RawMessage, required bool) *Error {
	raw, ok := params["binding_message"]
	if !ok {
		if required {
			return newError(ErrorInvalidRequest, 400, "binding_message is required", nil)
		}
		return nil
	}
	bindingMessage, err := jsonStringValue(raw)
	if err != nil {
		return newError(ErrorInvalidRequest, 400, "binding_message must be a string", err)
	}
	if !isAcceptableBindingMessage(bindingMessage) {
		return newError(ErrorInvalidBindingMessage, 400, "binding_message is not acceptable", nil)
	}
	if required && !hasVisibleContent(bindingMessage) {
		return newError(ErrorInvalidBindingMessage, 400, "binding_message must have visible content", nil)
	}
	return nil
}

// validateClientNotificationToken checks client_notification_token's
// presence against exactly what client's own registered
// BackchannelTokenDeliveryMode requires (CIBA §7.1: required for
// ping/push, meaningless for poll, so ignored and dropped there) — push
// itself is never supported,
// since storage.BackchannelTokenDeliveryMode has no value for it.
func validateClientNotificationToken(params map[string]json.RawMessage, client storage.RegisteredClient) *Error {
	notificationTokenRaw, hasNotificationToken := params["client_notification_token"]
	switch client.BackchannelTokenDeliveryMode() {
	case storage.BackchannelTokenDeliveryModePoll:
		// CIBA Core §7.1 requires it only for ping and push, and nothing
		// forbids it for poll, where nothing uses it: it's dropped, so a
		// bearer credential that will never be presented isn't stored.
		delete(params, "client_notification_token")
	case storage.BackchannelTokenDeliveryModePing:
		if !hasNotificationToken {
			return newError(ErrorInvalidRequest, 400, "client_notification_token is required for a client registered for ping delivery", nil)
		}
		notificationToken, err := jsonStringValue(notificationTokenRaw)
		if err != nil {
			return newError(ErrorInvalidRequest, 400, "client_notification_token must be a string", err)
		}
		if !isClientNotificationToken(notificationToken) {
			return newError(ErrorInvalidRequest, 400, "client_notification_token must be a bearer token of at most 1024 characters, with at least 22 before its '=' padding and at most two '='", nil)
		}
	}
	return nil
}

// maxClientNotificationTokenLength is CIBA §7.1's limit on
// client_notification_token. It counts the whole token, padding
// included.
const maxClientNotificationTokenLength = 1024

// minClientNotificationTokenLength is the fewest characters a
// client_notification_token may have before its '=' padding. It is a
// length floor, not an entropy measurement: CIBA §7.1 makes the client
// responsible for the token's 128 bits of entropy, which this server
// can't measure. What it can do is refuse a token too short to hold
// them: a b64token character carries at most about 6.1 bits, so 21
// carry less than 128, while 22 base64 characters carry 132. Padding
// carries none, so it doesn't count. A token that passes may still be
// weak (22 hex digits carry 88 bits), but one that fails can't meet
// §7.1, and the ping callback is authenticated by nothing else, so a
// guessable token would let anyone send the client pings.
const minClientNotificationTokenLength = 22

// maxClientNotificationTokenPadding is the most '=' a
// client_notification_token may end with. Base64 pads with at most two;
// RFC 6750 §2.1's syntax allows any number, but more than two pad
// nothing.
const maxClientNotificationTokenPadding = 2

// isClientNotificationToken reports whether token is a
// client_notification_token this server accepts: at most CIBA §7.1's
// 1024 characters in all, at least minClientNotificationTokenLength of
// them before its '=' padding, at most maxClientNotificationTokenPadding
// '=', and with the syntax of a Bearer credential (RFC 6750 §2.1,
// b64token: 1*( ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" )
// *"="). The server sends it back as an Authorization header at ping
// time, so a token outside that syntax could inject into the
// notification request.
func isClientNotificationToken(token string) bool {
	if len(token) > maxClientNotificationTokenLength {
		return false
	}
	body := strings.TrimRight(token, "=")
	if len(token)-len(body) > maxClientNotificationTokenPadding {
		return false
	}
	if len(body) < minClientNotificationTokenLength {
		return false
	}
	for i := 0; i < len(body); i++ {
		c := body[i]
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		case strings.IndexByte("-._~+/", c) >= 0:
		default:
			return false
		}
	}
	return true
}

// maxBindingMessageLength bounds a binding_message to something a real
// display surface (a push notification, an SMS, a small screen) can
// show in full at a glance — CIBA §7.1's own examples are short codes
// like "W4SCT"; nothing about the protocol calls for a message that
// can't be read in one look. Chosen generously above ordinary usage,
// not tuned to any specific test input.
const maxBindingMessageLength = 100

// isAcceptableBindingMessage reports whether msg is a binding_message
// (CIBA §7.1) this server can display to an end user faithfully and in
// full — the short, human-scannable identifier CIBA's transaction-
// interlocking model depends on, not an arbitrary string. CIBA §13
// explicitly gives an AS invalid_binding_message to reject one it
// considers unacceptable, rather than accepting whatever a client sends
// and hoping its own display surface can render it. Only length,
// control/line-separator characters and format characters are checked
// — a display surface can't safely render a value spanning multiple
// lines or embedding control codes, and Unicode format characters
// (category Cf: the bidi controls U+202A-U+202E and U+2066-U+2069, and
// zero-width characters such as U+200B-U+200F and U+2060) can reorder
// or hide what the authentication device shows, so the user wouldn't
// see the message the consumption device does. That also refuses an
// emoji sequence joined with U+200D; ordinary punctuation, single emoji
// with their modifiers, and non-Latin scripts are all fine and remain
// accepted.
//
// The other default-ignorable code points Unicode lists
// (Other_Default_Ignorable_Code_Point) are refused for the same
// reason: a display renders them as nothing. They include the Hangul
// fillers (U+115F, U+1160, U+3164, U+FFA0), which Unicode classes as
// letters, so a message made of them would otherwise pass as visible.
// Modern Korean text is written in precomposed syllables and doesn't
// need them.
func isAcceptableBindingMessage(msg string) bool {
	if utf8.RuneCountInString(msg) > maxBindingMessageLength {
		return false
	}
	for _, r := range msg {
		if unicode.IsControl(r) || r == '\u2028' || r == '\u2029' || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r) {
			return false
		}
	}
	return true
}

// brailleBlank is U+2800 BRAILLE PATTERN BLANK, a symbol that displays
// as an empty cell.
const brailleBlank = '\u2800'

// hasVisibleContent reports whether msg has a character that shows up
// on a display: a letter, digit, punctuation mark or symbol. Spaces,
// combining marks and the blank Braille pattern on their own don't.
func hasVisibleContent(msg string) bool {
	for _, r := range msg {
		if r != brailleBlank && unicode.In(r, unicode.L, unicode.N, unicode.P, unicode.S) {
			return true
		}
	}
	return false
}

// reconcileBackchannelDPoPBinding is reconcileParDPoPBinding's CIBA
// counterpart: a DPoP proof at the backchannel authentication endpoint
// is optional, exactly like PAR — see Open Question 1 in this feature's
// design plan for why this mirrors PAR rather than the token endpoint's
// always-required proof. thumbprint is the key thumbprint of the proof
// verifyOptionalDPoPProof already verified, or "" when there was none or
// the client is registered storage.SenderConstrainMTLS, whose dpop_jkt
// refuseDPoPJKTFromMTLSClient has already refused.
// It returns the key thumbprint the request is bound to, which the token
// exchange then requires its DPoP proof's key to match: the proof's key,
// or an explicit dpop_jkt parameter (RFC 9449 §10, applied here as at
// PAR) when there's no proof. A dpop_jkt that doesn't match a proof sent
// with it is refused.
func reconcileBackchannelDPoPBinding(thumbprint string, params map[string]json.RawMessage) (string, *Error) {
	// A dpop_jkt that isn't a non-empty string was refused with the
	// request's other parameters (backchannelParameterTypes).
	declared, _ := jsonString(params, "dpop_jkt")
	if thumbprint == "" {
		return declared, nil
	}
	if declared != "" && declared != thumbprint {
		return "", newError(ErrorInvalidRequest, 400, "dpop_jkt does not match the DPoP proof presented to the backchannel authentication endpoint", nil)
	}
	return thumbprint, nil
}

// backchannelAuthenticationLifetime returns how long a newly created
// request should remain pollable: the client's own requested_expiry
// (CIBA §7.1), cut to Limits.BackchannelAuthenticationRequestLifetime, or
// that limit if the client didn't send one. params have passed
// validateBackchannelAuthenticationParameters, so an unreadable
// requested_expiry was refused.
func (s *Server) backchannelAuthenticationLifetime(params map[string]json.RawMessage) time.Duration {
	maxLifetime := s.cfg.Limits.BackchannelAuthenticationRequestLifetime
	seconds, sent, err := requestedExpiry(params)
	// Compared in whole seconds before converting, so a huge value can't
	// overflow time.Duration into a negative lifetime.
	if err != nil || !sent || seconds > int64(maxLifetime/time.Second) {
		return maxLifetime
	}
	return time.Duration(seconds) * time.Second
}

// requestedExpiry returns params' requested_expiry, in seconds, and
// whether it was sent; an empty one wasn't (RFC 6749 §3.1). It accepts
// both forms the OIDF FAPI-CIBA-ID1 conformance suite's own tests
// exercise: a JSON number, or (its own
// EnsureRequestedExpiryAsStringSucceeds test) a numeric string. One too
// long for an int64 is the longest there is. Anything but a positive
// whole number, as CIBA §7.1 requires, is an error.
func requestedExpiry(params map[string]json.RawMessage) (seconds int64, sent bool, err error) {
	raw, ok := params["requested_expiry"]
	if !ok {
		return 0, false, nil
	}
	digits := string(raw)
	if s, err := jsonStringValue(raw); err == nil {
		if s == "" {
			return 0, false, nil
		}
		digits = s
	}
	seconds, err = strconv.ParseInt(digits, 10, 64)
	if (err != nil && !errors.Is(err, strconv.ErrRange)) || seconds <= 0 {
		return 0, true, errors.New("requested_expiry must be a positive whole number of seconds")
	}
	return seconds, true, nil
}

func (s *Server) backchannelInteractionRequestFrom(clientID fapi.ClientID, params map[string]json.RawMessage) BackchannelInteractionRequest {
	var scopes []string
	if scope, err := jsonString(params, "scope"); err == nil && scope != "" {
		scopes = strings.Fields(scope)
	}

	var hints BackchannelAuthenticationHints
	if raw, ok := params["login_hint"]; ok {
		if v, err := jsonStringValue(raw); err == nil {
			hints.LoginHint = LoginHint(v)
		}
	}
	if raw, ok := params["login_hint_token"]; ok {
		if v, err := jsonStringValue(raw); err == nil {
			hints.LoginHintToken = v
		}
	}
	if raw, ok := params["id_token_hint"]; ok {
		if v, err := jsonStringValue(raw); err == nil {
			hints.IDTokenHint = v
		}
	}

	var acrValues []string
	if v, err := jsonString(params, "acr_values"); err == nil && v != "" {
		acrValues = strings.Fields(v)
	}
	bindingMessage, _ := jsonString(params, "binding_message")
	// Validated when the request was made, so an error here can't happen.
	essentialACR, _ := essentialACRValues(params)

	return BackchannelInteractionRequest{
		ClientID: clientID, Scope: scopes, Hints: hints,
		ACRValues: acrValues, EssentialACRValues: essentialACR, BindingMessage: bindingMessage,
		AuthorizationDetails: rarValuesFromStoredParameters(s.cfg.RAR, params),
		RequestedClaims:      requestedClaimsFrom(params),
	}
}

// backchannelBeginFail audits a backchannel authentication request
// refused with err before it is known whom it asks, and returns err.
func (s *Server) backchannelBeginFail(ctx context.Context, clientID fapi.ClientID, err *Error) BackchannelAuthenticationAction {
	return s.backchannelBeginFailFor(ctx, clientID, auditedGrant{}, err)
}

// backchannelBeginFailFor is backchannelBeginFail for a request asking
// about's subject.
func (s *Server) backchannelBeginFailFor(ctx context.Context, clientID fapi.ClientID, about auditedGrant, err *Error) BackchannelAuthenticationAction {
	s.auditFailure(ctx, AuditEventBeginBackchannelAuthentication, clientID, about, err)
	return BackchannelAuthenticationLocalError{Error: err}
}

// backchannelInteraction is the BackchannelInteractionRequest for a
// request from client with params, for resources, as
// BeginBackchannelAuthentication and LookupBackchannelInteraction return
// it.
func (s *Server) backchannelInteraction(client storage.RegisteredClient, params map[string]json.RawMessage, resources []string) (BackchannelInteractionRequest, error) {
	interaction := s.backchannelInteractionRequestFrom(client.ID(), params)
	interaction.ClientDisplay = client.Display()
	interaction.Resources = slices.Clone(resources)
	extensions, err := s.interactionExtensions(params, coreBackchannelAuthenticationParameters, extension.SourceRequestObject)
	if err != nil {
		return BackchannelInteractionRequest{}, err
	}
	interaction.Extensions = extensions
	return interaction, nil
}

// LookupBackchannelInteraction returns the BackchannelInteractionRequest
// of the CIBA request handle identifies, rebuilt from what
// BeginBackchannelAuthentication stored: what an out-of-band
// authentication component needs to show the end user, on any instance
// sharing this server's Dependencies.Backchannel store — not only the one
// that began the request.
//
// It returns the request as stored, whether or not it has since been
// decided or has expired (BackchannelAuthenticationStore's lookup doesn't
// say); CompleteBackchannelAuthentication is what enforces both, so a
// stale lookup can at most show a request that can no longer be
// completed. An unknown handle is an ErrorInvalidRequest *Error, which
// wraps the store's error (so errors.Is finds
// storage.ErrBackchannelAuthenticationNotFound with a store that wraps
// it), and a request whose client is no longer registered
// ErrorUnauthorizedClient;
// a store or client repository that couldn't answer is
// ErrorServerError.
func (s *Server) LookupBackchannelInteraction(ctx context.Context, handle BackchannelAuthenticationHandle) (BackchannelInteractionRequest, error) {
	if s.deps.Backchannel == nil {
		return BackchannelInteractionRequest{}, newError(ErrorServerError, 500, "backchannel authentication is not configured", nil)
	}
	interaction, _, err := s.lookupBackchannelInteraction(ctx, handle)
	return interaction, err
}

// lookupBackchannelInteraction is LookupBackchannelInteraction, also
// returning the subject Dependencies.BackchannelSubjects bound the
// request to ("" without one).
func (s *Server) lookupBackchannelInteraction(ctx context.Context, handle BackchannelAuthenticationHandle) (BackchannelInteractionRequest, string, error) {
	pending, err := s.deps.Backchannel.LookupBackchannelAuthentication(ctx, backchannelHandleHash(handle))
	if err != nil {
		if storeOutage(ctx, err) {
			return BackchannelInteractionRequest{}, "", newError(ErrorServerError, 500, "failed to look up the backchannel authentication request", err)
		}
		return BackchannelInteractionRequest{}, "", newError(ErrorInvalidRequest, 400, "backchannel authentication handle is unknown", err)
	}
	request, err := s.decodeOwnRequestRecord(pending.Request)
	if err != nil {
		return BackchannelInteractionRequest{}, "", recordFailure(err, newError(ErrorInvalidRequest, 400, "backchannel authentication handle is unknown", nil), "backchannel authentication request")
	}
	client, err := s.deps.Clients.ResolveClient(ctx, pending.ClientID)
	if err != nil {
		if storeUnavailable(ctx, err) {
			return BackchannelInteractionRequest{}, "", newError(ErrorServerError, 500, "the request's client could not be resolved", err)
		}
		return BackchannelInteractionRequest{}, "", newError(ErrorUnauthorizedClient, 400, "client is no longer registered", err)
	}
	interaction, err := s.backchannelInteraction(client, request.Parameters, request.Resources)
	if err != nil {
		return BackchannelInteractionRequest{}, "", newError(ErrorServerError, 500, "the request's extension parameters could not be read back", err)
	}
	interaction.RequiredSubject = request.requiredSubjectForApplication()
	return interaction, request.ResolvedSubject, nil
}

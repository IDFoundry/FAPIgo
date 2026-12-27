package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"go.idfoundry.dev/fapigo/extension"
	"go.idfoundry.dev/fapigo/internal/strictjson"
	"go.idfoundry.dev/fapigo/storage"
)

// authorizationDetailsParameter is the RFC 9396 §2 wire name shared by PAR,
// CIBA backchannel authentication requests, and client_credentials token
// requests (RFC 9396 §6) — structurally distinct from an ordinary
// extension.Definition-backed parameter (it's a bounded array of typed
// detail objects, not a single scalar/array value), so it's validated
// against Config.RAR rather than Config.Extensions, even though both end
// up stored the same way: as one more entry in the request's own
// Parameters map.
const authorizationDetailsParameter = "authorization_details"

// parseRequestedAuthorizationDetails validates params' own
// "authorization_details" member (if any) against Config.RAR, returning it
// as validated raw JSON array once RARRegistry.ParseRequest has confirmed
// its shape and bounds — nil if params carries no such member. Every
// caller handles details a client submits to start a grant, so this is the
// one place RARDefinition.ValidateRequest applies. Config.RAR ==
// nil rejects any request that carries the parameter at all — see
// Config.RAR's own doc comment for why "unconfigured" is deliberately not
// the same as "an empty registry accepting nothing extra."
//
// The caller wraps a non-nil error in whichever *Error code its own flow
// uses for a malformed parameter — checkExtensions (PAR) and
// checkBackchannelExtensions (CIBA) already apply the same per-flow split
// for the generic extension.Registry, and this mirrors it rather than
// picking one error code itself; RequestClientCredentialsToken (which has
// no request-object concept at all) always uses ErrorInvalidRequest.
func (s *Server) parseRequestedAuthorizationDetails(params map[string]json.RawMessage) (json.RawMessage, error) {
	raw, ok := params[authorizationDetailsParameter]
	if !ok {
		return nil, nil
	}
	if s.cfg.RAR == nil {
		return nil, fmt.Errorf("authorization_details is not supported by this server")
	}
	if _, err := s.cfg.RAR.ParseRequest(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// validateGrantedAuthorizationDetails checks a resource owner's granted
// subset (granted — one entry per approved detail object, from
// GrantedAuthorization.AuthorizationDetails) against requestedRaw (the
// original request's own validated "authorization_details" array, as
// returned by parseRequestedAuthorizationDetails and re-extracted from the
// stored request Parameters at completion time). It returns the granted
// set re-encoded as one canonical JSON array, ready to persist and later
// embed as a token claim — nil if granted is empty.
//
// A non-empty granted with an empty/absent requestedRaw is always
// rejected: there is nothing it could be a subset of.
//
// Both arrays go through RARRegistry.Parse, not ParseRequest: granted may
// carry members only the server may set (RARDefinition.ValidateRequest),
// and requestedRaw already passed ParseRequest when the client submitted
// it, so re-checking it here would only strand an in-flight request when a
// ValidateRequest is added or tightened between its PAR and its consent.
func (s *Server) validateGrantedAuthorizationDetails(requestedRaw json.RawMessage, granted []json.RawMessage) (json.RawMessage, error) {
	if len(granted) == 0 {
		return nil, nil
	}
	return s.checkAuthorizationDetailsSubset(requestedRaw, granted, grantedAuthorizationDetails)
}

// validateNarrowedAuthorizationDetails is validateGrantedAuthorizationDetails
// for a client's token request narrowing a grant (RFC 9396 §6.1): narrowed
// is checked against grantedRaw, the grant's own stored details, by
// RARRegistry.Narrow, which matches as ValidateNarrowing does, so a
// RARDefinition that lets consent add a member the server mints can still
// refuse a client adding one. scope is the access token's, for the
// RARDefinition.ValidateOmission of each granted object narrowed leaves
// out. An empty narrowed is checked too, since it leaves out every one of
// them.
//
// It returns the array the access token carries, from Narrow: narrowed's
// objects in their own order, except that an object only the default
// exact match judged is replaced by the granted object it matched, since
// its own bytes may say less than the grant does.
func (s *Server) validateNarrowedAuthorizationDetails(grantedRaw json.RawMessage, narrowed []json.RawMessage, scope []string) (json.RawMessage, error) {
	return s.checkAuthorizationDetailsSubset(grantedRaw, narrowed, func(registry *extension.RARRegistry, granted extension.RARValues, narrowed []json.RawMessage) (json.RawMessage, error) {
		return registry.Narrow(granted, narrowed, scope)
	})
}

// checkAuthorizationDetailsSubset parses baseRaw with Config.RAR and has
// check compare subset with it, returning the JSON array check returns,
// or nil — the shared body of validateGrantedAuthorizationDetails and
// validateNarrowedAuthorizationDetails. An empty subset of an empty base
// needs no check.
func (s *Server) checkAuthorizationDetailsSubset(baseRaw json.RawMessage, subset []json.RawMessage, check func(*extension.RARRegistry, extension.RARValues, []json.RawMessage) (json.RawMessage, error)) (json.RawMessage, error) {
	if len(baseRaw) == 0 {
		if len(subset) == 0 {
			return nil, nil
		}
		return nil, fmt.Errorf("authorization_details was granted but never requested")
	}
	if s.cfg.RAR == nil {
		return nil, fmt.Errorf("authorization_details is not supported by this server")
	}
	baseValues, err := s.cfg.RAR.Parse(baseRaw)
	if err != nil {
		return nil, fmt.Errorf("stored requested authorization_details is invalid: %w", err)
	}
	return check(s.cfg.RAR, baseValues, subset)
}

// grantedAuthorizationDetails is validateGrantedAuthorizationDetails'
// check: granted, parsed with registry, must be an acceptable narrowing
// of requested (RARRegistry.ValidateGrant). It returns granted as one
// JSON array, the grant to store.
func grantedAuthorizationDetails(registry *extension.RARRegistry, requested extension.RARValues, granted []json.RawMessage) (json.RawMessage, error) {
	// Unescaped, so the array is checked, stored and issued as the bytes
	// it arrived as: json.Marshal's HTML escaping could grow it past
	// Config.RAR's bounds here, or at a later re-check of the grant.
	grantedRaw, _ := strictjson.MarshalUnescaped(granted) // marshaling a []json.RawMessage cannot fail
	grantedValues, err := registry.Parse(grantedRaw)
	if err != nil {
		return nil, err
	}
	if err := registry.ValidateGrant(requested, grantedValues); err != nil {
		return nil, err
	}
	return grantedRaw, nil
}

// withAuthorizationDetails merges details (RFC 9396's "authorization_details"
// top-level claim) into base, for an issued access token's own claims —
// mirrors withRequestedUserinfoClaims exactly, and is a no-op (returns base
// unchanged) when details is empty.
func withAuthorizationDetails(details json.RawMessage, base map[string]json.RawMessage) map[string]json.RawMessage {
	if len(details) == 0 {
		return base
	}
	merged := make(map[string]json.RawMessage, len(base))
	for k, v := range base {
		merged[k] = v
	}
	merged[authorizationDetailsParameter] = details
	return merged
}

// RARPolicy decides which of a set of Rich Authorization Requests (RFC
// 9396) detail objects a client is entitled to receive — used in three
// distinct roles, one per Dependencies field it may be assigned to:
//
//   - Dependencies.ClientCredentialsRARPolicy: RFC 9396 §6's "client's
//     policy" check for the client_credentials grant, consulted at
//     token-issuance time (RequestClientCredentialsToken). This grant
//     has no resource owner at all, so beyond the client's registered
//     types this is the only entitlement check it gets: with
//     AllowRequestedAuthorizationDetails here, a client is granted any
//     content — any amount, any account — of the types it may request.
//   - Dependencies.AuthorizationCodeRARPolicy / Dependencies.CIBARARPolicy: a
//     request-time gate for the Authorization Code and
//     CIBA grants respectively — two independent fields, so that a
//     grant whose field is left unset stays closed; one policy can
//     serve several, telling them apart by RARPolicyRequest.GrantType
//     — consulted before a request's own
//     authorization_details is ever stored or shown to a resource
//     owner, so an unentitled client can't even *ask* for a detail
//     type on that grant, regardless of what a resource owner might
//     otherwise approve. For Authorization Code this runs at PAR
//     submission time (checkExtensions) — FAPI 2 mandates PAR for this
//     grant, so PAR is just where the request arrives, not a distinct
//     grant of its own. Both grants' own resource-owner grant step
//     (validateGrantedAuthorizationDetails, driven by
//     GrantedAuthorization.AuthorizationDetails) remains the primary
//     entitlement check either way — this is additional narrowing on
//     top of it, not a replacement for it.
//
// Which types a client may request at all is decided before any policy
// runs, by the client's registration
// (storage.RegisteredClientConfig.AuthorizationDetailsTypes): a policy
// only ever sees types the client is registered for. The policy then
// decides on the details themselves.
//
// All three fields are optional, but none's absence is permissive: a
// request naming authorization_details with no policy configured for
// the applicable field is refused (applyRARPolicy), even of a type the
// client is registered for. A registration says which types a client
// may ask for; nothing is granted, or even put to a resource owner,
// without a policy decision saying so — AllowRequestedAuthorizationDetails
// when the registration is the only rule.
type RARPolicy interface {
	// Authorize returns the subset of request.Requested that the
	// client's own policy permits, narrowed or reordered however the
	// implementation decides. The server checks the result is an
	// acceptable narrowing of what was requested, the same way it
	// checks a resource owner's own decision
	// (RARDefinition.ValidateGrant, or exact-match if that hook is nil
	// for a given type).
	//
	// To refuse, return nothing granted, or an error that is or wraps
	// ErrAuthorizationDetailsNotAllowed: either is answered
	// ErrorInvalidAuthorizationDetails, so an implementation doesn't
	// need an error just to express a full denial. Any other error
	// means the policy couldn't decide (a lookup that failed, a policy
	// engine that couldn't be reached) and is answered
	// ErrorServerError, as Dependencies.ResourcePolicy's is: the
	// client's request wasn't at fault, and may be sent again.
	Authorize(ctx context.Context, request RARPolicyRequest) ([]json.RawMessage, error)
}

// ErrAuthorizationDetailsNotAllowed is what a RARPolicy returns, or
// wraps, to refuse the authorization details a request asked for. The
// request is answered ErrorInvalidAuthorizationDetails. Wrap it to say
// why in the server's logs and audit events; the client is told only
// that the details aren't permitted.
var ErrAuthorizationDetailsNotAllowed = errors.New("server: authorization details not allowed")

// RARPolicyRequest is what a RARPolicy decides on.
type RARPolicyRequest struct {
	// Client is the client asking, as it is registered.
	Client storage.RegisteredClient

	// GrantType is the grant the details are requested under:
	// "authorization_code" for a pushed authorization request
	// (Dependencies.AuthorizationCodeRARPolicy), CIBAGrantType for a
	// backchannel authentication request (Dependencies.CIBARARPolicy),
	// or "client_credentials" for a client credentials token request
	// (Dependencies.ClientCredentialsRARPolicy).
	GrantType string

	// Requested is the request's authorization details, one entry for
	// each. Every one has already been validated (RARRegistry's
	// ParseRequest has run) and is of a type Client is registered for.
	Requested []json.RawMessage
}

// AllowRequestedAuthorizationDetails is a RARPolicy that grants every
// detail requested, as requested. The server has already refused any
// type the client isn't registered for
// (storage.RegisteredClientConfig.AuthorizationDetailsTypes), so this
// suits a deployment whose only rule is which types each client may use.
// One that also checks the details themselves — a payment limit, a
// standing mandate — supplies its own RARPolicy.
type AllowRequestedAuthorizationDetails struct{}

// Authorize implements RARPolicy.
func (AllowRequestedAuthorizationDetails) Authorize(_ context.Context, request RARPolicyRequest) ([]json.RawMessage, error) {
	return request.Requested, nil
}

// applyRARPolicy narrows requested (already structurally validated by
// parseRequestedAuthorizationDetails — a registered type, correct
// shape, within bounds) against policy, for a request under grantType —
// the shared implementation behind RequestClientCredentialsToken's own
// Dependencies.ClientCredentialsRARPolicy check and the Authorization
// Code and CIBA grants' own request-time
// Dependencies.AuthorizationCodeRARPolicy/CIBARARPolicy checks.
// requested empty (no authorization_details in the request at all)
// returns (nil, nil) unconditionally, even with policy == nil — a
// request that never asked for anything has nothing for a policy to
// decide. A refusal is ErrorInvalidAuthorizationDetails (RFC 9396 §6's
// own dedicated code for exactly this decision); a policy that couldn't
// decide is ErrorServerError.
func (s *Server) applyRARPolicy(ctx context.Context, client storage.RegisteredClient, policy RARPolicy, grantType string, requested json.RawMessage) (json.RawMessage, *Error) {
	if len(requested) == 0 {
		return nil, nil
	}
	if policy == nil {
		return nil, authorizationDetailsNotPermitted(errors.New("no authorization_details policy is configured"))
	}
	var requestedObjects []json.RawMessage
	if err := json.Unmarshal(requested, &requestedObjects); err != nil {
		return nil, authorizationDetailsNotPermitted(fmt.Errorf("failed to decode validated authorization_details: %w", err))
	}
	if err := checkAuthorizationDetailsTypes(client, requestedObjects); err != nil {
		if unknown := unknownRARTypes(s.cfg.RAR, client.AuthorizationDetailsTypes()); len(unknown) > 0 {
			// For the logs: a registration naming a type this server
			// doesn't know is usually a typo.
			return nil, authorizationDetailsNotPermitted(fmt.Errorf("%w; the client's registration lists %q, which Config.RAR doesn't register", err, unknown))
		}
		return nil, authorizationDetailsNotPermitted(err)
	}
	granted, err := policy.Authorize(ctx, RARPolicyRequest{Client: client, GrantType: grantType, Requested: requestedObjects})
	switch {
	case err == nil:
	case errors.Is(err, ErrAuthorizationDetailsNotAllowed):
		return nil, authorizationDetailsNotPermitted(fmt.Errorf("authorization_details policy rejected the request: %w", err))
	default:
		return nil, newError(ErrorServerError, 500, "failed to decide the requested authorization_details", err)
	}
	if len(granted) == 0 {
		return nil, authorizationDetailsNotPermitted(errors.New("policy does not permit any of the requested authorization_details"))
	}
	validated, err := s.validateGrantedAuthorizationDetails(requested, granted)
	if err != nil {
		return nil, authorizationDetailsNotPermitted(fmt.Errorf("policy decision is not an acceptable narrowing of the request: %w", err))
	}
	return validated, nil
}

// authorizationDetailsNotPermitted is the refusal of a request's
// authorization details, for cause.
func authorizationDetailsNotPermitted(cause error) *Error {
	return newError(ErrorInvalidAuthorizationDetails, 400, "authorization_details is not permitted for this client", cause)
}

// checkAuthorizationDetailsTypes refuses a requested detail whose type
// the client isn't registered for
// (storage.RegisteredClientConfig.AuthorizationDetailsTypes, RFC 9396
// §10). It runs before the RARPolicy, so a policy only ever sees types
// the client may request at all.
func checkAuthorizationDetailsTypes(client storage.RegisteredClient, details []json.RawMessage) error {
	for _, d := range details {
		var typed struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(d, &typed); err != nil {
			return fmt.Errorf("failed to decode validated authorization_details: %w", err)
		}
		if !client.AllowsAuthorizationDetailsType(typed.Type) {
			return fmt.Errorf("authorization_details type %q is not registered for this client", typed.Type)
		}
	}
	return nil
}

// rarValuesFromStoredParameters best-effort re-parses an
// "authorization_details" member out of a request's own already-validated,
// stored Parameters — for InteractionRequest/BackchannelInteractionRequest
// construction, mirroring how interactionRequestFrom/
// backchannelInteractionRequestFrom already re-extract scope/login_hint
// from the same map rather than caching them separately. A parse failure
// here would mean the stored value was corrupted after having already
// passed parseRequestedAuthorizationDetails at PAR/BC-Auth time, so it is
// treated the same way a malformed stored scope would be: silently
// ignored, leaving the zero value, rather than surfaced as a caller-facing
// error this deep into the flow.
func rarValuesFromStoredParameters(registry *extension.RARRegistry, params map[string]json.RawMessage) extension.RARValues {
	if registry == nil {
		return extension.RARValues{}
	}
	raw, ok := params[authorizationDetailsParameter]
	if !ok {
		return extension.RARValues{}
	}
	values, err := registry.Parse(raw)
	if err != nil {
		return extension.RARValues{}
	}
	return values
}

// unknownRARTypes returns those of types registry doesn't register: all
// of them for a nil registry.
func unknownRARTypes(registry *extension.RARRegistry, types []string) []string {
	var known []string
	if registry != nil {
		known = registry.Types()
	}
	var unknown []string
	for _, typ := range types {
		if !slices.Contains(known, typ) {
			unknown = append(unknown, typ)
		}
	}
	return unknown
}

// CheckClientRegistration reports what in client's registration this
// server can't honour: Rich Authorization Request types
// (storage.RegisteredClientConfig.AuthorizationDetailsTypes) Config.RAR
// doesn't register (usually a typo), AllowedResources
// (storage.RegisteredClientConfig.AllowedResources) while this server
// accepts no resource indicators (neither Config.Resources nor a
// ResourcePolicy), whose every request is then refused with
// server_error rather than given tokens addressed to the issuer, CIBA
// ping delivery (storage.BackchannelTokenDeliveryModePing) when
// Dependencies.BackchannelNotifier is NoBackchannelNotifications, and a
// response this server signs for the client — an ID token, a JARM
// authorization response, a UserInfo response — that no algorithm can
// be chosen for (see AlgorithmPolicy.IDToken): one the client chose
// outside the server's set, or none chosen while the set holds several.
// It reports a redirect URI this server doesn't accept for the client's
// ApplicationType, such as a web client's http one, or its loopback http
// one under AssuranceProduction: the client registers, and its every
// pushed authorization request naming it is refused.
// It also reports an encryption pair the client registered that the
// server doesn't encrypt with: an ID token pair
// (storage.RegisteredClientConfig.IDTokenEncryptionKeyManagement and
// IDTokenEncryptionContentEncryption), when the client may ask for
// openid, or a UserInfo pair, whose key management or content
// encryption algorithm is outside AlgorithmPolicy's matching set (empty
// by default). That's a comparison of the registration with Config
// alone: it doesn't resolve the client's encryption key, so a key
// Dependencies.ClientEncryptionKeys can't find for the client still
// shows only when a response is encrypted for it, failing that request
// with server_error.
// Nothing else reports any of these before a request is refused, since
// clients live in the ClientRepository, out of New's sight. Call it
// when registering a client, or over every client at startup; nil means
// nothing found. It compares a client with this server's own Config, so
// before offering a second signing algorithm, say, call it on a Server
// built with the Config you're moving to, which needn't serve anything:
// one offering a single algorithm has no choice to report missing.
//
// It takes a context for the checks that will need one, such as
// resolving the client's encryption key. Today's read only the
// registration and Config.
func (s *Server) CheckClientRegistration(_ context.Context, client storage.RegisteredClient) error {
	if unknown := unknownRARTypes(s.cfg.RAR, client.AuthorizationDetailsTypes()); len(unknown) > 0 {
		return fmt.Errorf("server: client %q: authorization_details_types %q aren't registered in Config.RAR", client.ID(), unknown)
	}
	if len(client.AllowedResources()) > 0 && !s.resourceIndicatorsEnabled() {
		return fmt.Errorf("server: client %q: AllowedResources is set, but %w", client.ID(), errConfinedWithoutResourceIndicators)
	}
	if err := s.clientRedirectURIProblem(client); err != nil {
		return fmt.Errorf("server: client %q: %w", client.ID(), err)
	}
	if client.BackchannelTokenDeliveryMode() == storage.BackchannelTokenDeliveryModePing && !s.backchannelPingSupported() {
		return fmt.Errorf("server: client %q: backchannel_token_delivery_mode ping needs a BackchannelNotifier, not NoBackchannelNotifications", client.ID())
	}
	if err := s.clientSigningAlgorithmProblem(client); err != nil {
		return fmt.Errorf("server: client %q: %w", client.ID(), err)
	}
	if err := s.clientEncryptionPairProblem(client); err != nil {
		return fmt.Errorf("server: client %q: %w", client.ID(), err)
	}
	return nil
}

// clientRedirectURIProblem is, for CheckClientRegistration, the first
// redirect URI client registered that a pushed authorization request
// couldn't name (parseRedirectURI). nil means none.
func (s *Server) clientRedirectURIProblem(client storage.RegisteredClient) error {
	for _, redirectURI := range client.RedirectURIs() {
		if _, err := s.parseRedirectURI(client, redirectURI.String()); err != nil {
			return fmt.Errorf("redirect URI %q isn't one this server accepts for it: %w", redirectURI, err)
		}
	}
	return nil
}

// requestedAuthorizationDetails is a token request's own
// "authorization_details" parameter (RFC 9396 §6), shape-checked by
// tokenRequestAuthorizationDetails: its detail objects, and whether the
// request carried the parameter at all (an empty array asks for a token
// with no authorization details, if every granted object's
// RARDefinition.ValidateOmission allows; no parameter asks for the
// grant's).
type requestedAuthorizationDetails struct {
	objects []json.RawMessage
	present bool
}

// tokenRequestAuthorizationDetails checks a token request's own
// "authorization_details" parameter for shape against Config.RAR. It runs
// before the request spends anything — an authorization code, a CIBA
// approval — so a malformed value refuses the request without consuming
// the grant; accessTokenGrant then checks the objects against the grant
// itself.
//
// Every failure is invalid_authorization_details (RFC 9396 §5, which §8
// applies to the token endpoint), including a server without Config.RAR:
// it supports no authorization details type, so every type is unknown.
func (s *Server) tokenRequestAuthorizationDetails(params map[string]string) (requestedAuthorizationDetails, *Error) {
	raw, present := params[authorizationDetailsParameter]
	if !present {
		return requestedAuthorizationDetails{}, nil
	}
	if s.cfg.RAR == nil {
		return requestedAuthorizationDetails{}, newError(ErrorInvalidAuthorizationDetails, 400, "authorization_details is not supported by this server", nil)
	}
	// The client's own value, so refused as RARRegistry.ParseRequest
	// refuses one; Parse, which judges the grant it narrows, doesn't.
	if !strictjson.DecodesLosslessly([]byte(raw)) {
		return requestedAuthorizationDetails{}, newError(ErrorInvalidAuthorizationDetails, 400, "authorization_details must be valid UTF-8, without unpaired surrogate escapes", nil)
	}
	if _, err := s.cfg.RAR.Parse(json.RawMessage(raw)); err != nil {
		return requestedAuthorizationDetails{}, newError(ErrorInvalidAuthorizationDetails, 400, "authorization_details is invalid", err)
	}
	var objects []json.RawMessage
	_ = json.Unmarshal([]byte(raw), &objects) // Parse has already decoded raw as exactly this
	return requestedAuthorizationDetails{objects: objects, present: true}, nil
}

// accessTokenGrant returns grant as the access token a token request
// asking for requested is issued from: grant unchanged when the request
// named no authorization_details (RFC 9396 §7: the AS then "determines
// the resulting authorization_details at its discretion" — here, all of
// the grant's), and otherwise with its AuthorizationDetails replaced by
// requested's objects, once requested is shown to ask for no more than
// the grant holds — RFC 9396 §6: "The AS checks whether the underlying
// grant ... allows the issuance of an access token with the requested
// authorization details. Otherwise, the AS refuses the request with the
// error code invalid_authorization_details". An object only the default
// exact match judged is replaced in turn by the granted object it
// matched, as stored.
//
// The comparison is the one a resource owner's grant gets at completion
// (validateGrantedAuthorizationDetails) — RFC 9396 §6.1's "the same
// processing techniques as used in granting the request in the first
// place" — except that the client, not the server, chose the objects
// (validateNarrowedAuthorizationDetails): every requested object must
// match a distinct granted object of its type, exactly or as its
// RARDefinition.ValidateNarrowing hook allows (ValidateGrant if that is
// nil). Each granted object left out, including every one when requested
// is an empty array, is then put to its RARDefinition.ValidateOmission
// with scope, the scope the access token will carry: leaving an object
// out narrows the token only when nothing else in it, such as a scope,
// still authorizes what the object limited.
//
// Only the access token is narrowed: the grant itself, which a refresh
// token carries forward, is the caller's to keep unchanged (RFC 9396
// §6.1: "the resource owner's previous authorization is unchanged by such
// requests").
func (s *Server) accessTokenGrant(grant grantRecord, scope []string, requested requestedAuthorizationDetails) (grantRecord, *Error) {
	if !requested.present {
		return grant, nil
	}
	if len(requested.objects) > 0 && len(grant.AuthorizationDetails) == 0 {
		return grantRecord{}, newError(ErrorInvalidAuthorizationDetails, 400, "authorization_details was not granted", nil)
	}
	narrowed, err := s.validateNarrowedAuthorizationDetails(grant.AuthorizationDetails, requested.objects, scope)
	switch {
	case errors.Is(err, extension.ErrRAROmissionRefused):
		return grantRecord{}, newError(ErrorInvalidAuthorizationDetails, 400, "authorization_details leaves out a granted object this access token must carry", err)
	case err != nil:
		return grantRecord{}, newError(ErrorInvalidAuthorizationDetails, 400, "authorization_details exceeds what was granted", err)
	}
	grant.AuthorizationDetails = narrowed
	return grant, nil
}

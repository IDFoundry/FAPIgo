package main

import (
	"encoding/json"
	"net/http"
	"time"

	"go.idfoundry.dev/fapigo/internal/conformancehook"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
)

// consentPendingTTL bounds how long a stashed pendingAuthorization
// survives an abandoned consent page. It is this binary's own judgment
// call, generous enough for a slow human or scripted browser, rather
// than InteractionRequired.ExpiresAt (Limits.InteractionLifetime).
const consentPendingTTL = 5 * time.Minute

// consentHandler serves the browser-facing authorization endpoint with a
// genuine HTML consent form — not an auto-approve shortcut — so a real
// browser (including an automated conformance-suite browser driver) has
// something to load and submit.
//
// Not a model for a production login UI: it carries the interaction
// handle in a hidden form field, with no cookie binding it to the
// browser and no CSRF protection on the POST, which a real deployment
// must have — see server.InteractionHandle's doc comment for the
// consent CSRF this would otherwise allow. It gets away with it only
// because it authenticates nobody (the form's username is free text).
type consentHandler struct {
	srv            *server.Server
	clients        storage.ClientRepository
	clock          server.Clock
	defaultSubject string

	// This bridges "GET rendered a form" to "POST submitted it" by
	// retaining the server.InteractionHandle BeginAuthorization returned,
	// keyed by its own opaque string. An application would bind the
	// handle to the browser instead (server/interactioncookie). See
	// pendingSet's own doc comment for the single-use/TTL-eviction
	// contract this relies on.
	pending *pendingSet[string, pendingAuthorization]
}

// pendingAuthorization is what handleBegin stashes per interaction
// handle: the handle itself, plus the requested authorization_details
// (if any), pre-approved in full — see approvedAuthorizationDetails' own
// doc comment for why there's no per-object narrowing here, mirroring
// pendingBackchannelAuthentication's identical role for CIBA.
type pendingAuthorization struct {
	handle               server.InteractionHandle
	authorizationDetails []json.RawMessage
	// identityClaims is every identity claim the request asked for,
	// approved in full the same way authorizationDetails is.
	identityClaims []string
}

func newConsentHandler(srv *server.Server, clients storage.ClientRepository, clock server.Clock, defaultSubject string) *consentHandler {
	return &consentHandler{
		srv:            srv,
		clients:        clients,
		clock:          clock,
		defaultSubject: defaultSubject,
		pending:        newPendingSet[string, pendingAuthorization](clock),
	}
}

// handleBegin serves GET and POST /authorize.
func (h *consentHandler) handleBegin(w http.ResponseWriter, r *http.Request) {
	req, err := server.BeginAuthorizationRequestFromHTTP(r)
	if err != nil {
		// Local, never a redirect: an unreadable request names no
		// redirect URI it can be trusted with.
		writeLocalHTMLErrorRaw(w, http.StatusBadRequest, "invalid_request", "the authorization request is malformed")
		return
	}
	action, err := h.srv.BeginAuthorization(r.Context(), req)
	if err != nil {
		writeLocalHTMLErrorRaw(w, http.StatusInternalServerError, "server_error", "failed to begin authorization")
		return
	}

	switch action := action.(type) {
	case server.InteractionRequired:
		approved := approvedAuthorizationDetails(action.Interaction.AuthorizationDetails)
		h.pending.Put(action.Handle.String(), pendingAuthorization{handle: action.Handle, authorizationDetails: approved, identityClaims: action.Interaction.RequestedClaims.Names()}, consentPendingTTL)

		// Debug/test-support only, not security-relevant: lets the smoke
		// test correlate a GET response with its interaction handle
		// without scraping the rendered HTML.
		w.Header().Set("X-Interaction-Handle", action.Handle.String())
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_ = consentTemplate.Execute(w, consentPage{
			Handle:    action.Handle.String(),
			ClientID:  action.Interaction.ClientID.String(),
			Scopes:    action.Interaction.Scope,
			LoginHint: string(action.Interaction.Hints.LoginHint),
			Subject:   h.defaultSubject,
		})
	case server.RedirectResponse:
		http.Redirect(w, r, action.Destination.String(), http.StatusFound)
	case server.LocalErrorResponse:
		// This AS is only ever driven by the OIDF conformance suite's own
		// scripted browser, which has no mechanism to verify a locally
		// rendered error page's content — confirmed by reading the
		// suite's own condition classes: a local page's response body is
		// only ever written to its event log for a human to read, never
		// into the Environment any condition asserts against. A redirect-
		// delivered OAuth error, by contrast, IS verified automatically
		// (authorization_endpoint_response is populated from exactly
		// that). Several negative-test modules
		// (par-attempt-reuse-request_uri and siblings,
		// ensure-unsigned-authorization-request-without-using-par-fails)
		// exist specifically to check this AS rejects a broken PAR
		// request_uri or missing request object — and would otherwise
		// only ever grade REVIEW (needing a human to approve a
		// screenshot) rather than an automated PASS, purely because of
		// this suite limitation, not any ambiguity about whether the
		// rejection itself was correct.
		//
		// So: redirect the error back to the client instead of rendering
		// it locally, but ONLY when redirect_uri is both present on this
		// request and an exact match for one of client_id's own
		// registered URIs — never trust it otherwise, since the whole
		// reason BeginAuthorization returned LocalErrorResponse here is
		// that it could not itself establish redirect_uri as trustworthy
		// (e.g. the request_uri it would normally come from is exactly
		// what's invalid/expired/reused/mismatched). This check is what
		// makes it safe: redirect_uri is validated against the trusted
		// client registry, not merely echoed back from the request under
		// test. A real, non-suite FAPI client hitting one of these errors
		// gets a perfectly good, safe outcome either way — a rendered
		// local page is fine for a human in a browser — this exists
		// purely so the suite's own automated verification can run.
		// It works only because this binary runs AssuranceDevelopment
		// (wiring.go): the redirect happens before anyone authenticated,
		// which RFC 9700 §4.11.2 forbids, so under AssuranceProduction
		// the hook refuses and this falls through to the local page
		// below. The hook is internal to this module
		// (internal/conformancehook): package server offers no such
		// redirect.
		q := r.URL.Query()
		clientID := req.ClientID
		redirectURI := q.Get("redirect_uri")
		if redirectURI != "" {
			if client, resolveErr := h.clients.ResolveClient(r.Context(), clientID); resolveErr == nil && client.HasRedirectURI(redirectURI) {
				dest, buildErr := conformancehook.BuildAuthorizationErrorRedirect(r.Context(), h.srv, conformancehook.AuthorizationErrorRedirect{
					Client: client, RedirectURI: redirectURI, State: q.Get("state"),
					ErrorCode: string(action.Error.Code()), Description: action.Error.PublicDescription(),
				})
				if buildErr == nil {
					http.Redirect(w, r, dest.String(), http.StatusFound) // #nosec G710 -- dest is built from redirectURI only after client.HasRedirectURI matched it against the registry above, not raw user input
					return
				}
			}
		}
		writeLocalHTMLError(w, action.Error)
	default:
		writeLocalHTMLErrorRaw(w, http.StatusInternalServerError, "server_error", "unrecognized authorization action")
	}
}

// handleDecision serves POST /authorize/decision — the consent form's
// submission target.
func (h *consentHandler) handleDecision(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeLocalHTMLErrorRaw(w, http.StatusBadRequest, "invalid_request", "malformed form")
		return
	}

	handleValue := r.FormValue("handle")
	handle, ok := h.pending.TakeOnce(handleValue)
	if !ok {
		writeLocalHTMLErrorRaw(w, http.StatusBadRequest, "invalid_request", "interaction handle is unknown, expired, or already used")
		return
	}

	subjectID, err := server.NewSubjectID(r.FormValue("subject"))
	if err != nil {
		writeLocalHTMLErrorRaw(w, http.StatusBadRequest, "invalid_request", "subject is required")
		return
	}
	subject, err := server.NewAuthenticatedSubject(subjectID)
	if err != nil {
		writeLocalHTMLErrorRaw(w, http.StatusInternalServerError, "server_error", "failed to build authenticated subject")
		return
	}
	// There is no real authentication happening here — this binary stands
	// in for a login/consent UI, not an identity provider — so ACR/AMR are
	// fixed placeholder values, the same convention fapitest's
	// AutoApprove uses.
	authCtx, err := server.NewAuthenticationContext(h.clock.Now(), "urn:mace:incommon:iap:silver", []string{"pwd"})
	if err != nil {
		writeLocalHTMLErrorRaw(w, http.StatusInternalServerError, "server_error", "failed to build authentication context")
		return
	}

	var result server.InteractionResult
	switch r.FormValue("decision") {
	case "approve":
		result = server.Authorize(subject, authCtx, server.GrantedAuthorization{
			Scope: r.Form["scope"], AuthorizationDetails: handle.authorizationDetails,
			ApprovedIdentityClaims: handle.identityClaims,
		})
	case "deny":
		result = server.Deny("user denied the request")
	default:
		writeLocalHTMLErrorRaw(w, http.StatusBadRequest, "invalid_request", "decision must be approve or deny")
		return
	}

	authResult, err := h.srv.CompleteAuthorization(r.Context(), server.CompleteAuthorizationRequest{Handle: handle.handle, Result: result})
	if err != nil {
		writeLocalHTMLErrorRaw(w, http.StatusInternalServerError, "server_error", "failed to complete authorization")
		return
	}

	switch v := authResult.(type) {
	case server.AuthorizationRedirect:
		http.Redirect(w, r, v.Destination().String(), http.StatusSeeOther) // after the consent form's POST: 303, so the browser follows with a GET, never 307 (RFC 9700 §4.12)
	case server.AuthorizationLocalError:
		writeLocalHTMLError(w, v.Error)
	default:
		writeLocalHTMLErrorRaw(w, http.StatusInternalServerError, "server_error", "unrecognized authorization result")
	}
}

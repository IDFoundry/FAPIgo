// Package serverconformance holds what a conformance test harness for
// a server.Server needs and a deployment must never use. It is a
// package of its own so that nothing here sits among Server's methods.
//
// The OpenID Foundation conformance suite checks an authorization
// error only when it is delivered by redirect. For a request that never
// got as far as an interaction, server.Server.BeginAuthorization
// answers server.LocalErrorResponse, a page to render, because it
// could not establish a redirect URI to trust: the suite can then only
// ask a person for a screenshot. BuildAuthorizationErrorRedirect builds
// the redirect the suite can check, for a harness that has looked the
// redirect URI up itself. FAPIgo's own conformance binary uses it, and
// so can one for a profile built on FAPIgo.
package serverconformance

import (
	"context"
	"errors"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/conformancehook"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
)

// AuthorizationErrorRedirect is an authorization error to deliver by
// redirect, for a request that never got as far as an interaction.
type AuthorizationErrorRedirect struct {
	// Client is the client the request named, looked up in the server's
	// own client repository, and RedirectURI the redirect_uri the
	// request asked for. The URI must be one of Client's.
	Client      storage.RegisteredClient
	RedirectURI string

	// State is the request's state, "" for none.
	State string

	// Error is the error to deliver: the one in the
	// server.LocalErrorResponse that BeginAuthorization returned. Its
	// code and public description are sent, never its cause.
	Error *server.Error
}

// BuildAuthorizationErrorRedirect builds the standard authorization
// error response for redirect: query parameters, or a signed JARM
// response under server.ProfileFAPISecurityWithMessageSigning. It
// records the failure as an AuditEventBeginAuthorization.
//
// It refuses, with an *server.Error, a RedirectURI that isn't registered
// for Client or that a pushed authorization request for that client
// couldn't have used, so it never redirects to a destination the
// caller merely read from the request.
//
// Under server.AssuranceProduction it refuses to build anything. The
// redirect happens before any user has authenticated, from a request
// nobody pushed, which RFC 9700 section 4.11.2 forbids: any client can
// register its own phishing page as a redirect URI and use the server
// to send users there. A deployment renders the LocalErrorResponse.
func BuildAuthorizationErrorRedirect(ctx context.Context, srv *server.Server, redirect AuthorizationErrorRedirect) (fapi.URL, error) {
	if redirect.Error == nil {
		return fapi.URL{}, errors.New("serverconformance: Error is nil")
	}
	return conformancehook.BuildAuthorizationErrorRedirect(ctx, srv, conformancehook.AuthorizationErrorRedirect{
		Client: redirect.Client, RedirectURI: redirect.RedirectURI, State: redirect.State,
		ErrorCode: string(redirect.Error.Code()), Description: redirect.Error.PublicDescription(),
	})
}

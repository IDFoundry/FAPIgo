// Package conformancehook lets this module's conformance binary reach
// behaviour of package server that exists only so the OpenID Foundation
// conformance suite can check it, without adding that behaviour to
// server's exported API.
package conformancehook

import (
	"context"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/storage"
)

// AuthorizationErrorRedirect is an authorization error to deliver by
// redirect, for a request that never got as far as an interaction.
type AuthorizationErrorRedirect struct {
	// Client is the client the request named, and RedirectURI the
	// redirect_uri it asked for. The URI must be one of Client's.
	Client      storage.RegisteredClient
	RedirectURI string

	// State is the request's state, "" for none.
	State string

	// ErrorCode is the error to deliver, and Description its
	// error_description, left out when it isn't RFC 6749 error text.
	ErrorCode   string
	Description string
}

// BuildAuthorizationErrorRedirect builds the redirect that delivers
// redirect's error for srv, a *server.Server. Package server sets it
// when it is initialised, and documents it there, so it is always set
// for a package that imports server.
var BuildAuthorizationErrorRedirect func(ctx context.Context, srv any, redirect AuthorizationErrorRedirect) (fapi.URL, error)

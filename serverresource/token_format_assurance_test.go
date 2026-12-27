package serverresource_test

import (
	"go.idfoundry.dev/fapigo/resource"
	"go.idfoundry.dev/fapigo/server"
)

// tokenFormat is an access token format of the application's own: one
// type that issues tokens for the server and resolves them for the
// resource server, and tells each what it relies on.
type tokenFormat struct{}

func (tokenFormat) AccessTokenAssurance() server.AccessTokenAssurance {
	return server.AccessTokenAssurance{}
}

func (tokenFormat) ResolverAssurance() resource.AccessTokenAssurance {
	return resource.AccessTokenAssurance{}
}

// The two declarations have methods of their own names, so one type
// makes both: this fails to compile if they ever share a name again.
var (
	_ server.AccessTokenIssuerAssurance     = tokenFormat{}
	_ resource.AccessTokenResolverAssurance = tokenFormat{}
)

package server_test

import (
	"context"
	"strings"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
)

// TestCheckClientRegistrationReportsUnusableRedirectURIs: a redirect URI
// the pushed authorization request would refuse is reported when the
// client is registered: an http one for a web client, and a loopback http
// one under AssuranceProduction alone. A native app's own forms aren't.
func TestCheckClientRegistrationReportsUnusableRedirectURIs(t *testing.T) {
	const good = "https://rp.example/callback"
	for name, tc := range map[string]struct {
		app        storage.ApplicationType
		assurance  server.AssuranceLevel
		redirect   string
		wantRefuse bool
	}{
		"https":                           {storage.ApplicationTypeWeb, server.AssuranceProduction, "https://rp.example/other", false},
		"http":                            {storage.ApplicationTypeWeb, server.AssuranceDevelopment, "http://rp.example/callback", true},
		"loopback http in development":    {storage.ApplicationTypeWeb, server.AssuranceDevelopment, "http://127.0.0.1:8080/callback", false},
		"loopback http in production":     {storage.ApplicationTypeWeb, server.AssuranceProduction, "http://127.0.0.1:8080/callback", true},
		"a native app's loopback http":    {storage.ApplicationTypeNative, server.AssuranceProduction, "http://127.0.0.1/callback", false},
		"a native app's private-use form": {storage.ApplicationTypeNative, server.AssuranceProduction, "com.example.app:/callback", false},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarnessWithApplicationType(t, server.ProfileFAPISecurity, true, good, tc.assurance, tc.app)
			client, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
				ID: testClientID, ClientAssertionAlgorithm: fapi.ES256, AllowedScopes: []string{"accounts"}, ApplicationType: tc.app,
				RedirectURIs: []fapi.RegisteredRedirectURI{good, fapi.RegisteredRedirectURI(tc.redirect)},
			})
			if err != nil {
				t.Fatal(err)
			}
			err = h.server.CheckClientRegistration(context.Background(), client)
			if !tc.wantRefuse && err != nil {
				t.Errorf("CheckClientRegistration = %v, want nil", err)
			}
			if tc.wantRefuse && (err == nil || !strings.Contains(err.Error(), tc.redirect) || !strings.Contains(err.Error(), testClientID.String())) {
				t.Errorf("CheckClientRegistration = %v, want it to name the client and %q", err, tc.redirect)
			}
		})
	}
}

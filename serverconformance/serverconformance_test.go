package serverconformance_test

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/keys/ephemeral"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/serverconformance"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

const registeredRedirectURI = "https://rp.example.com/cb"

type fixedClock struct{ now time.Time }

func (c fixedClock) Now() time.Time { return c.now }

// noClientKeys resolves no client keys: building an error redirect
// never needs one.
type noClientKeys struct{}

func (noClientKeys) ResolveVerificationKeys(context.Context, keys.ClientKeyRequest) (keys.VerificationKeySet, error) {
	return keys.VerificationKeySet{}, errors.New("no client keys")
}

// newServer is a server under assurance with one registered client,
// which it returns.
func newServer(t *testing.T, assurance server.AssuranceLevel) (*server.Server, storage.RegisteredClient) {
	t.Helper()
	km, err := ephemeral.NewKeyManager(map[keys.SigningPurpose]fapi.SignatureAlgorithm{
		keys.AccessTokenSigning: fapi.ES256, keys.IDTokenSigning: fapi.ES256, keys.JARMSigning: fapi.ES256,
	})
	if err != nil {
		t.Fatal(err)
	}
	client, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
		ID: "rp-1", RedirectURIs: []fapi.RegisteredRedirectURI{registeredRedirectURI},
		ClientAssertionAlgorithm: fapi.ES256, AllowedScopes: []string{"openid"},
	})
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := fapi.ParseIssuerURL("https://as.example.com")
	if err != nil {
		t.Fatal(err)
	}
	endpoint := func(path string) fapi.URL {
		u, err := fapi.ParseEndpointURL("https://as.example.com" + path)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	srv, err := server.New(server.Config{
		Subjects: server.PublicSubjects(), Issuer: issuer, Assurance: assurance, Profile: server.ProfileFAPISecurity,
		Endpoints: server.Endpoints{
			Authorization: endpoint("/authorize"), Token: endpoint("/token"),
			PushedAuthorizationRequest: endpoint("/par"), JWKS: endpoint("/jwks"),
		},
		Algorithms: server.AlgorithmPolicy{
			ClientAssertion: server.AlgorithmSet{fapi.ES256}, RequestObject: server.AlgorithmSet{fapi.ES256},
			JARM: server.AlgorithmSet{fapi.ES256}, IDToken: server.AlgorithmSet{fapi.ES256},
		},
		Limits: server.Limits{
			PushedRequestLifetime: 90 * time.Second, MaxClientAssertionLifetime: time.Minute,
			MaxRequestObjectLifetime: time.Minute, InteractionLifetime: 5 * time.Minute,
			AuthorizationCodeLifetime: time.Minute, JARMResponseLifetime: time.Minute,
			AccessTokenLifetime: 5 * time.Minute, IDTokenLifetime: 5 * time.Minute,
			MaxIDTokenClaimsBytes: 4096, MaxAccessTokenClaimsBytes: 6144, RefreshTokenLifetime: 5 * time.Minute,
			MaxDPoPProofAge: time.Minute, MaxClockSkew: 5 * time.Second,
		},
	}, server.Dependencies{
		Clients: memstore.NewClientRepository([]storage.RegisteredClient{client}), Transactions: memstore.NewTransactionStore(),
		Grants: memstore.NewGrantStore(), Replay: memstore.NewReplayStore(), ClientKeys: noClientKeys{}, Keys: km,
		AccessTokens: server.JWTAccessTokens{Keys: km, Algorithm: fapi.ES256}, Revocation: memstore.NewRevocationStore(),
		ClientCertificateTrust: server.NoClientCertificateChainTrust{},
		Clock:                  fixedClock{now: time.Now()}, Random: rand.Reader,
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	return srv, client
}

// refused is the error BeginAuthorization answers a request_uri it
// doesn't know with: what a harness has in hand to redirect.
func refused(t *testing.T, srv *server.Server) *server.Error {
	t.Helper()
	action, err := srv.BeginAuthorization(context.Background(), server.BeginAuthorizationRequest{
		RequestURI: "urn:ietf:params:oauth:request_uri:unknown", ClientID: "rp-1",
	})
	if err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}
	local, ok := action.(server.LocalErrorResponse)
	if !ok {
		t.Fatalf("BeginAuthorization = %T, want a LocalErrorResponse", action)
	}
	return local.Error
}

// TestBuildAuthorizationErrorRedirect: under development assurance, the
// error BeginAuthorization could only render is delivered to the
// client's registered redirect URI, with its code, its description and
// the request's state.
func TestBuildAuthorizationErrorRedirect(t *testing.T) {
	srv, client := newServer(t, server.AssuranceDevelopment)
	srvErr := refused(t, srv)
	dest, err := serverconformance.BuildAuthorizationErrorRedirect(context.Background(), srv, serverconformance.AuthorizationErrorRedirect{
		Client: client, RedirectURI: registeredRedirectURI, State: "state-1", Error: srvErr,
	})
	if err != nil {
		t.Fatalf("BuildAuthorizationErrorRedirect: %v", err)
	}
	u := dest.URL()
	if got := u.Scheme + "://" + u.Host + u.Path; got != registeredRedirectURI {
		t.Errorf("redirect goes to %s, want %s", got, registeredRedirectURI)
	}
	q := u.Query()
	if q.Get("error") != string(srvErr.Code()) || q.Get("state") != "state-1" || q.Get("error_description") != srvErr.PublicDescription() {
		t.Errorf("redirect carries %v, want error %q, the state and description %q", q, srvErr.Code(), srvErr.PublicDescription())
	}
}

// TestBuildAuthorizationErrorRedirectRefusals: nothing is built for a
// redirect URI the client didn't register, for the zero client, or
// without a server or an error. Package server's own tests cover the
// refusal under production assurance.
func TestBuildAuthorizationErrorRedirectRefusals(t *testing.T) {
	srv, client := newServer(t, server.AssuranceDevelopment)
	srvErr := refused(t, srv)
	valid := serverconformance.AuthorizationErrorRedirect{Client: client, RedirectURI: registeredRedirectURI, Error: srvErr}

	unregistered := valid
	unregistered.RedirectURI = "https://attacker.example/collect"
	noError := valid
	noError.Error = nil
	for name, tc := range map[string]struct {
		srv      *server.Server
		redirect serverconformance.AuthorizationErrorRedirect
		want     server.ErrorCode
	}{
		"unregistered redirect URI": {srv, unregistered, server.ErrorInvalidRequest},
		"zero client":               {srv, serverconformance.AuthorizationErrorRedirect{RedirectURI: registeredRedirectURI, Error: srvErr}, server.ErrorInvalidRequest},
		"no error":                  {srv, noError, ""},
		"no server":                 {nil, valid, ""},
	} {
		t.Run(name, func(t *testing.T) {
			dest, err := serverconformance.BuildAuthorizationErrorRedirect(context.Background(), tc.srv, tc.redirect)
			if err == nil || !dest.IsZero() {
				t.Fatalf("redirect %q, error %v; want an error and no redirect", dest.String(), err)
			}
			var got *server.Error
			if tc.want != "" && (!errors.As(err, &got) || got.Code() != tc.want) {
				t.Errorf("error = %v, want %s", err, tc.want)
			}
		})
	}
}

package server_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/mtls"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// harnessClockSkew is the Limits.MaxClockSkew of the harnesses these
// tests build.
const harnessClockSkew = 5 * time.Second

const outsideValidityPeriod = "client certificate is outside its validity period"

// selfSignedTestClientCertValid is selfSignedTestClientCert valid over
// [notBefore, notAfter].
func selfSignedTestClientCertValid(t *testing.T, notBefore, notAfter time.Time) *x509.Certificate {
	t.Helper()
	return selfSignedTestClientCertWithSAN(t, func(c *x509.Certificate) {
		c.NotBefore, c.NotAfter = notBefore, notAfter
	})
}

// pushSelfSigned authenticates cert at the PAR endpoint of a
// ClientAuthMethodSelfSignedTLSClientAuth client registered with cert's
// thumbprint, on a server whose clock reads now.
func pushSelfSigned(t *testing.T, cert *x509.Certificate, now time.Time) error {
	t.Helper()
	h := newHarnessWithClientAuthSelfSignedTLSAt(t, cert, now)
	_, err := h.server.PushAuthorizationRequest(context.Background(), server.PushAuthorizationRequest{
		HTTP:            server.FormRequest{Parameters: certFormParameters(nil)},
		PeerCertificate: cert,
	})
	return err
}

// requireOutsideValidityPeriod fails t unless err is invalid_client
// (401) refusing a certificate outside its validity period.
func requireOutsideValidityPeriod(t *testing.T, err error) {
	t.Helper()
	requireErrorStatus(t, err, server.ErrorInvalidClient, 401)
	if got := serverErrorDescription(t, err); got != outsideValidityPeriod {
		t.Fatalf("error description = %q, want %q", got, outsideValidityPeriod)
	}
}

// TestSelfSignedTLSClientAuthRefusesCertificateOutsideValidityPeriod
// covers a registered self-signed certificate that has expired, or
// isn't valid yet, at the server's clock: its thumbprint still matches,
// and it is refused.
func TestSelfSignedTLSClientAuthRefusesCertificateOutsideValidityPeriod(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	day := 24 * time.Hour
	for name, validity := range map[string][2]time.Time{
		"expired 30 days ago":       {now.Add(-395 * day), now.Add(-30 * day)},
		"expired ten years ago":     {now.Add(-11 * 365 * day), now.Add(-10 * 365 * day)},
		"not valid for another day": {now.Add(day), now.Add(2 * day)},
	} {
		t.Run(name, func(t *testing.T) {
			cert := selfSignedTestClientCertValid(t, validity[0], validity[1])
			requireOutsideValidityPeriod(t, pushSelfSigned(t, cert, now))
		})
	}
}

// TestSelfSignedTLSClientAuthAllowsMaxClockSkew covers the validity
// period's two ends: inclusive (RFC 5280 §4.1.2.5), each extended by
// Limits.MaxClockSkew, and refused a second beyond that.
func TestSelfSignedTLSClientAuthAllowsMaxClockSkew(t *testing.T) {
	notBefore := time.Now().Truncate(time.Second)
	notAfter := notBefore.Add(time.Hour)
	cert := selfSignedTestClientCertValid(t, notBefore, notAfter)
	for _, tc := range []struct {
		name    string
		now     time.Time
		refused bool
	}{
		{"within the validity period", notBefore.Add(30 * time.Minute), false},
		{"MaxClockSkew before notBefore", notBefore.Add(-harnessClockSkew), false},
		{"beyond MaxClockSkew before notBefore", notBefore.Add(-harnessClockSkew - time.Second), true},
		{"MaxClockSkew after notAfter", notAfter.Add(harnessClockSkew), false},
		{"beyond MaxClockSkew after notAfter", notAfter.Add(harnessClockSkew + time.Second), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := pushSelfSigned(t, cert, tc.now)
			if tc.refused {
				requireOutsideValidityPeriod(t, err)
			} else if err != nil {
				t.Fatalf("PushAuthorizationRequest: %v", err)
			}
		})
	}
}

// TestSelfSignedTLSClientAuthJudgesValidityAtServerClock checks that the
// validity period is judged at Dependencies.Clock's time, not the wall
// clock's.
func TestSelfSignedTLSClientAuthJudgesValidityAtServerClock(t *testing.T) {
	wall := time.Now().Truncate(time.Second)
	t.Run("valid now, expired at the server's clock", func(t *testing.T) {
		cert := selfSignedTestClientCertValid(t, wall.Add(-time.Hour), wall.Add(time.Hour))
		requireOutsideValidityPeriod(t, pushSelfSigned(t, cert, wall.Add(2*time.Hour)))
	})
	t.Run("expired now, valid at the server's clock", func(t *testing.T) {
		cert := selfSignedTestClientCertValid(t, wall.Add(-3*time.Hour), wall.Add(-time.Hour))
		if err := pushSelfSigned(t, cert, wall.Add(-2*time.Hour)); err != nil {
			t.Fatalf("PushAuthorizationRequest: %v", err)
		}
	})
}

// TestSelfSignedTLSClientAuthRefusesExpiredCertificateAtTokenEndpoint
// covers the token endpoint: the client authenticates before the code
// is looked at.
func TestSelfSignedTLSClientAuthRefusesExpiredCertificateAtTokenEndpoint(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	cert := selfSignedTestClientCertValid(t, now.Add(-2*time.Hour), now.Add(-time.Hour))
	h := newHarnessWithClientAuthSelfSignedTLSAt(t, cert, now)
	_, err := h.server.ExchangeAuthorizationCode(context.Background(), server.AuthorizationCodeExchangeRequest{
		HTTP: server.FormRequest{Parameters: []server.FormParameter{
			formParam("client_id", testClientID.String()),
			formParam("grant_type", "authorization_code"),
			formParam("code", "unused"),
			formParam("redirect_uri", testRedirectURI),
			formParam("code_verifier", testCodeVerifier),
		}},
		PeerCertificate: cert,
	})
	requireOutsideValidityPeriod(t, err)
}

// TestSelfSignedTLSClientAuthRefusesExpiredCertificateAtBackchannelEndpoint
// covers CIBA's backchannel authentication endpoint, with the same
// request accepted from a certificate within its validity period.
func TestSelfSignedTLSClientAuthRefusesExpiredCertificateAtBackchannelEndpoint(t *testing.T) {
	begin := func(t *testing.T, cert *x509.Certificate) server.BackchannelAuthenticationAction {
		t.Helper()
		client, err := storage.NewRegisteredClient(storage.RegisteredClientConfig{
			ID:                            testClientID,
			RedirectURIs:                  []fapi.RegisteredRedirectURI{testRedirectURI},
			ClientAuthMethod:              storage.ClientAuthMethodSelfSignedTLSClientAuth,
			ExpectedCertificateThumbprint: mtls.Thumbprint(cert),
			SenderConstrain:               storage.SenderConstrainMTLS,
			AllowedScopes:                 []string{"openid", "accounts", "offline_access"},
			BackchannelAuthenticationRequestAlgorithm: fapi.ES256,
		})
		if err != nil {
			t.Fatalf("NewRegisteredClient: %v", err)
		}
		h := newHarnessWithBackchannelOptions(t, memstore.NewBackchannelAuthenticationStore(), nil, func(deps *server.Dependencies) {
			deps.Clients = &fakeClientRepository{clients: map[fapi.ClientID]storage.RegisteredClient{testClientID: client}}
		})
		action, err := h.server.BeginBackchannelAuthentication(context.Background(), server.BeginBackchannelAuthenticationRequest{
			HTTP: server.FormRequest{Parameters: []server.FormParameter{
				formParam("client_id", testClientID.String()),
				formParam("request", h.backchannelRequestObject(t, standardBackchannelParams(t))),
			}},
			PeerCertificate: cert,
		})
		if err != nil {
			t.Fatalf("BeginBackchannelAuthentication: %v", err)
		}
		return action
	}
	now := time.Now()
	if action := begin(t, selfSignedTestClientCert(t)); !isBackchannelInteractionRequired(action) {
		t.Fatalf("within its validity period: action = %#v, want server.BackchannelInteractionRequired", action)
	}
	local, ok := begin(t, selfSignedTestClientCertValid(t, now.Add(-2*time.Hour), now.Add(-time.Hour))).(server.BackchannelAuthenticationLocalError)
	if !ok {
		t.Fatal("expired: action isn't server.BackchannelAuthenticationLocalError")
	}
	requireOutsideValidityPeriod(t, local.Error)
}

// TestCertificateClientAuthRefusesExpiredCertificateUnderEveryChainTrust
// covers the CA-issued methods: an expired certificate is refused with
// the same description whatever Dependencies.ClientCertificateTrust is,
// including the two that verify no chain here.
func TestCertificateClientAuthRefusesExpiredCertificateUnderEveryChainTrust(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	ca := newRevocationCA(t, "validity-ca", now.Add(-48*time.Hour), now.Add(48*time.Hour))
	expired := ca.issue(t, now.Add(-2*time.Hour), now.Add(-time.Hour))
	for name, trust := range map[string]server.ClientCertificateTrust{
		"TrustedClientCAs":                       server.TrustedClientCAs{Roots: ca.pool, Revocation: server.NoClientCertificateRevocationCheck{}},
		"ClientCertificateChainVerifiedUpstream": server.ClientCertificateChainVerifiedUpstream{},
		"NoClientCertificateChainTrust":          server.NoClientCertificateChainTrust{},
	} {
		t.Run(name, func(t *testing.T) {
			requireOutsideValidityPeriod(t, pushWithCertificate(t, expired, trust, now))
		})
	}
}

// TestTLSClientAuthTrustedClientCAsKeepsExactValidity checks that
// MaxClockSkew doesn't widen TrustedClientCAs: crypto/x509 still
// refuses a certificate expired at the server's clock, however
// recently, and the refusal says why.
func TestTLSClientAuthTrustedClientCAsKeepsExactValidity(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	ca := newRevocationCA(t, "exact-ca", now.Add(-48*time.Hour), now.Add(48*time.Hour))
	cert := ca.issue(t, now.Add(-time.Hour), now.Add(-harnessClockSkew/2))
	trust := server.TrustedClientCAs{Roots: ca.pool, Revocation: server.NoClientCertificateRevocationCheck{}}
	requireOutsideValidityPeriod(t, pushWithCertificate(t, cert, trust, now))
}

const caOutsideValidityPeriod = "a CA certificate in the client certificate's chain is outside its validity period"

// subordinateValid is an intermediate CA ca issues, valid over
// [notBefore, notAfter].
func (ca revocationCA) subordinateValid(t *testing.T, name string, notBefore, notAfter time.Time) revocationCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate intermediate key: %v", err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: randomSerial(t), Subject: pkix.Name{CommonName: name},
		NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true, IsCA: true,
	}, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatalf("create intermediate certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse intermediate certificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return revocationCA{cert: cert, key: key, pool: pool}
}

// TestTrustedClientCAsDescribesCAOutsideValidityPeriod covers a client
// certificate valid at the server's clock whose chain passes through an
// intermediate or root CA certificate that isn't: crypto/x509 refuses
// the chain, and the refusal says a CA certificate is outside its
// validity period rather than that the certificate doesn't chain to a
// trusted root, naming neither the certificate nor its dates.
func TestTrustedClientCAsDescribesCAOutsideValidityPeriod(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	day := 24 * time.Hour
	valid := [2]time.Time{now.Add(-day), now.Add(day)}
	expired := [2]time.Time{now.Add(-2 * day), now.Add(-day)}
	notYetValid := [2]time.Time{now.Add(day), now.Add(2 * day)}
	for name, tc := range map[string]struct{ root, intermediate [2]time.Time }{
		"intermediate expired":       {valid, expired},
		"intermediate not yet valid": {valid, notYetValid},
		"root expired":               {expired, valid},
		"root not yet valid":         {notYetValid, valid},
	} {
		t.Run(name, func(t *testing.T) {
			root := newRevocationCA(t, "root-ca", tc.root[0], tc.root[1])
			intermediate := root.subordinateValid(t, "issuing-ca", tc.intermediate[0], tc.intermediate[1])
			cert := intermediate.issue(t, now.Add(-time.Hour), now.Add(time.Hour))
			trust := server.TrustedClientCAs{Roots: root.pool, Intermediates: intermediate.pool, Revocation: server.NoClientCertificateRevocationCheck{}}
			requireChainRefusal(t, pushWithCertificate(t, cert, trust, now), caOutsideValidityPeriod)
		})
	}
	t.Run("expired root issuing the certificate itself", func(t *testing.T) {
		root := newRevocationCA(t, "root-ca", expired[0], expired[1])
		cert := root.issue(t, now.Add(-time.Hour), now.Add(time.Hour))
		trust := server.TrustedClientCAs{Roots: root.pool, Revocation: server.NoClientCertificateRevocationCheck{}}
		requireChainRefusal(t, pushWithCertificate(t, cert, trust, now), caOutsideValidityPeriod)
	})
}

// TestTrustedClientCAsKeepsGenericChainDescription: a chain that fails
// for any other reason is still described as not chaining to a trusted
// root, including one crypto/x509 refuses as a CertificateInvalidError
// of another kind (a certificate not for client authentication).
func TestTrustedClientCAsKeepsGenericChainDescription(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	ca := newRevocationCA(t, "generic-ca", now.Add(-time.Hour), now.Add(time.Hour))
	trust := server.TrustedClientCAs{Roots: ca.pool, Revocation: server.NoClientCertificateRevocationCheck{}}
	const generic = "client certificate does not chain to a trusted root"
	t.Run("another CA", func(t *testing.T) {
		other := newRevocationCA(t, "other-ca", now.Add(-time.Hour), now.Add(time.Hour))
		requireChainRefusal(t, pushWithCertificate(t, other.issue(t, now.Add(-time.Minute), now.Add(time.Hour)), trust, now), generic)
	})
	t.Run("server authentication only", func(t *testing.T) {
		cert := caSignedTestClientCertWithSAN(t, ca.cert, ca.key, func(c *x509.Certificate) {
			c.NotBefore, c.NotAfter = now.Add(-time.Minute), now.Add(time.Hour)
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		})
		requireChainRefusal(t, pushWithCertificate(t, cert, trust, now), generic)
	})
}

// requireChainRefusal fails t unless err is invalid_client (401) with
// description.
func requireChainRefusal(t *testing.T, err error, description string) {
	t.Helper()
	requireErrorStatus(t, err, server.ErrorInvalidClient, 401)
	if got := serverErrorDescription(t, err); got != description {
		t.Fatalf("error description = %q, want %q", got, description)
	}
}

// TestAutomaticRegistrationSelfSignedRefusesExpiredX5C covers an
// automatically registered Relying Party whose RP JWK Set's only "x5c"
// certificate has expired: it is registered, its certificate's
// thumbprint with it, and refused when it authenticates with that
// certificate.
func TestAutomaticRegistrationSelfSignedRefusesExpiredX5C(t *testing.T) {
	key := generateKey(t)
	now := time.Now()
	cert := selfSignedTestClientCertForKey(t, key, func(c *x509.Certificate) {
		c.NotBefore, c.NotAfter = now.Add(-48*time.Hour), now.Add(-24*time.Hour)
	})
	f := setupAutomaticRegistrationFixture(t, testRedirectURI, map[string]any{
		"token_endpoint_auth_method": "self_signed_tls_client_auth",
		"jwks":                       jwksWithCertificates(t, map[string]*ecdsa.PrivateKey{"one": key}, map[string]*x509.Certificate{"one": cert}),
	})
	srv := newAutomaticRegistrationTestServer(t, f, func(cfg *server.Config, deps *server.Dependencies) {
		cfg.ClientCredentialsGrant = true
		cfg.AutomaticRegistration.AllowsClientCredentialsGrant = true
		cfg.AutomaticRegistration.AllowedClientAuthMethods = []storage.ClientAuthMethod{storage.ClientAuthMethodSelfSignedTLSClientAuth}
	})
	requireOutsideValidityPeriod(t, requestClientCredentialsWithCertificate(t, srv, f, cert))
}

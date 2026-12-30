package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	_ "modernc.org/sqlite" // the SQLite driver, registered as "sqlite"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/keys/ephemeral"
	"go.idfoundry.dev/fapigo/server"
	"go.idfoundry.dev/fapigo/sqlstore"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

const (
	testIssuer   = "https://production-as.example"
	testClientID = "test-client"
	testCallback = "https://client.example/callback"
)

// deployment is two instances on one database, and what a client and a
// browser need to reach them.
type deployment struct {
	// http sends each request to the next instance, as the load balancer
	// sends each connection.
	http *http.Client
	// served counts the requests each instance got.
	served [2]atomic.Int64
	// keys are the client's, signing the server's.
	keys, signing keys.KeyManager
}

// newDeployment starts two instances as separate processes would run:
// each opens the database, and builds its server, by itself. The database
// is a SQLite file, so they declare a single instance: PostgreSQL's stores
// are what declare more, and are what the conformance run uses.
func newDeployment(t *testing.T) *deployment {
	t.Helper()
	d := &deployment{}
	d.keys = must(ephemeral.NewKeyManager(map[keys.SigningPurpose]fapi.SignatureAlgorithm{
		keys.ClientAuthentication: fapi.ES256, keys.DPoPProofSigning: fapi.ES256,
	}))(t)
	cfg := settings{Issuer: testIssuer, Clients: []clientSettings{{
		ID: testClientID, RedirectURIs: []string{testCallback}, AllowedScopes: []string{"openid", "accounts", "offline_access"},
		ClientAssertionAlgorithm: "ES256", RequestObjectAlgorithm: "ES256", JWKS: clientJWKS(t, d.keys),
	}}}
	held := testSecrets(t)
	d.signing = must(signingKeys(held.SigningKeyPEM))(t)
	file := filepath.Join(t.TempDir(), "production.db")
	var addrs [2]string
	pool := x509.NewCertPool()
	for n := range addrs {
		ts := httptest.NewTLSServer(d.count(n, startInstance(t, file, cfg, held)))
		t.Cleanup(ts.Close)
		addrs[n] = ts.Listener.Addr().String()
		pool.AddCert(ts.Certificate())
	}
	var next atomic.Int64
	d.http = &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true, // a connection a request, so each goes to the next instance
			TLSClientConfig:   &tls.Config{RootCAs: pool, ServerName: "example.com", MinVersion: tls.VersionTLS12},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, addrs[int(next.Add(1))%len(addrs)])
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return d
}

func (d *deployment) count(n int, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.served[n].Add(1)
		next.ServeHTTP(w, r)
	})
}

func startInstance(t *testing.T, file string, cfg settings, held secrets) http.Handler {
	t.Helper()
	sqlDB := must(sql.Open("sqlite", "file:"+file+"?_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)"))(t)
	t.Cleanup(func() { _ = sqlDB.Close() })
	stores := must(openStores(t.Context(), sqlDB, sqlstore.SQLite, held))(t)
	return must(newInstance(t.Context(), instanceConfig{
		settings: cfg, secrets: held, stores: stores, log: slog.New(slog.DiscardHandler),
		deployment: server.DeploymentSingleInstance,
	}))(t)
}

func testSecrets(t *testing.T) secrets {
	t.Helper()
	der := must(x509.MarshalPKCS8PrivateKey(must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))(t)))(t)
	held := secrets{
		SigningKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		SealingKey:    make([]byte, 32), CookieKey: make([]byte, 32),
	}
	_, _ = rand.Read(held.SealingKey) // never fails (crypto/rand)
	_, _ = rand.Read(held.CookieKey)
	return held
}

// client is a FAPIgo client of the deployment. It is given the endpoints
// and the signing keys rather than discovering them: a fapihttp.Fetcher
// looks the issuer's host up, and this one exists only for d.http.
func (d *deployment) client(t *testing.T) *client.Client {
	t.Helper()
	issuer := must(fapi.ParseIssuerURL(testIssuer))(t)
	endpoint := func(path string) fapi.URL { return must(fapi.ParseEndpointURL(testIssuer + path))(t) }
	algorithms := client.RecommendedAlgorithms()
	algorithms.IDToken = fapi.ES256
	limits := client.RecommendedLimits()
	limits.MaxIDTokenLifetime = 10 * time.Minute // the server's (server.RecommendedLimits)
	return must(client.New(client.Config{
		Issuer: issuer, Endpoints: client.Endpoints{
			Authorization: endpoint(authorizePath), Token: endpoint(tokenPath),
			PushedAuthorizationRequest: endpoint(parPath), UserInfo: endpoint(userInfoPath),
		},
		ClientID: testClientID, RedirectURI: testCallback, Profile: client.ProfileFAPISecurity,
		Assurance: client.AssuranceDevelopment, AuthorizationResponseIssPolicy: client.RequireAuthorizationResponseIss,
		Algorithms: algorithms, Limits: limits,
		SenderConstrain: storage.SenderConstrainDPoP, ClientAuthMethod: storage.ClientAuthMethodPrivateKeyJWT,
	}, client.Dependencies{
		Sessions: memstore.NewSessionStore(), Keys: d.keys, IssuerKeys: must(keys.NewLocalIssuerKeys(issuer, d.signing))(t),
		HTTP: d.http, Clock: client.SystemClock{}, Random: rand.Reader,
	}))(t)
}

// browser is a browser of its own, going through the load balancer.
func (d *deployment) browser(t *testing.T) *http.Client {
	t.Helper()
	b := *d.http
	b.Jar = must(cookiejar.New(nil))(t)
	return &b
}

var tagField = regexp.MustCompile(`name="interaction" value="([^"]*)"`)

// decide opens the session's sign-in page and submits its form, returning
// the callback's query.
func decide(t *testing.T, browser *http.Client, session client.AuthorizationSession, form url.Values) *http.Response {
	t.Helper()
	page := must(browser.Get(session.URL().String()))(t)
	body := readBody(t, page)
	tag := tagField.FindStringSubmatch(body)
	if page.StatusCode != http.StatusOK || tag == nil {
		t.Fatalf("sign-in page: %d %s", page.StatusCode, body)
	}
	form.Set("interaction", tag[1])
	res := must(browser.PostForm(testIssuer+decisionPath, form))(t)
	t.Cleanup(func() { _ = res.Body.Close() })
	return res
}

func signIn(choice string) url.Values {
	return url.Values{"username": {username}, "pin": {pin}, "decision": {choice}}
}

// TestSignInAcrossInstances: a sign-in whose every request goes to the
// other instance from the last completes under production assurance, and
// so do UserInfo and a refresh. The user's sub is pairwise throughout.
func TestSignInAcrossInstances(t *testing.T) {
	d := newDeployment(t)
	c := d.client(t)
	session := must(c.BeginAuthorization(t.Context(), client.BeginAuthorizationRequest{
		Scope: []string{"openid", "accounts", "offline_access"}, Claims: client.RequestedClaims{UserInfo: []string{"email"}},
	}))(t)
	res := decide(t, d.browser(t), session, signIn("approve"))
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("decision: %d %s, want a redirect to the client", res.StatusCode, readBody(t, res))
	}
	callback := must(res.Location())(t)
	result := must(c.CompleteAuthorization(t.Context(), client.AuthorizationCallback{RawQuery: callback.RawQuery, Session: session.Handle()}))(t)
	done, ok := result.(client.CompletionSuccess)
	if !ok {
		t.Fatalf("CompleteAuthorization = %T, want success", result)
	}
	if !strings.HasPrefix(done.Tokens.Subject, "pw:") {
		t.Errorf("sub = %q, want a pairwise one", done.Tokens.Subject)
	}

	refreshed := must(c.RefreshTokens(t.Context(), client.RefreshTokenRequest{Tokens: done.Tokens}))(t)
	info := must(c.FetchUserInfo(t.Context(), refreshed))(t)
	if info.Subject != done.Tokens.Subject || string(info.Parameters["email"]) != `"conformance-test-user@example.com"` {
		t.Errorf("UserInfo = %q %s, want the ID token's sub and the user's email", info.Subject, info.Parameters)
	}
	req := must(http.NewRequestWithContext(t.Context(), http.MethodGet, testIssuer+userInfoPath, nil))(t)
	userInfo := must(c.ProtectedResource(refreshed).Do(t.Context(), req))(t)
	defer func() { _ = userInfo.Body.Close() }()
	if userInfo.StatusCode != http.StatusOK || userInfo.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("UserInfo returned HTTP %d, Cache-Control %q, want 200 and no-store", userInfo.StatusCode, userInfo.Header.Get("Cache-Control"))
	}
	for n := range d.served {
		if d.served[n].Load() < 3 {
			t.Errorf("instance %d served %d requests, want the sign-in spread over both", n, d.served[n].Load())
		}
	}
}

// TestRefusalsReachTheRightPlace: the client hears of a refusal once the
// user has signed in, and of nothing before that. A request that can't be
// begun, or a sign-in that fails, ends on an error page.
func TestRefusalsReachTheRightPlace(t *testing.T) {
	d := newDeployment(t)
	c := d.client(t)
	begin := func(t *testing.T) client.AuthorizationSession {
		return must(c.BeginAuthorization(t.Context(), client.BeginAuthorizationRequest{Scope: []string{"openid"}}))(t)
	}
	wantErrorPage := func(t *testing.T, res *http.Response, status int) {
		t.Helper()
		if body := readBody(t, res); res.StatusCode != status || res.Header.Get("Location") != "" || !strings.Contains(body, "Sign-in error") {
			t.Errorf("got %d, Location %q, %s; want a %d error page", res.StatusCode, res.Header.Get("Location"), body, status)
		}
	}

	t.Run("the user declines", func(t *testing.T) {
		res := decide(t, d.browser(t), begin(t), signIn("deny"))
		if location := res.Header.Get("Location"); !strings.HasPrefix(location, testCallback+"?") || !strings.Contains(location, "error=access_denied") {
			t.Errorf("redirected to %q, want access_denied at the client", location)
		}
	})
	t.Run("the wrong PIN", func(t *testing.T) {
		form := signIn("deny")
		form.Set("pin", "1111")
		wantErrorPage(t, decide(t, d.browser(t), begin(t), form), http.StatusForbidden)
	})
	t.Run("another browser's form", func(t *testing.T) {
		form := signIn("approve")
		form.Set("interaction", "tag")
		res := must(d.browser(t).PostForm(testIssuer+decisionPath, form))(t)
		t.Cleanup(func() { _ = res.Body.Close() })
		wantErrorPage(t, res, http.StatusBadRequest)
	})
	t.Run("a request_uri already used", func(t *testing.T) {
		session, browser := begin(t), d.browser(t)
		if res := decide(t, browser, session, signIn("approve")); res.StatusCode != http.StatusSeeOther {
			t.Fatalf("first use: %d", res.StatusCode)
		}
		res := must(browser.Get(session.URL().String()))(t)
		t.Cleanup(func() { _ = res.Body.Close() })
		wantErrorPage(t, res, http.StatusBadRequest)
	})
	// Each names the client's own redirect URI, as the suite's do, which
	// the server must not take as somewhere to send the error.
	for name, change := range map[string]func(q, pushed url.Values){
		"no pushed request": func(q, _ url.Values) { q.Set("response_type", "code"); q.Set("scope", "openid") },
		"a request_uri nobody pushed": func(q, _ url.Values) {
			q.Set("request_uri", "urn:ietf:params:oauth:request_uri:unknown")
		},
		"another client's request_uri": func(q, pushed url.Values) {
			q.Set("request_uri", pushed.Get("request_uri"))
			q.Set("client_id", "another-client")
		},
	} {
		t.Run(name, func(t *testing.T) {
			pushedTo := begin(t).URL().URL()
			q := url.Values{"client_id": {testClientID}, "redirect_uri": {testCallback}}
			change(q, pushedTo.Query())
			res := must(d.browser(t).Get(testIssuer + authorizePath + "?" + q.Encode()))(t)
			t.Cleanup(func() { _ = res.Body.Close() })
			wantErrorPage(t, res, http.StatusBadRequest)
		})
	}
}

// TestInstancesPublishTheSame: both instances publish one metadata
// document and one signing key.
func TestInstancesPublishTheSame(t *testing.T) {
	d := newDeployment(t)
	for _, path := range []string{"/.well-known/openid-configuration", jwksPath} {
		var bodies [2]string
		for n := range bodies {
			res := must(d.http.Get(testIssuer + path))(t)
			bodies[n] = readBody(t, res)
			if res.StatusCode != http.StatusOK {
				t.Fatalf("%s: %d %s", path, res.StatusCode, bodies[n])
			}
		}
		if bodies[0] != bodies[1] {
			t.Errorf("%s differs between the instances: %s and %s", path, bodies[0], bodies[1])
		}
	}
}

// TestReadJSONRefusesUnknownMembers: a misspelled setting is an error, not
// a default.
func TestReadJSONRefusesUnknownMembers(t *testing.T) {
	for content, ok := range map[string]bool{
		`{"issuer":"https://as.example"}`:  true,
		`{"isssuer":"https://as.example"}`: false,
	} {
		path := filepath.Join(t.TempDir(), "settings.json")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := readJSON(path, &settings{}); (err == nil) != ok {
			t.Errorf("readJSON(%s) = %v, want accepted %v", content, err, ok)
		}
	}
	if err := readJSON("", &settings{}); err == nil {
		t.Error("readJSON with no path = nil error")
	}
}

func clientJWKS(t *testing.T, km keys.KeyManager) json.RawMessage {
	t.Helper()
	set := must(keys.PublicJWKS(t.Context(), []keys.SigningKeyUse{{Manager: km, Purpose: keys.ClientAuthentication, Algorithm: fapi.ES256}}, nil))(t)
	return must(json.Marshal(set))(t)
}

func readBody(t *testing.T, res *http.Response) string {
	t.Helper()
	body, err := io.ReadAll(res.Body)
	if err != nil && !errors.Is(err, http.ErrBodyReadAfterClose) {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	return string(body)
}

// must returns v, failing the test it is then given on err.
func must[T any](v T, err error) func(*testing.T) T {
	return func(t *testing.T) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

package client_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/internal/jwe"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/keys/ephemeral"
)

// multiAlgorithmDecrypter holds a key for each key-management algorithm
// for both decryption purposes, as an HSM-backed keys.Decrypter might
// mid-migration, and records each unwrap it's asked for: it would open
// a JWE under either algorithm, so only the client's own check can
// refuse the one it didn't register.
type multiAlgorithmDecrypter struct {
	byAlgorithm map[fapi.KeyManagementAlgorithm]*ephemeral.KeyManager

	mu      sync.Mutex
	unwraps []fapi.KeyManagementAlgorithm
}

func newMultiAlgorithmDecrypter(t *testing.T) *multiAlgorithmDecrypter {
	t.Helper()
	d := &multiAlgorithmDecrypter{byAlgorithm: map[fapi.KeyManagementAlgorithm]*ephemeral.KeyManager{}}
	for _, alg := range []fapi.KeyManagementAlgorithm{fapi.RSAOAEP256, fapi.ECDHESA256KW} {
		km, err := ephemeral.NewKeyManagerWithDecryption(nil, map[keys.DecryptionPurpose]fapi.KeyManagementAlgorithm{
			keys.IDTokenDecryption: alg, keys.UserInfoDecryption: alg,
		})
		if err != nil {
			t.Fatalf("NewKeyManagerWithDecryption(%v): %v", alg, err)
		}
		d.byAlgorithm[alg] = km
	}
	return d
}

func (d *multiAlgorithmDecrypter) UnwrapContentEncryptionKey(ctx context.Context, req keys.UnwrapRequest) ([]byte, error) {
	d.mu.Lock()
	d.unwraps = append(d.unwraps, req.Algorithm)
	d.mu.Unlock()
	km, ok := d.byAlgorithm[req.Algorithm]
	if !ok {
		return nil, fmt.Errorf("multiAlgorithmDecrypter: no key for %v", req.Algorithm)
	}
	return km.UnwrapContentEncryptionKey(ctx, req)
}

func (d *multiAlgorithmDecrypter) EncryptionPublicKey(ctx context.Context, purpose keys.DecryptionPurpose, alg fapi.KeyManagementAlgorithm) (keys.PublicKeyInfo, error) {
	km, ok := d.byAlgorithm[alg]
	if !ok {
		return keys.PublicKeyInfo{}, fmt.Errorf("multiAlgorithmDecrypter: no key for %v", alg)
	}
	return km.EncryptionPublicKey(ctx, purpose, alg)
}

// publicKey is d's public key for purpose under alg.
func (d *multiAlgorithmDecrypter) publicKey(t *testing.T, purpose keys.DecryptionPurpose, alg fapi.KeyManagementAlgorithm) crypto.PublicKey {
	t.Helper()
	info, err := d.EncryptionPublicKey(context.Background(), purpose, alg)
	if err != nil {
		t.Fatalf("EncryptionPublicKey(%v): %v", alg, err)
	}
	return info.PublicKey
}

// takeUnwraps returns the algorithms d was asked to unwrap under since
// it last did, and forgets them.
func (d *multiAlgorithmDecrypter) takeUnwraps() []fapi.KeyManagementAlgorithm {
	d.mu.Lock()
	defer d.mu.Unlock()
	taken := d.unwraps
	d.unwraps = nil
	return taken
}

// jweDowngrade is one encrypted response a client didn't register for:
// the algorithm pair it registered, and the one the response uses,
// encrypted to the client's own key for that algorithm.
type jweDowngrade struct {
	registeredAlg fapi.KeyManagementAlgorithm
	registeredEnc fapi.ContentEncryptionAlgorithm
	sentAlg       fapi.KeyManagementAlgorithm
	sentEnc       fapi.ContentEncryptionAlgorithm
}

// jweDowngrades are the responses TestCompleteAuthorizationRefusesAnUnregisteredIDTokenEncryption
// and TestFetchUserInfoRefusesAnUnregisteredEncryption send: each
// content encryption in place of the other, and each key-management
// algorithm in place of the other.
var jweDowngrades = map[string]jweDowngrade{
	"A256CBC-HS512 for A256GCM":          {fapi.RSAOAEP256, fapi.A256GCM, fapi.RSAOAEP256, fapi.A256CBCHS512},
	"A256GCM for A256CBC-HS512":          {fapi.ECDHESA256KW, fapi.A256CBCHS512, fapi.ECDHESA256KW, fapi.A256GCM},
	"RSA-OAEP-256 for ECDH-ES+A256KW":    {fapi.ECDHESA256KW, fapi.A256GCM, fapi.RSAOAEP256, fapi.A256GCM},
	"ECDH-ES+A256KW for RSA-OAEP-256":    {fapi.RSAOAEP256, fapi.A256GCM, fapi.ECDHESA256KW, fapi.A256GCM},
	"both changed, RSA-OAEP-256 to ECDH": {fapi.RSAOAEP256, fapi.A256GCM, fapi.ECDHESA256KW, fapi.A256CBCHS512},
}

// newClientForIDTokenEncryption is newTestClientWithEncryptedIDToken
// with decrypter as the client's Decryption, registered for regAlg and
// regEnc, and a fake AS encrypting each ID token under sentAlg and
// sentEnc to decrypter's key for sentAlg.
func newClientForIDTokenEncryption(t *testing.T, decrypter *multiAlgorithmDecrypter, c jweDowngrade) (*client.Client, *fakeAS) {
	t.Helper()
	as := newFakeAS(t, testIssuer, false)
	ts := httptest.NewServer(as.handler())
	t.Cleanup(ts.Close)
	as.encryptIDTokenTo = decrypter.publicKey(t, keys.IDTokenDecryption, c.sentAlg)
	as.encryptIDTokenAlg = c.sentAlg
	as.encryptIDTokenEnc = c.sentEnc

	cfg := validConfig(t)
	cfg.Algorithms.IDTokenKeyManagement = c.registeredAlg
	cfg.Algorithms.IDTokenContentEncryption = c.registeredEnc
	parURL, err := fapi.ParseEndpointURL(ts.URL+"/par", fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatalf("ParseEndpointURL(par): %v", err)
	}
	tokenURL, err := fapi.ParseEndpointURL(ts.URL+"/token", fapi.AllowLoopbackHTTP())
	if err != nil {
		t.Fatalf("ParseEndpointURL(token): %v", err)
	}
	cfg.Endpoints.PushedAuthorizationRequest = parURL
	cfg.Endpoints.Token = tokenURL

	deps := validDependencies(t)
	deps.HTTP = ts.Client()
	deps.IssuerKeys = &fakeIssuerKeySource{keys: map[keys.IssuerVerificationPurpose]crypto.PublicKey{
		keys.JARMVerification:    &as.jarmKey.PublicKey,
		keys.IDTokenVerification: &as.idTokenKey.PublicKey,
	}}
	deps.Decryption = decrypter

	cl, err := client.New(cfg, deps)
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	return cl, as
}

// TestCompleteAuthorizationRefusesAnUnregisteredIDTokenEncryption: a
// client registered for one key-management algorithm and content
// encryption refuses, end to end over HTTP, a token response whose ID
// token is encrypted to its own key under another (OIDC Core §10.2:
// the client registered id_token_encrypted_response_alg and _enc), and
// asks its Decrypter for nothing, though that Decrypter holds a key for
// both algorithms and would open it. The same AS encrypting under the
// registered pair completes the flow.
func TestCompleteAuthorizationRefusesAnUnregisteredIDTokenEncryption(t *testing.T) {
	decrypter := newMultiAlgorithmDecrypter(t)
	for name, c := range jweDowngrades {
		t.Run(name, func(t *testing.T) {
			requireIDTokenDowngradeRefused(t, decrypter, c)
			requireRegisteredIDTokenEncryption(t, decrypter, c)
		})
	}
}

// requireIDTokenDowngradeRefused fails unless a client registered for
// c's registered pair refuses an ID token encrypted under its sent one,
// and asks decrypter for nothing.
func requireIDTokenDowngradeRefused(t *testing.T, decrypter *multiAlgorithmDecrypter, c jweDowngrade) {
	t.Helper()
	ctx := context.Background()
	decrypter.takeUnwraps()
	cl, as := newClientForIDTokenEncryption(t, decrypter, c)
	session, err := cl.BeginAuthorization(ctx, client.BeginAuthorizationRequest{Scope: []string{"openid", "accounts"}})
	if err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}
	result, err := cl.CompleteAuthorization(ctx, client.AuthorizationCallback{RawQuery: as.callbackFor(t, as.lastState, "auth-code-downgrade", ""), Session: session.Handle()})
	var cerr *client.Error
	if !errors.As(err, &cerr) || cerr.Code() != client.ErrorInvalidResponse || cerr.PublicDescription() != "ID token decryption failed" {
		t.Fatalf("CompleteAuthorization = (%T, %v), want ErrorInvalidResponse %q", result, err, "ID token decryption failed")
	}
	if got := decrypter.takeUnwraps(); len(got) != 0 {
		t.Errorf("the Decrypter was asked to unwrap under %v, want no unwrap", got)
	}
}

// requireRegisteredIDTokenEncryption fails unless the flow completes when
// the AS encrypts the ID token under c's registered pair, unwrapping it
// once.
func requireRegisteredIDTokenEncryption(t *testing.T, decrypter *multiAlgorithmDecrypter, c jweDowngrade) {
	t.Helper()
	cl, as := newClientForIDTokenEncryption(t, decrypter, jweDowngrade{c.registeredAlg, c.registeredEnc, c.registeredAlg, c.registeredEnc})
	tokens := completeFlow(t, cl, as, client.BeginAuthorizationRequest{Scope: []string{"openid", "accounts"}}, "auth-code-registered")
	if !tokens.HasIDToken || strings.Count(tokens.IDToken.Reveal(), ".") != 4 {
		t.Errorf("the registered pair's flow: HasIDToken=%v, %d segments, want an encrypted ID token", tokens.HasIDToken, strings.Count(tokens.IDToken.Reveal(), ".")+1)
	}
	if got := decrypter.takeUnwraps(); len(got) != 1 || got[0] != c.registeredAlg {
		t.Errorf("the registered pair's flow unwrapped under %v, want once under %v", got, c.registeredAlg)
	}
}

// TestFetchUserInfoRefusesAnUnregisteredEncryption is
// TestCompleteAuthorizationRefusesAnUnregisteredIDTokenEncryption for a
// signed-then-encrypted UserInfo response (OIDC Core §5.3.2:
// userinfo_encrypted_response_alg and _enc).
func TestFetchUserInfoRefusesAnUnregisteredEncryption(t *testing.T) {
	userInfoKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate userinfo key: %v", err)
	}
	decrypter := newMultiAlgorithmDecrypter(t)
	for name, c := range jweDowngrades {
		t.Run(name, func(t *testing.T) {
			decrypter.takeUnwraps()
			fetch := func(sentAlg fapi.KeyManagementAlgorithm, sentEnc fapi.ContentEncryptionAlgorithm) error {
				recipient := decrypter.publicKey(t, keys.UserInfoDecryption, sentAlg)
				ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					signed := signUserInfoJWS(t, userInfoKey, map[string]any{"sub": userInfoTestSubject, "iss": testIssuer, "aud": testClientID})
					encrypted, err := jwe.Encrypt(jwe.EncryptRequest{
						Algorithm: sentAlg, Encryption: sentEnc, RecipientKey: recipient, ContentType: "JWT", Plaintext: []byte(signed),
					})
					if err != nil {
						t.Errorf("jwe.Encrypt: %v", err)
					}
					w.Header().Set("Content-Type", "application/jwt")
					_, _ = w.Write([]byte(encrypted))
				}))
				defer ts.Close()
				cl := newUserInfoTestClient(t, ts, &userInfoKey.PublicKey, func(cfg *client.Config) {
					cfg.Algorithms.UserInfoKeyManagement = c.registeredAlg
					cfg.Algorithms.UserInfoContentEncryption = c.registeredEnc
				}, func(deps *client.Dependencies) {
					deps.Decryption = decrypter
				})
				_, err := cl.FetchUserInfo(context.Background(), userInfoTestTokens())
				return err
			}

			err := fetch(c.sentAlg, c.sentEnc)
			var cerr *client.Error
			if !errors.As(err, &cerr) || cerr.Code() != client.ErrorInvalidResponse {
				t.Fatalf("FetchUserInfo = %v, want ErrorInvalidResponse", err)
			}
			if got := decrypter.takeUnwraps(); len(got) != 0 {
				t.Errorf("the Decrypter was asked to unwrap under %v, want no unwrap", got)
			}

			if err := fetch(c.registeredAlg, c.registeredEnc); err != nil {
				t.Fatalf("FetchUserInfo under the registered pair: %v", err)
			}
			if got := decrypter.takeUnwraps(); len(got) != 1 || got[0] != c.registeredAlg {
				t.Errorf("the registered pair's fetch unwrapped under %v, want once under %v", got, c.registeredAlg)
			}
		})
	}
}

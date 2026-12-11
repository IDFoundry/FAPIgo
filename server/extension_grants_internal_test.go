package server

import (
	"context"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"go.idfoundry.dev/fapigo/storage"
)

func TestValidateAdditionalGrantTypes(t *testing.T) {
	const preAuthorizedCode = "urn:ietf:params:oauth:grant-type:pre-authorized_code"
	if err := validateAdditionalGrantTypes([]string{preAuthorizedCode, "urn:example:other"}); err != nil {
		t.Errorf("validateAdditionalGrantTypes(valid) = %v", err)
	}
	for name, grantTypes := range map[string][]string{
		"served by the package": {"authorization_code"},
		"CIBA":                  {CIBAGrantType},
		"password":              {"password"},
		"implicit":              {"implicit"},
		"empty":                 {""},
		"with a space":          {"a b"},
		"with a control":        {"a\x7f"},
		"duplicate":             {preAuthorizedCode, preAuthorizedCode},
	} {
		if err := validateAdditionalGrantTypes(grantTypes); err == nil {
			t.Errorf("validateAdditionalGrantTypes(%s) = nil error, want refusal", name)
		}
	}
}

// TestTokenEndpointRequestBoundsItsOwnParameters: Parameters and
// Resources hold a request's form to the parameter bound themselves,
// not only through TokenEndpointRequestFromHTTP, so not even the
// repeatable "resource" escapes it in a form that didn't come from
// there.
func TestTokenEndpointRequestBoundsItsOwnParameters(t *testing.T) {
	params := []FormParameter{{Name: "grant_type", Value: "x"}}
	for range maxFormParameters {
		params = append(params, FormParameter{Name: resourceParameter, Value: "https://rs.example"})
	}
	req := TokenEndpointRequest{parts: holdParts(httpRequestParts{HTTP: FormRequest{Parameters: params}})}
	if _, err := req.Parameters(); err == nil {
		t.Fatalf("Parameters accepted %d parameters", len(params))
	}
	if got := req.Resources(); got != nil {
		t.Fatalf("Resources = %d values, want nil", len(got))
	}
}

// failingNonceStore can't issue a nonce.
type failingNonceStore struct{}

func (failingNonceStore) Issue(context.Context, storage.NonceIssuance) error {
	return errors.New("nonce store unavailable")
}

func (failingNonceStore) Lookup(context.Context, storage.NonceLookup) (storage.NonceRecord, error) {
	return storage.NonceRecord{}, errors.New("nonce store unavailable")
}

// serverWithFailingNonces is a Server whose nonce store can't issue.
// Only its DPoP nonces are set up: its dpopProofCheck has the nonce
// store and a one-minute nonce lifetime, and nothing a proof is checked
// against.
func serverWithFailingNonces() *Server {
	s := &Server{deps: Dependencies{Nonces: failingNonceStore{}, Random: rand.Reader}}
	s.dpop = serverDPoPProofCheck(Config{Limits: Limits{DPoPNonceLifetime: time.Minute}}, s.deps)
	return s
}

// TestNextDPoPNonceFailsWhenItCantIssue covers a nonce store that can't
// issue: a DPoP-bound client's token response fails with server_error
// rather than going out without the nonce it needs next.
func TestNextDPoPNonceFailsWhenItCantIssue(t *testing.T) {
	s := serverWithFailingNonces()
	var dpopClient storage.RegisteredClient // the zero value is DPoP-bound
	if _, err := s.nextDPoPNonce(context.Background(), dpopClient, time.Now()); err == nil || err.Code() != ErrorServerError {
		t.Errorf("nextDPoPNonce = %v, want server_error", err)
	}
	var result TokenResult
	if err := s.addNextDPoPNonce(context.Background(), dpopClient, time.Now(), &result); err == nil || err.Code() != ErrorServerError {
		t.Errorf("addNextDPoPNonce = %v, want server_error", err)
	}
}

// TestDPoPNonceCheckFailsWhenItCantIssue: a challenge that can't carry a
// nonce is server_error, not a use_dpop_nonce the client can't answer.
func TestDPoPNonceCheckFailsWhenItCantIssue(t *testing.T) {
	nonces := newDPoPNonces(failingNonceStore{}, rand.Reader, time.Minute)
	if err := nonces.check(context.Background(), "", time.Now()); err == nil || err.Code() != ErrorServerError {
		t.Errorf("check = %v, want server_error", err)
	}
}

// TestPushedResultFailsWhenItCantIssue: at the PAR endpoint too, a nonce
// store that can't issue fails the request with server_error, and no
// request_uri goes out without the nonce the client needs next.
func TestPushedResultFailsWhenItCantIssue(t *testing.T) {
	s := serverWithFailingNonces()
	result, err := s.pushedResult(context.Background(), "client-1", signedKey{}, "urn:ietf:params:oauth:request_uri:pushed", time.Now())
	var serverErr *Error
	if !errors.As(err, &serverErr) || serverErr.Code() != ErrorServerError || result.RequestURI != (RequestURI{}) {
		t.Errorf("pushedResult = %v, %v; want server_error and no request_uri", result, err)
	}
}

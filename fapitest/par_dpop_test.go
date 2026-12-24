package fapitest_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/fapihttp"
	"go.idfoundry.dev/fapigo/fapitest"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/keys/ephemeral"
	"go.idfoundry.dev/fapigo/server"
)

// exchange is one request the harness's client sent to the PAR or token
// endpoint, and how it was answered.
type exchange struct {
	path   string
	status int
	// proof reports whether the request carried a DPoP header.
	proof bool
	// errorCode is an error response's "error" member, and nonce whether
	// that response carried a DPoP-Nonce header.
	errorCode string
	nonce     bool
}

// exchangeRecorder is a fapihttp.HTTPClient that relays to next and
// records each exchange with the PAR and token endpoints.
type exchangeRecorder struct {
	next fapihttp.HTTPClient

	mu   sync.Mutex
	seen []exchange
}

func (r *exchangeRecorder) Do(req *http.Request) (*http.Response, error) {
	res, err := r.next.Do(req)
	if err != nil {
		return res, err
	}
	if req.URL.Path != "/par" && req.URL.Path != "/token" {
		return res, nil
	}
	x := exchange{path: req.URL.Path, status: res.StatusCode, proof: req.Header.Get("DPoP") != ""}
	if res.StatusCode >= http.StatusBadRequest {
		body, readErr := io.ReadAll(res.Body)
		if closeErr := res.Body.Close(); readErr == nil {
			readErr = closeErr
		}
		if readErr != nil {
			return nil, readErr
		}
		res.Body = io.NopCloser(bytes.NewReader(body))
		var oauthError struct {
			Error string `json:"error"`
		}
		if err := json.Unmarshal(body, &oauthError); err != nil {
			return nil, err
		}
		x.errorCode = oauthError.Error
		x.nonce = res.Header.Get("DPoP-Nonce") != ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen = append(r.seen, x)
	return res, nil
}

func (r *exchangeRecorder) exchanges() []exchange {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.seen)
}

// TestPushedRequestIsChallengedForADPoPNonce confirms the harness's PAR
// endpoint hands the client's DPoP proof to the server. Under
// Config.DPoPNonces the server requires a nonce there too, so a client's
// first pushed request, whose proof can't carry one yet, is challenged
// (RFC 9449 §8: 400 use_dpop_nonce with a DPoP-Nonce header) and its
// retry accepted. By its token request the client holds a nonce, so
// that request isn't challenged. An endpoint that dropped the proof
// would accept the first pushed request, and nothing in the flow would
// be challenged at all.
func TestPushedRequestIsChallengedForADPoPNonce(t *testing.T) {
	rec := &exchangeRecorder{}
	h := fapitest.New(t, fapitest.Config{
		Profile:    server.ProfileFAPISecurity,
		DPoPNonces: true,
		Client: func(_ *client.Config, deps *client.Dependencies) {
			rec.next = deps.HTTP
			deps.HTTP = rec
		},
	})
	if _, err := h.RunAuthorizationCodeFlow(context.Background(), offlineScope); err != nil {
		t.Fatalf("RunAuthorizationCodeFlow: %v", err)
	}

	want := []exchange{
		{path: "/par", status: http.StatusBadRequest, proof: true, errorCode: "use_dpop_nonce", nonce: true},
		{path: "/par", status: http.StatusCreated, proof: true},
		{path: "/token", status: http.StatusOK, proof: true},
	}
	if got := rec.exchanges(); !slices.Equal(got, want) {
		t.Fatalf("exchanges with the PAR and token endpoints:\n got %+v\nwant %+v", got, want)
	}
}

// dpopKeySwitch is a keys.KeyManager that signs DPoP proofs with a
// second key once switched, and leaves every other purpose to the
// manager it wraps.
type dpopKeySwitch struct {
	keys.KeyManager
	other    keys.KeyManager
	switched atomic.Bool
}

func (k *dpopKeySwitch) manager(purpose keys.SigningPurpose) keys.KeyManager {
	if purpose == keys.DPoPProofSigning && k.switched.Load() {
		return k.other
	}
	return k.KeyManager
}

func (k *dpopKeySwitch) Sign(ctx context.Context, req keys.SigningRequest) (keys.Signature, error) {
	return k.manager(req.Purpose).Sign(ctx, req)
}

func (k *dpopKeySwitch) PublicKey(ctx context.Context, purpose keys.SigningPurpose, algorithm fapi.SignatureAlgorithm) (keys.PublicKeyInfo, error) {
	return k.manager(purpose).PublicKey(ctx, purpose, algorithm)
}

// TestAuthorizationCodeIsBoundToThePushedRequestsDPoPKey confirms the
// server binds an authorization code to the key that signed the pushed
// request's DPoP proof (RFC 9449 §10): a client that pushes the request
// under one key and redeems the code under another is refused. The
// harness's PAR endpoint has to pass the proof on for that; without it
// the code is bound to no key, and the second key's holder gets tokens.
func TestAuthorizationCodeIsBoundToThePushedRequestsDPoPKey(t *testing.T) {
	keySwitch := &dpopKeySwitch{}
	h := fapitest.New(t, fapitest.Config{
		Profile: server.ProfileFAPISecurity,
		Client: func(cfg *client.Config, deps *client.Dependencies) {
			other, err := ephemeral.NewKeyManager(map[keys.SigningPurpose]fapi.SignatureAlgorithm{keys.DPoPProofSigning: cfg.Algorithms.DPoP})
			if err != nil {
				t.Fatalf("ephemeral.NewKeyManager: %v", err)
			}
			keySwitch.KeyManager, keySwitch.other = deps.Keys, other
			deps.Keys = keySwitch
		},
	})
	ctx := context.Background()

	session, err := h.Client.BeginAuthorization(ctx, client.BeginAuthorizationRequest{Scope: offlineScope})
	if err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}
	callback, err := h.CaptureCallback(ctx, session)
	if err != nil {
		t.Fatalf("CaptureCallback: %v", err)
	}

	keySwitch.switched.Store(true)
	tokens, err := h.RunAuthorizationCodeFlowWithCallback(ctx, session.Handle(), callback)
	var clientErr *client.Error
	if !errors.As(err, &clientErr) {
		t.Fatalf("redeeming the code under another DPoP key: tokens %v, err %v; want a *client.Error", tokens, err)
	}
	if response, ok := clientErr.ServerResponse(); !ok || response.Code != "invalid_grant" {
		t.Fatalf("redeeming the code under another DPoP key: server response %+v (%v), err %v; want invalid_grant", response, ok, err)
	}
}

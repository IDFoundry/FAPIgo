package client_test

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"testing"

	"go.idfoundry.dev/fapigo/client"
)

// TestZeroResourceClient: a ResourceClient no constructor made refuses
// every request with an error rather than panicking.
func TestZeroResourceClient(t *testing.T) {
	target := &url.URL{Scheme: "https", Host: "api.example.com", Path: "/accounts"}
	var rc client.ResourceClient
	rc.UseDPoPNonce(context.Background(), target, "nonce")
	res, err := rc.Do(context.Background(), &http.Request{Method: http.MethodGet, URL: target, Header: http.Header{}})
	if res != nil {
		_ = res.Body.Close()
	}
	var clientErr *client.Error
	if !errors.As(err, &clientErr) || clientErr.Code() != client.ErrorInvalidRequest {
		t.Fatalf("Do on a zero ResourceClient = %v, want ErrorInvalidRequest", err)
	}
}

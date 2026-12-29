package main

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/backchannelhttp"
	"go.idfoundry.dev/fapigo/server"
)

// certificatePEM is der, a certificate, in PEM.
func certificatePEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// TestInteropBackchannelNotifier: a server sends its ping notifications
// with this binary's own notifier unless
// InteropConfig.BackchannelNotifierCAPEM names a certificate authority,
// and then with backchannelhttp.Notifier, the one the module ships. That
// one delivers the same request to an endpoint whose certificate chains
// to the authority, and refuses an endpoint whose certificate doesn't,
// which this binary's notifier, trusting any, delivers to.
func TestInteropBackchannelNotifier(t *testing.T) {
	own, err := InteropConfig{}.backchannelNotifier()
	if _, ok := own.(*httpBackchannelNotifier); err != nil || !ok {
		t.Fatalf("with no option: %T, %v; want this binary's notifier", own, err)
	}

	var gotAuth, gotBody string
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		gotAuth, gotBody = r.Header.Get("Authorization"), string(body)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer ts.Close()
	endpoint, err := fapi.ParseEndpointURL(ts.URL)
	if err != nil {
		t.Fatalf("ParseEndpointURL: %v", err)
	}
	notification := server.BackchannelNotification{
		Endpoint: endpoint, ClientNotificationToken: fapi.NewSecret("notify-token-1"), AuthReqID: "auth-req-1",
	}

	shipped, err := InteropConfig{BackchannelNotifierCAPEM: certificatePEM(ts.Certificate().Raw)}.backchannelNotifier()
	if _, ok := shipped.(*backchannelhttp.Notifier); err != nil || !ok {
		t.Fatalf("with the endpoint's authority: %T, %v; want a backchannelhttp.Notifier", shipped, err)
	}
	if err := shipped.Notify(context.Background(), notification); err != nil {
		t.Fatalf("Notify to an endpoint whose certificate chains to the authority: %v", err)
	}
	if gotAuth != "Bearer notify-token-1" || gotBody != `{"auth_req_id":"auth-req-1"}` {
		t.Errorf("notification = Authorization %q, body %s", gotAuth, gotBody)
	}

	other, _ := selfSignedCert(t)
	untrusting, err := InteropConfig{BackchannelNotifierCAPEM: certificatePEM(other.Certificate[0])}.backchannelNotifier()
	if err != nil {
		t.Fatalf("with another authority: %v", err)
	}
	gotAuth = ""
	if err := untrusting.Notify(context.Background(), notification); err == nil || gotAuth != "" {
		t.Fatalf("Notify to an endpoint whose certificate doesn't chain to the authority = %v, delivered %t; want a refusal", err, gotAuth != "")
	}
	if err := own.Notify(context.Background(), notification); err != nil {
		t.Fatalf("this binary's notifier, to the same endpoint: %v", err)
	}
}

// TestInteropBackchannelNotifierIsTheCIBAServers: a -ciba server is
// built with the notifier the interop option asks for, so one naming no
// certificate isn't built at all; without -ciba nothing sends pings,
// and the option isn't read.
func TestInteropBackchannelNotifierIsTheCIBAServers(t *testing.T) {
	resolved := minimalConfig(t)
	resolved.Interop.BackchannelNotifierCAPEM = "no certificate here"
	_, err := newServerMux(resolved, false, false, false, true, false, "", "")
	if err == nil || !strings.Contains(err.Error(), "backchannel_notifier_ca_pem") {
		t.Fatalf("a -ciba server with a notifier authority holding no certificate: %v, want it refused", err)
	}
	if _, err := newServerMux(resolved, false, false, false, false, false, "", ""); err != nil {
		t.Fatalf("the same configuration without -ciba: %v", err)
	}
	other, _ := selfSignedCert(t)
	resolved.Interop.BackchannelNotifierCAPEM = certificatePEM(other.Certificate[0])
	if _, err := newServerMux(resolved, false, false, false, true, false, "", ""); err != nil {
		t.Fatalf("a -ciba server with a notifier authority: %v", err)
	}
}

func TestHTTPBackchannelNotifierSendsRequiredRequestShape(t *testing.T) {
	var gotMethod, gotContentType, gotAuth string
	var gotBody map[string]any
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotContentType = r.Header.Get("Content-Type")
		gotAuth = r.Header.Get("Authorization")
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		if err := json.Unmarshal(body, &gotBody); err != nil {
			t.Fatalf("unmarshal body: %v", err)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer ts.Close()

	endpoint, err := fapi.ParseEndpointURL(ts.URL)
	if err != nil {
		t.Fatalf("ParseEndpointURL: %v", err)
	}

	notifier := newHTTPBackchannelNotifier()
	if err := notifier.Notify(context.Background(), server.BackchannelNotification{
		Endpoint:                endpoint,
		ClientNotificationToken: fapi.NewSecret("notify-token-1"),
		AuthReqID:               "auth-req-1",
	}); err != nil {
		t.Fatalf("Notify: %v", err)
	}

	if gotMethod != http.MethodPost {
		t.Errorf("Method = %q, want POST", gotMethod)
	}
	if gotContentType != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", gotContentType)
	}
	if gotAuth != "Bearer notify-token-1" {
		t.Errorf("Authorization = %q, want %q", gotAuth, "Bearer notify-token-1")
	}
	if len(gotBody) != 1 || gotBody["auth_req_id"] != "auth-req-1" {
		t.Errorf("body = %+v, want exactly {\"auth_req_id\": \"auth-req-1\"}", gotBody)
	}
}

func TestHTTPBackchannelNotifierDoesNotFollowRedirects(t *testing.T) {
	var invalidEndpointCalled bool
	mux := http.NewServeMux()
	mux.HandleFunc("/notify", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/invalid-notify", http.StatusMovedPermanently)
	})
	mux.HandleFunc("/invalid-notify", func(w http.ResponseWriter, r *http.Request) {
		invalidEndpointCalled = true
		w.WriteHeader(http.StatusOK)
	})
	ts := httptest.NewTLSServer(mux)
	defer ts.Close()

	endpoint, err := fapi.ParseEndpointURL(ts.URL + "/notify")
	if err != nil {
		t.Fatalf("ParseEndpointURL: %v", err)
	}

	notifier := newHTTPBackchannelNotifier()
	if err := notifier.Notify(context.Background(), server.BackchannelNotification{
		Endpoint:                endpoint,
		ClientNotificationToken: fapi.NewSecret("notify-token-1"),
		AuthReqID:               "auth-req-1",
	}); err == nil {
		t.Fatalf("Notify(redirect response) = nil error, want error (a redirect is not 2xx)")
	}
	if invalidEndpointCalled {
		t.Fatalf("Notify followed the redirect and called the endpoint it pointed to — must not follow redirects")
	}
}

func TestHTTPBackchannelNotifierReportsNon2xxAsError(t *testing.T) {
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer ts.Close()

	endpoint, err := fapi.ParseEndpointURL(ts.URL)
	if err != nil {
		t.Fatalf("ParseEndpointURL: %v", err)
	}

	notifier := newHTTPBackchannelNotifier()
	if err := notifier.Notify(context.Background(), server.BackchannelNotification{
		Endpoint:                endpoint,
		ClientNotificationToken: fapi.NewSecret("notify-token-1"),
		AuthReqID:               "auth-req-1",
	}); err == nil {
		t.Fatalf("Notify(401 response) = nil error, want error")
	}
}

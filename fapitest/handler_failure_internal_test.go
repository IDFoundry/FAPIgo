package fapitest

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/server"
)

// recordingReporter stands in for the test in an authServer, keeping
// what its handlers report.
type recordingReporter struct{ failures []string }

func (r *recordingReporter) Errorf(format string, args ...any) {
	r.failures = append(r.failures, fmt.Sprintf(format, args...))
}

// wantOneFailure fails t unless r holds exactly one failure, starting
// with prefix.
func (r *recordingReporter) wantOneFailure(t *testing.T, prefix string) {
	t.Helper()
	if len(r.failures) != 1 || !strings.HasPrefix(r.failures[0], prefix) {
		t.Errorf("reported %q, want one failure starting %q", r.failures, prefix)
	}
}

// brokenWriter is a response whose body can't be written.
type brokenWriter struct{ *httptest.ResponseRecorder }

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("connection reset") }

// TestHandlerFailureAnswersTheRequest: a failure of the harness itself
// inside a handler marks the test failed and answers 500. The handlers
// run on the HTTP server's goroutine, where t.Fatalf ends the goroutine
// and not the test: the request would get no response, and the flow
// waiting on it would hang.
func TestHandlerFailureAnswersTheRequest(t *testing.T) {
	h := New(t, Config{Profile: server.ProfileFAPISecurity})
	session, err := h.Client.BeginAuthorization(context.Background(), client.BeginAuthorizationRequest{Scope: []string{"openid", "accounts"}})
	if err != nil {
		t.Fatalf("BeginAuthorization: %v", err)
	}
	// No request is in flight, and the handler below runs on this
	// goroutine: the server's own goroutines never see these two.
	reported := &recordingReporter{}
	h.authServer.t = reported
	h.authServer.approve.Subject = "not a subject\n"

	authorize := session.URL().URL()
	rec := httptest.NewRecorder()
	h.authServer.handleAuthorize(rec, httptest.NewRequest(http.MethodGet, authorize.String(), nil))
	if rec.Code != http.StatusInternalServerError {
		t.Errorf("the authorization endpoint answered %d, want 500 for a subject the harness can't use", rec.Code)
	}
	if rec.Header().Get("Location") != "" {
		t.Errorf("the failed authorization redirected to %q", rec.Header().Get("Location"))
	}
	reported.wantOneFailure(t, "fapitest: NewSubjectID: ")
}

// TestHandlerFailuresByKind: an outcome a handler doesn't know answers
// 500, and a response that can't be written is reported without a
// second response on top of the one begun.
func TestHandlerFailuresByKind(t *testing.T) {
	t.Run("unknown authorization action", func(t *testing.T) {
		reported := &recordingReporter{}
		rec := httptest.NewRecorder()
		(&authServer{t: reported}).writeAuthorizationAction(rec, nil)
		if rec.Code != http.StatusInternalServerError {
			t.Errorf("answered %d, want 500", rec.Code)
		}
		reported.wantOneFailure(t, "fapitest: unrecognized AuthorizationAction ")
	})
	t.Run("unknown authorization result", func(t *testing.T) {
		reported := &recordingReporter{}
		rec := httptest.NewRecorder()
		(&authServer{t: reported}).writeAuthorizationResult(rec, nil)
		if rec.Code != http.StatusInternalServerError {
			t.Errorf("answered %d, want 500", rec.Code)
		}
		reported.wantOneFailure(t, "fapitest: unrecognized AuthorizationResult ")
	})
	t.Run("a response that can't be written", func(t *testing.T) {
		reported := &recordingReporter{}
		rec := httptest.NewRecorder()
		(&authServer{t: reported}).writeOAuthError(brokenWriter{rec}, http.StatusBadRequest, "invalid_request", "nope")
		if rec.Code != http.StatusBadRequest {
			t.Errorf("status %d, want the 400 already begun", rec.Code)
		}
		reported.wantOneFailure(t, "fapitest: write error response: ")
	})
}

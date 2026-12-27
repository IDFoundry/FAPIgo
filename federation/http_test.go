package federation_test

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.idfoundry.dev/fapigo/federation"
)

func TestSubordinateStatementRequestFromHTTP(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "https://ta.example.org/fetch?sub=https%3A%2F%2Fle.example.org", nil)
	parsed, err := federation.SubordinateStatementRequestFromHTTP(r)
	sub := parsed.Subject
	if err != nil {
		t.Fatalf("SubordinateStatementRequestFromHTTP: %v", err)
	}
	if sub != "https://le.example.org" {
		t.Errorf("sub = %q, want https://le.example.org", sub)
	}
}

func TestSubordinateStatementRequestFromHTTPRejectsMissingSub(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "https://ta.example.org/fetch", nil)
	_, err := federation.SubordinateStatementRequestFromHTTP(r)
	var fedErr *federation.Error
	if !errors.As(err, &fedErr) || fedErr.Code() != federation.ErrorInvalidRequest || fedErr.HTTPStatus() != http.StatusBadRequest {
		t.Errorf("error = %v, want a *federation.Error with code invalid_request/400", err)
	}
}

func TestSubordinateStatementRequestFromHTTPRejectsInvalidSub(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "https://ta.example.org/fetch?sub=not-a-url", nil)
	_, err := federation.SubordinateStatementRequestFromHTTP(r)
	var fedErr *federation.Error
	if !errors.As(err, &fedErr) || fedErr.Code() != federation.ErrorInvalidRequest {
		t.Errorf("error = %v, want a *federation.Error with code invalid_request", err)
	}
}

func TestRejectUnsupportedListingFiltersAllowsPlainRequest(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "https://ta.example.org/list", nil)
	if err := federation.RejectUnsupportedListingFilters(r); err != nil {
		t.Errorf("RejectUnsupportedListingFilters(no filters) = %v, want nil", err)
	}
}

func TestRejectUnsupportedListingFiltersRejectsEachFilter(t *testing.T) {
	for _, param := range []string{"entity_type", "trust_marked", "trust_mark_type", "intermediate"} {
		t.Run(param, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "https://ta.example.org/list?"+param+"=x", nil)
			err := federation.RejectUnsupportedListingFilters(r)
			var fedErr *federation.Error
			if !errors.As(err, &fedErr) || fedErr.Code() != federation.ErrorUnsupportedParameter || fedErr.HTTPStatus() != http.StatusBadRequest {
				t.Errorf("error = %v, want a *federation.Error with code unsupported_parameter/400", err)
			}
		})
	}
}

func TestSubordinateListingFiltersFromHTTPAllowsPlainRequest(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "https://ta.example.org/list", nil)
	filters, err := federation.SubordinateListingFiltersFromHTTP(r)
	if err != nil {
		t.Fatalf("SubordinateListingFiltersFromHTTP: %v", err)
	}
	if len(filters.EntityTypes) != 0 || filters.TrustMarkedSet || filters.TrustMarkType != "" || filters.IntermediateSet {
		t.Errorf("filters = %+v, want every field at its zero value", filters)
	}
}

func TestSubordinateListingFiltersFromHTTPParsesEveryFilter(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "https://ta.example.org/list?entity_type=openid_provider&entity_type=openid_relying_party&trust_marked=true&trust_mark_type=https%3A%2F%2Ffederation.example.org%2Fmarks%2Fcertified&intermediate=false", nil)
	filters, err := federation.SubordinateListingFiltersFromHTTP(r)
	if err != nil {
		t.Fatalf("SubordinateListingFiltersFromHTTP: %v", err)
	}
	if len(filters.EntityTypes) != 2 || filters.EntityTypes[0] != "openid_provider" || filters.EntityTypes[1] != "openid_relying_party" {
		t.Errorf("EntityTypes = %v, want [openid_provider openid_relying_party]", filters.EntityTypes)
	}
	if !filters.TrustMarkedSet || !filters.TrustMarked {
		t.Errorf("TrustMarked/TrustMarkedSet = %v/%v, want true/true", filters.TrustMarked, filters.TrustMarkedSet)
	}
	if filters.TrustMarkType != "https://federation.example.org/marks/certified" {
		t.Errorf("TrustMarkType = %q", filters.TrustMarkType)
	}
	if !filters.IntermediateSet || filters.Intermediate {
		t.Errorf("Intermediate/IntermediateSet = %v/%v, want false/true", filters.Intermediate, filters.IntermediateSet)
	}
}

func TestSubordinateListingFiltersFromHTTPRejectsInvalidBoolean(t *testing.T) {
	for _, param := range []string{"trust_marked", "intermediate"} {
		t.Run(param, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "https://ta.example.org/list?"+param+"=yes", nil)
			_, err := federation.SubordinateListingFiltersFromHTTP(r)
			var fedErr *federation.Error
			if !errors.As(err, &fedErr) || fedErr.Code() != federation.ErrorInvalidRequest || fedErr.HTTPStatus() != http.StatusBadRequest {
				t.Errorf("error = %v, want a *federation.Error with code invalid_request/400", err)
			}
		})
	}
}

func postFormRequest(t *testing.T, url, body string) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, url, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return r
}

func TestTrustMarkStatusRequestFromHTTP(t *testing.T) {
	r := postFormRequest(t, "https://issuer.example.org/status", "trust_mark=a.b.c")
	parsed, err := federation.TrustMarkStatusRequestFromHTTP(r)
	trustMark := parsed.TrustMark
	if err != nil {
		t.Fatalf("TrustMarkStatusRequestFromHTTP: %v", err)
	}
	if trustMark != "a.b.c" {
		t.Errorf("trustMark = %q, want \"a.b.c\"", trustMark)
	}
}

func TestTrustMarkStatusRequestFromHTTPRejectsMissing(t *testing.T) {
	r := postFormRequest(t, "https://issuer.example.org/status", "")
	_, err := federation.TrustMarkStatusRequestFromHTTP(r)
	var fedErr *federation.Error
	if !errors.As(err, &fedErr) || fedErr.Code() != federation.ErrorInvalidRequest || fedErr.HTTPStatus() != http.StatusBadRequest {
		t.Errorf("error = %v, want a *federation.Error with code invalid_request/400", err)
	}
}

// TestTrustMarkStatusRequestFromHTTPBoundsTheBody: anyone may send this
// request, so its body is read up to 1 MiB and its parameters counted
// before any is decoded.
func TestTrustMarkStatusRequestFromHTTPBoundsTheBody(t *testing.T) {
	const endpoint = "https://issuer.example.org/status"
	if _, err := federation.TrustMarkStatusRequestFromHTTP(postFormRequest(t, endpoint, strings.Repeat("a=1&", 99)+"trust_mark=a.b.c")); err != nil {
		t.Errorf("100 parameters = %v, want them accepted", err)
	}
	for name, body := range map[string]string{
		"101 parameters": strings.Repeat("a=1&", 100) + "trust_mark=a.b.c",
		"over 1 MiB":     "trust_mark=" + strings.Repeat("a", 1<<20),
		"malformed":      "trust_mark=a.b.c&x=%zz",
	} {
		_, err := federation.TrustMarkStatusRequestFromHTTP(postFormRequest(t, endpoint, body))
		var fedErr *federation.Error
		if !errors.As(err, &fedErr) || fedErr.Code() != federation.ErrorInvalidRequest || fedErr.HTTPStatus() != http.StatusBadRequest {
			t.Errorf("%s: error = %v, want invalid_request/400", name, err)
		}
	}
	unbounded := postFormRequest(t, endpoint, "")
	read := &countingReader{}
	unbounded.Body = io.NopCloser(read)
	if _, err := federation.TrustMarkStatusRequestFromHTTP(unbounded); err == nil || read.n > 2<<20 {
		t.Errorf("an endless body: error = %v after reading %d bytes, want it refused after about 1 MiB", err, read.n)
	}
}

// countingReader is an endless body that counts what is read of it.
type countingReader struct{ n int }

func (r *countingReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'a'
	}
	r.n += len(p)
	return len(p), nil
}

// TestTrustMarkStatusRequestFromHTTPAfterParseForm: a handler that has
// already parsed the form, which spends the body, is still answered.
func TestTrustMarkStatusRequestFromHTTPAfterParseForm(t *testing.T) {
	r := postFormRequest(t, "https://issuer.example.org/status", "trust_mark=a.b.c")
	if err := r.ParseForm(); err != nil {
		t.Fatal(err)
	}
	if req, err := federation.TrustMarkStatusRequestFromHTTP(r); err != nil || req.TrustMark != "a.b.c" {
		t.Errorf("TrustMarkStatusRequestFromHTTP = %q, %v, want a.b.c", req.TrustMark, err)
	}
}

func TestTrustMarkListingRequestFromHTTP(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "https://issuer.example.org/list?trust_mark_type=https%3A%2F%2Ffederation.example.org%2Fmarks%2Fcertified&sub=https%3A%2F%2Frp.example.org", nil)
	parsed, err := federation.TrustMarkListingRequestFromHTTP(r)
	trustMarkType, subject := parsed.TrustMarkType, parsed.Subject
	if err != nil {
		t.Fatalf("TrustMarkListingRequestFromHTTP: %v", err)
	}
	if trustMarkType != "https://federation.example.org/marks/certified" {
		t.Errorf("trustMarkType = %q", trustMarkType)
	}
	if subject != "https://rp.example.org" {
		t.Errorf("subject = %q", subject)
	}
}

func TestTrustMarkListingRequestFromHTTPAllowsMissingSub(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "https://issuer.example.org/list?trust_mark_type=https%3A%2F%2Ffederation.example.org%2Fmarks%2Fcertified", nil)
	parsed, err := federation.TrustMarkListingRequestFromHTTP(r)
	trustMarkType, subject := parsed.TrustMarkType, parsed.Subject
	if err != nil {
		t.Fatalf("TrustMarkListingRequestFromHTTP: %v", err)
	}
	if trustMarkType == "" {
		t.Error("trustMarkType is empty, want the query value")
	}
	if subject != "" {
		t.Errorf("subject = %q, want empty", subject)
	}
}

func TestTrustMarkListingRequestFromHTTPRejectsMissingType(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "https://issuer.example.org/list", nil)
	_, err := federation.TrustMarkListingRequestFromHTTP(r)
	var fedErr *federation.Error
	if !errors.As(err, &fedErr) || fedErr.Code() != federation.ErrorInvalidRequest || fedErr.HTTPStatus() != http.StatusBadRequest {
		t.Errorf("error = %v, want a *federation.Error with code invalid_request/400", err)
	}
}

func TestTrustMarkListingRequestFromHTTPRejectsInvalidSub(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "https://issuer.example.org/list?trust_mark_type=x&sub=not-a-url", nil)
	_, err := federation.TrustMarkListingRequestFromHTTP(r)
	var fedErr *federation.Error
	if !errors.As(err, &fedErr) || fedErr.Code() != federation.ErrorInvalidRequest {
		t.Errorf("error = %v, want a *federation.Error with code invalid_request", err)
	}
}

func TestTrustMarkRequestFromHTTP(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "https://issuer.example.org/trust_mark?trust_mark_type=https%3A%2F%2Ffederation.example.org%2Fmarks%2Fcertified&sub=https%3A%2F%2Frp.example.org", nil)
	parsed, err := federation.TrustMarkRequestFromHTTP(r)
	trustMarkType, subject := parsed.TrustMarkType, parsed.Subject
	if err != nil {
		t.Fatalf("TrustMarkRequestFromHTTP: %v", err)
	}
	if trustMarkType != "https://federation.example.org/marks/certified" {
		t.Errorf("trustMarkType = %q", trustMarkType)
	}
	if subject != "https://rp.example.org" {
		t.Errorf("subject = %q", subject)
	}
}

func TestTrustMarkRequestFromHTTPRejectsMissingType(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "https://issuer.example.org/trust_mark?sub=https%3A%2F%2Frp.example.org", nil)
	_, err := federation.TrustMarkRequestFromHTTP(r)
	var fedErr *federation.Error
	if !errors.As(err, &fedErr) || fedErr.Code() != federation.ErrorInvalidRequest || fedErr.HTTPStatus() != http.StatusBadRequest {
		t.Errorf("error = %v, want a *federation.Error with code invalid_request/400", err)
	}
}

func TestTrustMarkRequestFromHTTPRejectsMissingSub(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "https://issuer.example.org/trust_mark?trust_mark_type=x", nil)
	_, err := federation.TrustMarkRequestFromHTTP(r)
	var fedErr *federation.Error
	if !errors.As(err, &fedErr) || fedErr.Code() != federation.ErrorInvalidRequest || fedErr.HTTPStatus() != http.StatusBadRequest {
		t.Errorf("error = %v, want a *federation.Error with code invalid_request/400", err)
	}
}

func TestTrustMarkRequestFromHTTPRejectsInvalidSub(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "https://issuer.example.org/trust_mark?trust_mark_type=x&sub=not-a-url", nil)
	_, err := federation.TrustMarkRequestFromHTTP(r)
	var fedErr *federation.Error
	if !errors.As(err, &fedErr) || fedErr.Code() != federation.ErrorInvalidRequest {
		t.Errorf("error = %v, want a *federation.Error with code invalid_request", err)
	}
}

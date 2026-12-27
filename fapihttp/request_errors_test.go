package fapihttp_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"go.idfoundry.dev/fapigo/fapihttp"
)

// TestFetchAndPostNameTheRequestField: Fetch and Post refuse a request
// missing a field, or with a malformed URL, naming the field by its path
// from the request's type.
func TestFetchAndPostNameTheRequestField(t *testing.T) {
	c, err := fapihttp.NewFetcher(http.DefaultClient, validConfig())
	if err != nil {
		t.Fatalf("NewFetcher: %v", err)
	}
	ctx := context.Background()
	const contentType = "application/json"
	target, relative := mustParseURL(t, "https://as.example.com/x"), &url.URL{Path: "/x"}
	credentials := mustParseURL(t, "https://user:pass@as.example.com/x")
	fetch := func(req fapihttp.FetchRequest) error { _, err := c.Fetch(ctx, req); return err }
	post := func(req fapihttp.PostRequest) error { _, err := c.Post(ctx, req); return err }
	for want, err := range map[string]error{
		"FetchRequest.URL is required":                           fetch(fapihttp.FetchRequest{ExpectedContentType: contentType}),
		"FetchRequest.ExpectedContentType is required":           fetch(fapihttp.FetchRequest{URL: target}),
		"FetchRequest.URL must be absolute":                      fetch(fapihttp.FetchRequest{URL: relative, ExpectedContentType: contentType}),
		"FetchRequest.URL must not contain embedded credentials": fetch(fapihttp.FetchRequest{URL: credentials, ExpectedContentType: contentType}),
		"PostRequest.URL is required":                            post(fapihttp.PostRequest{ContentType: contentType, ExpectedContentType: contentType}),
		"PostRequest.ContentType is required":                    post(fapihttp.PostRequest{URL: target, ExpectedContentType: contentType}),
		"PostRequest.ExpectedContentType is required":            post(fapihttp.PostRequest{URL: target, ContentType: contentType}),
		"PostRequest.URL must be absolute":                       post(fapihttp.PostRequest{URL: relative, ContentType: contentType, ExpectedContentType: contentType}),
		"PostRequest.URL must not contain embedded credentials":  post(fapihttp.PostRequest{URL: credentials, ContentType: contentType, ExpectedContentType: contentType}),
	} {
		if err == nil || err.Error() != "fapihttp: "+want {
			t.Errorf("error = %v, want fapihttp: %s", err, want)
		}
	}
}

// TestFetchNamesARedirectTargetAsSuch: a redirect to a URL with embedded
// credentials is refused as the redirect target's fault, not the
// request's.
func TestFetchNamesARedirectTargetAsSuch(t *testing.T) {
	ts := httptest.NewUnstartedServer(nil)
	location := "https://user:pass@" + ts.Listener.Addr().String() + "/next"
	ts.Config.Handler = http.RedirectHandler(location, http.StatusFound)
	ts.StartTLS()
	defer ts.Close()
	c, err := fapihttp.NewFetcher(noRedirectClient(ts), validLoopbackConfig())
	if err != nil {
		t.Fatalf("NewFetcher: %v", err)
	}
	_, err = c.Fetch(context.Background(), fapihttp.FetchRequest{URL: mustParseURL(t, ts.URL+"/x"), ExpectedContentType: "application/json"})
	if err == nil || !strings.HasSuffix(err.Error(), "fapihttp: redirect target must not contain embedded credentials") {
		t.Fatalf("Fetch = %v, want the redirect target refused", err)
	}
}

package federation

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// listingFilterParams are OpenID Federation 1.0 §8.2's four OPTIONAL
// Subordinate Listing filter query parameters. A responder that doesn't
// support a given filter MUST reject a request naming it with
// unsupported_parameter (HTTP 400) rather than silently returning an
// unfiltered list — see RejectUnsupportedListingFilters.
var listingFilterParams = []string{"entity_type", "trust_marked", "trust_mark_type", "intermediate"}

// SubordinateStatementRequest is a Fetch Subordinate Statement Request
// (OpenID Federation 1.0 §8.1.1), as SubordinateStatementRequestFromHTTP
// reads one.
type SubordinateStatementRequest struct {
	// Subject is the "sub" parameter: the Entity Identifier the
	// requested Subordinate Statement is about.
	Subject string
}

// SubordinateStatementRequestFromHTTP extracts and validates the "sub" query
// parameter from an OpenID Federation 1.0 §8.1.1 Fetch Subordinate
// Statement Request — REQUIRED, and (implicitly, since it names an
// Entity Identifier) syntactically valid. Returns a *Error
// (ErrorInvalidRequest, HTTP 400, ready to pass to WriteJSON) when
// absent or malformed.
//
// Only GET requests with "sub" as a query parameter are supported —
// OpenID Federation 1.0 §8.1.1 has client-authenticated fetch requests
// use POST with the parameter in the body instead, which this helper
// does not parse; an embedder needing that variant reads r.PostForm's
// own "sub" value directly.
//
// The one other case §8.1.2 separately calls out — "sub" naming the
// issuing entity itself, for which invalid_request is RECOMMENDED — isn't
// checked here, since only the issuer knows its own identity. Prefer
// SubordinateIssuer.SubordinateStatementRequestFromHTTP, which checks both: a handler
// that looks "sub" up among its subordinates before reaching
// SubordinateIssuer.SubordinateStatement would otherwise answer
// not_found.
func SubordinateStatementRequestFromHTTP(r *http.Request) (SubordinateStatementRequest, error) {
	sub := r.URL.Query().Get("sub")
	if sub == "" {
		return SubordinateStatementRequest{}, newError(ErrorInvalidRequest, http.StatusBadRequest, `"sub" is required`, nil)
	}
	if err := ValidEntityID(sub); err != nil {
		return SubordinateStatementRequest{}, newError(ErrorInvalidRequest, http.StatusBadRequest, `"sub" is not a valid Entity Identifier`, err)
	}
	return SubordinateStatementRequest{Subject: sub}, nil
}

// RejectUnsupportedListingFilters checks r for any of OpenID Federation
// 1.0 §8.2's four OPTIONAL Subordinate Listing filter parameters
// (entity_type, trust_marked, trust_mark_type, intermediate) and
// returns a *Error (ErrorUnsupportedParameter, HTTP 400, ready to pass
// to WriteJSON) naming the first one present, or nil if none are.
//
// This package offers no way to build a filtered listing itself — an
// embedder serving a federation_list_endpoint that can't honor any of
// these four filters against its own subordinate storage MUST call
// this before returning an unfiltered list, per §8.2's own requirement
// that an unsupported filter be rejected outright rather than silently
// ignored (a caller that asked for entity_type=openid_provider would
// otherwise get back RPs too, having no way to tell the filter was
// never applied). An embedder that can honor some or all of the four
// instead calls SubordinateListingFiltersFromHTTP and applies the
// result itself — the two are independent, not sequenced; call
// whichever matches what the embedder's own storage can actually
// filter by.
func RejectUnsupportedListingFilters(r *http.Request) error {
	query := r.URL.Query()
	for _, name := range listingFilterParams {
		if query.Has(name) {
			return newError(ErrorUnsupportedParameter, http.StatusBadRequest, fmt.Sprintf("%q filtering is not supported", name), nil)
		}
	}
	return nil
}

// SubordinateListingFilters is the parsed, validated form of OpenID
// Federation 1.0 §8.2.1's four OPTIONAL Subordinate Listing filter
// query parameters, from SubordinateListingFiltersFromHTTP. Every
// field's Go zero value ("this filter wasn't requested") already means
// "apply no filter of this kind", so a caller that skips
// SubordinateListingFiltersFromHTTP entirely never needs to build
// one by hand.
//
// Matching this package's own "caller's own storage decides, this
// package only validates the request shape" division
// (RejectUnsupportedListingFilters, TrustMarkListingRequestFromHTTP,
// SubordinateStatementParams), this package builds no filtered listing
// itself — an embedder applies these fields against its own knowledge
// of its Immediate Subordinates' Entity Types, Trust Marks, and
// Intermediate status.
type SubordinateListingFilters struct {
	// EntityTypes is zero or more "entity_type" values. Per §8.2.1,
	// multiple values combine as a union, not an intersection ("the
	// result MUST be filtered to include all specified Entity Types"):
	// an embedder keeps an Immediate Subordinate whose own Entity Type
	// is any one of these, not only one that has every one of them.
	EntityTypes []string

	// TrustMarked is the "trust_marked" parameter's boolean value;
	// TrustMarkedSet is false when the parameter was absent (apply no
	// filter on it) and true when it was present, in which case
	// TrustMarked itself carries "true" or "false".
	TrustMarked, TrustMarkedSet bool

	// TrustMarkType is the "trust_mark_type" value, or "" when the
	// parameter was absent.
	TrustMarkType string

	// Intermediate is the "intermediate" parameter's boolean value;
	// IntermediateSet reports presence the same way TrustMarkedSet
	// does for TrustMarked.
	Intermediate, IntermediateSet bool
}

// SubordinateListingFiltersFromHTTP extracts and validates OpenID
// Federation 1.0 §8.2.1's four OPTIONAL Subordinate Listing filter
// query parameters from r — entity_type (repeatable), trust_marked
// (boolean), trust_mark_type, and intermediate (boolean) — into a
// SubordinateListingFilters an embedder applies against its own
// subordinate storage. Returns a *Error (ErrorInvalidRequest, HTTP
// 400, ready to pass to WriteJSON) when trust_marked or intermediate
// is present but isn't literally "true" or "false" — §8.2.1 types both
// as Boolean, and this package accepts no other spelling of one.
//
// entity_type isn't validated as a recognized Entity Type Identifier:
// like ResolveEndpointRequestFromHTTP's own identically-shaped "entity_type"
// parameter, Entity Type Identifiers aren't a closed set this package
// could check against.
//
// Returning no error here doesn't mean an embedder can honor every
// filter present — see RejectUnsupportedListingFilters's own doc
// comment for how the two functions relate. An embedder that can
// honor only some of these four still returns ErrorUnsupportedParameter
// (via NewError) itself for whichever ones it can't.
func SubordinateListingFiltersFromHTTP(r *http.Request) (SubordinateListingFilters, error) {
	query := r.URL.Query()

	filters := SubordinateListingFilters{
		EntityTypes:   query["entity_type"],
		TrustMarkType: query.Get("trust_mark_type"),
	}

	if raw := query.Get("trust_marked"); raw != "" {
		v, err := parseListingFilterBool("trust_marked", raw)
		if err != nil {
			return SubordinateListingFilters{}, err
		}
		filters.TrustMarked, filters.TrustMarkedSet = v, true
	}

	if raw := query.Get("intermediate"); raw != "" {
		v, err := parseListingFilterBool("intermediate", raw)
		if err != nil {
			return SubordinateListingFilters{}, err
		}
		filters.Intermediate, filters.IntermediateSet = v, true
	}

	return filters, nil
}

// TrustMarkRequest is a Trust Mark Request (OpenID Federation 1.0
// §8.6.1), as TrustMarkRequestFromHTTP reads one.
type TrustMarkRequest struct {
	// TrustMarkType is the "trust_mark_type" parameter.
	TrustMarkType string

	// Subject is the "sub" parameter: the Entity Identifier the
	// requested Trust Mark is about.
	Subject string
}

// TrustMarkRequestFromHTTP extracts and validates the query parameters
// of an OpenID Federation 1.0 §8.6.1 Trust Mark Request:
// "trust_mark_type" and "sub" — both REQUIRED here, unlike
// TrustMarkListingRequestFromHTTP' own "sub", which is OPTIONAL for that
// endpoint. Returns a *Error (ErrorInvalidRequest, HTTP 400, ready to
// pass to WriteJSON) when either is absent, or "sub" is not a valid
// Entity Identifier.
//
// Only GET requests with query parameters are supported — this
// package's own §8.6.1 text notes a client-authenticated request uses
// POST with the same parameters in the body instead (and MAY, at the
// endpoint's own choice, come from a requester other than the subject
// itself: "An example use case is to let a Federation Entity retrieve
// the Trust Mark for another Entity"), which this helper does not
// parse; an embedder needing that variant reads r.PostForm's own
// values directly.
//
// This package offers no way to look up whether the subject actually has
// a Trust Mark of that type — an embedder's own storage of issued Trust
// Marks answers that once these two values are known, the same
// "caller's own storage decides, this package only validates the
// request shape" division TrustMarkListingRequestFromHTTP and
// SubordinateListingFiltersFromHTTP already establish. When it
// doesn't, build the §8.6.2-shaped 404 with
// NewError(ErrorNotFound, http.StatusNotFound, ...); when it does,
// TrustMarkIssuer.TrustMark's own returned token is the response body
// to serve, Content-Type TrustMarkContentType.
func TrustMarkRequestFromHTTP(r *http.Request) (TrustMarkRequest, error) {
	query := r.URL.Query()
	req := TrustMarkRequest{TrustMarkType: query.Get("trust_mark_type"), Subject: query.Get("sub")}
	if req.TrustMarkType == "" {
		return TrustMarkRequest{}, newError(ErrorInvalidRequest, http.StatusBadRequest, `"trust_mark_type" is required`, nil)
	}
	if req.Subject == "" {
		return TrustMarkRequest{}, newError(ErrorInvalidRequest, http.StatusBadRequest, `"sub" is required`, nil)
	}
	if err := ValidEntityID(req.Subject); err != nil {
		return TrustMarkRequest{}, newError(ErrorInvalidRequest, http.StatusBadRequest, `"sub" is not a valid Entity Identifier`, err)
	}
	return req, nil
}

func parseListingFilterBool(name, raw string) (bool, error) {
	switch raw {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, newError(ErrorInvalidRequest, http.StatusBadRequest, fmt.Sprintf("%q must be \"true\" or \"false\"", name), nil)
	}
}

// maxStatusRequestBytes and maxStatusRequestParameters bound a Trust Mark
// Status Request's body, which anyone may send: as much of a form as
// server.FormRequestFromHTTP reads. A Trust Mark is a JWT of a few KiB.
const (
	maxStatusRequestBytes      = 1 << 20
	maxStatusRequestParameters = 100
)

// TrustMarkStatusRequest is a Trust Mark Status Request (OpenID
// Federation 1.0 §8.4.1), as TrustMarkStatusRequestFromHTTP reads one.
type TrustMarkStatusRequest struct {
	// TrustMark is the "trust_mark" parameter: the Trust Mark JWT whose
	// status is asked for, unverified.
	TrustMark string
}

// TrustMarkStatusRequestFromHTTP extracts and validates the "trust_mark"
// POST form parameter from an OpenID Federation 1.0 §8.4.1 Trust Mark
// Status Request — REQUIRED. Returns a *Error (ErrorInvalidRequest,
// HTTP 400, ready to pass to WriteJSON) when absent, and for a body over
// 1 MiB, of more than 100 parameters, or that isn't a well-formed
// application/x-www-form-urlencoded one. It reads r.Body itself, so
// r.PostForm isn't filled in; if r.ParseForm has already read the body,
// it takes the parameter from r.PostForm.
//
// §8.4.1's client-authenticated variant is POST with its parameters in
// the body too, so this reads both; there is no GET variant to
// additionally support the way Fetch has one.
func TrustMarkStatusRequestFromHTTP(r *http.Request) (TrustMarkStatusRequest, error) {
	form := r.PostForm
	if form == nil {
		var err error
		if form, err = statusRequestForm(r); err != nil {
			return TrustMarkStatusRequest{}, newError(ErrorInvalidRequest, http.StatusBadRequest, "the request body must be a form of at most 1 MiB and 100 parameters", err)
		}
	}
	trustMark := form.Get("trust_mark")
	if trustMark == "" {
		return TrustMarkStatusRequest{}, newError(ErrorInvalidRequest, http.StatusBadRequest, `"trust_mark" is required`, nil)
	}
	return TrustMarkStatusRequest{TrustMark: trustMark}, nil
}

// statusRequestForm parses r's body, counting its parameters before
// decoding any. A request that isn't a form POST has no parameters.
func statusRequestForm(r *http.Request) (url.Values, error) {
	mediaType, _, _ := strings.Cut(r.Header.Get("Content-Type"), ";")
	if r.Method != http.MethodPost || r.Body == nil || !strings.EqualFold(strings.TrimSpace(mediaType), "application/x-www-form-urlencoded") {
		return nil, nil
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxStatusRequestBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxStatusRequestBytes {
		return nil, errors.New("the body is too large")
	}
	if strings.Count(string(body), "&") >= maxStatusRequestParameters {
		return nil, errors.New("the body has too many parameters")
	}
	return url.ParseQuery(string(body))
}

// TrustMarkListingRequest is a Trust Marked Entities Listing Request
// (OpenID Federation 1.0 §8.5.1), as TrustMarkListingRequestFromHTTP
// reads one.
type TrustMarkListingRequest struct {
	// TrustMarkType is the "trust_mark_type" parameter.
	TrustMarkType string

	// Subject is the "sub" parameter, which narrows the listing to one
	// entity. Empty when the request has none.
	Subject string
}

// TrustMarkListingRequestFromHTTP extracts and validates the query parameters
// of an OpenID Federation 1.0 §8.5.1 Trust Marked Entities Listing Request:
// "trust_mark_type" (REQUIRED) and "sub" (OPTIONAL, validated as an
// Entity Identifier when present). Returns a *Error (ErrorInvalidRequest,
// HTTP 400, ready to pass to WriteJSON) when trust_mark_type is absent
// or sub is present but malformed.
//
// This package offers no way to build the actual filtered list — an
// embedder's own storage of issued Trust Marks answers the query once
// these two values are known, the same "caller's own storage decides,
// this package only validates the request shape" division
// RejectUnsupportedListingFilters and SubordinateStatementParams
// already establish.
func TrustMarkListingRequestFromHTTP(r *http.Request) (TrustMarkListingRequest, error) {
	query := r.URL.Query()
	req := TrustMarkListingRequest{TrustMarkType: query.Get("trust_mark_type"), Subject: query.Get("sub")}
	if req.TrustMarkType == "" {
		return TrustMarkListingRequest{}, newError(ErrorInvalidRequest, http.StatusBadRequest, `"trust_mark_type" is required`, nil)
	}
	if req.Subject != "" {
		if err := ValidEntityID(req.Subject); err != nil {
			return TrustMarkListingRequest{}, newError(ErrorInvalidRequest, http.StatusBadRequest, `"sub" is not a valid Entity Identifier`, err)
		}
	}
	return req, nil
}

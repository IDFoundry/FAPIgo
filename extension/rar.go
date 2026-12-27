package extension

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"slices"
	"sort"
	"strings"

	"go.idfoundry.dev/fapigo/internal/strictjson"
)

// RARDefinition captures the wire contract for one Rich Authorization
// Requests (RFC 9396) detail type: the "type" discriminator value, the
// Go type its type-specific fields decode into, and per-object bounds.
// Registered alongside plain Definitions in the same package, but kept
// in its own RARRegistry — an authorization_details array is validated
// as a whole (total size, nesting depth), not parameter-by-parameter.
type RARDefinition[T any] struct {
	// Type is the detail object's "type" member (RFC 9396 §2).
	Type string

	// MaxObjects bounds how many objects of this type may appear in one
	// authorization_details array.
	MaxObjects int

	// MaxBytesPerObject bounds the size of one detail object's raw JSON.
	MaxBytesPerObject int

	// Validate, if non-nil, applies extra semantic checks beyond T's JSON
	// shape. It runs on every detail object of this type the registry
	// parses: those a client requests and those an authorization server
	// grants alike.
	Validate func(T) error

	// ValidateRequest, if non-nil, applies extra semantic checks, after
	// Validate, only to the detail objects a client submits to start a
	// grant — a pushed authorization request, a CIBA backchannel
	// authentication request, or a client_credentials token request
	// (RARRegistry.ParseRequest). It does not run on granted details, on
	// a token request narrowing an existing grant, on a refresh's
	// re-check of a grant, or on details an embedder issues directly.
	//
	// Use it for a member only the authorization server may set: one it
	// adds to the granted details itself, such as an identifier it mints
	// for the client to name later (OpenID4VCI's credential_identifiers,
	// for example). Refusing such a member in Validate would also refuse
	// the server's own grant; refusing it here keeps a client from
	// choosing a value that, with a policy that grants what was requested
	// (such as server.AllowRequestedAuthorizationDetails) and the default
	// exact-match ValidateGrant, would otherwise survive into the grant.
	// A definition with such a member almost always needs
	// ValidateNarrowing too: see its doc.
	ValidateRequest func(T) error

	// ValidateGrant, if non-nil, decides whether a granted detail object
	// (typically a resource owner's narrowed subset of what a client
	// requested — see RARRegistry.ValidateGrant) is an acceptable
	// narrowing of the requested object it's matched against, e.g.
	// approving a lower payment amount or a subset of an "actions" list.
	// If nil, a granted object of this type must equal the requested
	// object it matches once both are decoded into T: the two must
	// encode the same — no narrowing beyond dropping whole objects is
	// permitted.
	//
	// It judges what the authorization server grants: a resource owner's
	// consent, a server's RARPolicy decision. The server built that
	// object, so the hook need only compare what a resource owner may
	// change. A client asking at the token endpoint for less than its
	// grant holds chose every member itself, so it is judged by
	// ValidateNarrowing instead: a definition that sets ValidateGrant
	// must set that too, or NarrowsExactly.
	//
	// The hook sees requested and granted decoded into T, and so does the
	// exact match used without one, so neither can tell a member that's
	// absent, or null, from one holding T's zero value: a nil "actions"
	// slice passes a "subset of the requested actions" check, while a
	// resource server may read the absent member as no restriction at
	// all. Floating-point members are compared after rounding to
	// float64. Where that matters, make Validate require the member, or
	// give it a pointer, json.Number or json.RawMessage type in T, so the
	// comparison sees what was sent. The same holds for
	// ValidateNarrowing, where the client chooses the narrowed bytes the
	// access token then carries. Where the exact match alone judges a
	// token request, the access token carries the granted object it
	// matched instead (RARRegistry.Narrow), so a client can't leave out
	// or respell what its grant holds.
	ValidateGrant func(requested, granted T) error

	// ValidateNarrowing, if non-nil, decides whether a detail object a
	// client asks for in a token request — exchanging an authorization
	// code or a CIBA auth_req_id, or refreshing, narrowing its grant
	// (RFC 9396 §6.1; RARRegistry.ValidateNarrowing) — is an acceptable
	// narrowing of the granted object it's matched against. The access
	// token then carries the narrowed object as the client sent it, so
	// compare every member of T: one the hook leaves out is the client's
	// to change. A hook that checked only that an amount hasn't grown
	// would let a client swap the payee the user approved for its own.
	// Refuse a member the grant doesn't hold, too, such as an identifier
	// the authorization server mints at consent for the client to name
	// later (OpenID4VCI's credential_identifiers, for example). A
	// ValidateGrant that compares every member may be used here as well.
	//
	// If nil, a token request may leave out a granted object of this type
	// but not change one: the exact match ValidateGrant describes
	// decides, and the token carries the granted object. A definition
	// that sets ValidateGrant must say so, with NarrowsExactly.
	//
	// It judges only the objects a token request keeps. ValidateOmission
	// judges those it leaves out.
	ValidateNarrowing func(granted, narrowed T) error

	// NarrowsExactly says that a token request may leave out a granted
	// object of this type but not change one, for a definition that sets
	// ValidateGrant and no ValidateNarrowing. NewRARRegistry refuses such
	// a definition without it, rather than guess what a client may ask
	// for. It is what a definition with neither hook does anyway.
	NarrowsExactly bool

	// ValidateOmission, if non-nil, decides whether a token request
	// narrowing a grant (RARRegistry.ValidateNarrowing) may leave out
	// granted, an object of this type the grant holds that none of the
	// request's objects matched. scope is the scope the access token will
	// carry, a copy the hook may keep or change. An error refuses the
	// request, which the server answers with invalid_authorization_details.
	// If nil, any granted object may be left out, as RFC 9396 §6.1 allows.
	//
	// Set it when what an object authorizes is also reachable another
	// way, so that leaving the object out widens the access token rather
	// than narrowing it. OpenID4VCI 1.0 §5.1.2 is the case in point: a
	// credential configuration may be authorized by a scope and by an
	// openid_credential object at once, and the object then governs. A
	// token that keeps the scope but not the object loses what the object
	// narrowed: claims the holder's consent limited, or a dataset the
	// server pinned with credential_identifiers. Refusing to leave out an
	// object only while scope still covers it keeps other omissions open,
	// such as a token for one of two granted credentials.
	//
	// It runs for every object left out: when the request names none of
	// the type, and when its array is empty. It runs only on a token
	// request: at consent, what a resource owner or RARPolicy leaves out
	// of a request is the server's own decision.
	ValidateOmission func(granted T, scope []string) error
}

// RARDetail is one validated authorization_details object: its type and
// decoded type-specific fields.
type RARDetail[T any] struct {
	Type   string
	Fields T
}

// RegisteredRAR is RARDefinition's type-erased handle, the RAR
// equivalent of Registered: what NewRARRegistry takes, so definitions
// with different field types, from different packages, go in one list
// (a []RegisteredRAR, spread). Only a RARDefinition is one.
type RegisteredRAR interface {
	rarType() string
	maxObjects() int
	maxBytesPerObject() int
	decodeCheck(raw json.RawMessage, request bool) error
	validateGrant(requestedRaw, grantedRaw json.RawMessage) error
	validateNarrowing(grantedRaw, narrowedRaw json.RawMessage) error
	validateOmission(grantedRaw json.RawMessage, scope []string) error
	narrowsExactly() bool
	checkNarrowing() error
}

func (d RARDefinition[T]) rarType() string        { return d.Type }
func (d RARDefinition[T]) maxObjects() int        { return d.MaxObjects }
func (d RARDefinition[T]) maxBytesPerObject() int { return d.MaxBytesPerObject }

// narrowsExactly reports whether only the default exact match judges a
// token request's narrowing of this type: ValidateNarrowing isn't set.
func (d RARDefinition[T]) narrowsExactly() bool {
	return d.ValidateNarrowing == nil
}

// checkNarrowing refuses a definition that doesn't say what a token
// request may ask for (ValidateGrant without ValidateNarrowing or
// NarrowsExactly), or that says two things.
func (d RARDefinition[T]) checkNarrowing() error {
	switch {
	case d.ValidateNarrowing != nil && d.NarrowsExactly:
		return errors.New("sets both ValidateNarrowing and NarrowsExactly")
	case d.ValidateGrant != nil && d.ValidateNarrowing == nil && !d.NarrowsExactly:
		return errors.New("sets ValidateGrant without ValidateNarrowing, which decides what a client's token request may ask for: set it to a check that compares every member, or set NarrowsExactly to let a token request leave out an object but not change one")
	}
	return nil
}

// decodeCheck decodes raw into T strictly: a member T doesn't declare
// is an error. The "type" member is the exception when T doesn't declare
// it: it's the discriminator every detail object carries, which RAREncode
// adds itself so that T need not. request also applies ValidateRequest,
// after Validate.
func (d RARDefinition[T]) decodeCheck(raw json.RawMessage, request bool) error {
	if !declaresTypeMember(reflect.TypeFor[T]()) {
		var err error
		if raw, err = withoutTypeMember(raw); err != nil {
			return fmt.Errorf("extension: authorization_details type %q: malformed value: %w", d.Type, err)
		}
	}
	// A member spelled other than its field's json tag — "ACTIONS" for
	// "actions" — is one encoding/json reads and a case-sensitive reader
	// of the issued token doesn't.
	var v T
	if err := strictjson.CheckTaggedFieldCase(raw, &v); err != nil {
		return fmt.Errorf("extension: authorization_details type %q: malformed value: %w", d.Type, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		return fmt.Errorf("extension: authorization_details type %q: malformed value: %w", d.Type, err)
	}
	if d.Validate != nil {
		if err := d.Validate(v); err != nil {
			return fmt.Errorf("extension: authorization_details type %q: %w", d.Type, err)
		}
	}
	if request && d.ValidateRequest != nil {
		if err := d.ValidateRequest(v); err != nil {
			return fmt.Errorf("extension: authorization_details type %q: %w", d.Type, err)
		}
	}
	return nil
}

// validateGrant decides whether grantedRaw is an acceptable narrowing of
// requestedRaw — see RARDefinition.ValidateGrant's own doc comment for the
// default (exact-match) behavior when it is nil.
func (d RARDefinition[T]) validateGrant(requestedRaw, grantedRaw json.RawMessage) error {
	return d.compare(requestedRaw, grantedRaw, "requested", "granted", d.ValidateGrant)
}

// validateNarrowing decides whether narrowedRaw, from a client's token
// request, is an acceptable narrowing of grantedRaw — see
// RARDefinition.ValidateNarrowing's own doc comment for the default
// (exact-match) behavior when it is nil.
func (d RARDefinition[T]) validateNarrowing(grantedRaw, narrowedRaw json.RawMessage) error {
	return d.compare(grantedRaw, narrowedRaw, "granted", "narrowed", d.ValidateNarrowing)
}

// validateOmission decides whether a token request may leave out
// grantedRaw, an object of the grant it narrows: see
// RARDefinition.ValidateOmission. The hook gets its own copy of scope,
// which is the access token's.
func (d RARDefinition[T]) validateOmission(grantedRaw json.RawMessage, scope []string) error {
	if d.ValidateOmission == nil {
		return nil
	}
	var granted T
	if err := json.Unmarshal(grantedRaw, &granted); err != nil {
		return fmt.Errorf("extension: authorization_details type %q: malformed granted value: %w", d.Type, err)
	}
	if err := d.ValidateOmission(granted, slices.Clone(scope)); err != nil {
		return fmt.Errorf("%w: type %q: %w", ErrRAROmissionRefused, d.Type, err)
	}
	return nil
}

// compare decodes baseRaw and candidateRaw (named baseName and
// candidateName in errors) and applies hook to them, or, if hook is nil,
// requires the two decoded values to encode the same.
func (d RARDefinition[T]) compare(baseRaw, candidateRaw json.RawMessage, baseName, candidateName string, hook func(base, candidate T) error) error {
	var base, candidate T
	if err := json.Unmarshal(baseRaw, &base); err != nil {
		return fmt.Errorf("extension: authorization_details type %q: malformed %s value: %w", d.Type, baseName, err)
	}
	if err := json.Unmarshal(candidateRaw, &candidate); err != nil {
		return fmt.Errorf("extension: authorization_details type %q: malformed %s value: %w", d.Type, candidateName, err)
	}
	if hook != nil {
		if err := hook(base, candidate); err != nil {
			return fmt.Errorf("extension: authorization_details type %q: %w", d.Type, err)
		}
		return nil
	}

	canonicalBase, err := json.Marshal(base)
	if err != nil {
		return fmt.Errorf("extension: authorization_details type %q: %w", d.Type, err)
	}
	canonicalCandidate, err := json.Marshal(candidate)
	if err != nil {
		return fmt.Errorf("extension: authorization_details type %q: %w", d.Type, err)
	}
	if !bytes.Equal(canonicalBase, canonicalCandidate) {
		return fmt.Errorf("%w: type %q", ErrRARGrantExceedsRequest, d.Type)
	}
	return nil
}

// RARValues holds validated authorization_details objects, grouped by
// type. Like Values, it has no public accessor of its own — RARGet is
// the only way to read validated objects back out, typed.
type RARValues struct {
	byType map[string][]json.RawMessage
}

// RARGet decodes every validated object of def's type.
func RARGet[T any](values RARValues, def RARDefinition[T]) ([]RARDetail[T], error) {
	raws := values.byType[def.Type]
	out := make([]RARDetail[T], 0, len(raws))
	for _, raw := range raws {
		var v T
		if err := strictjson.CheckTaggedFieldCase(raw, &v); err != nil {
			return nil, fmt.Errorf("extension: authorization_details type %q: %w", def.Type, err)
		}
		if err := json.Unmarshal(raw, &v); err != nil {
			return nil, fmt.Errorf("extension: authorization_details type %q: %w", def.Type, err)
		}
		out = append(out, RARDetail[T]{Type: def.Type, Fields: v})
	}
	return out, nil
}

// RAREncode encodes v as one authorization_details detail object, ready to
// append to an outgoing array (e.g.
// client.BeginAuthorizationRequest.AuthorizationDetails) — RARGet's
// write-side counterpart. def.Type is always stamped into the result's
// "type" member, overriding whatever T's own JSON encoding produced for
// it (or adding it, if T has no such field at all) — the one thing a
// bare json.Marshal(v) can't do on its own, so a caller's struct never
// has to declare and keep in sync its own redundant Type string field.
//
// Unlike Set, there is no MaxBytes/Validate check here: those bound and
// validate data an authorization server doesn't trust from a client:
// RAREncode runs on the sending side, encoding data the caller just
// constructed itself, so there is nothing to validate against.
//
// RAREncode doesn't HTML-escape '<', '>' and '&' as json.Marshal does.
// That escaping grows each to six bytes, so details a consent page
// reads with RARGet and grants re-encoded with RAREncode could grow past
// the MaxBytesPerObject and registry bounds the request was validated
// within, and be refused when the grant is completed.
func RAREncode[T any](def RARDefinition[T], v T) (json.RawMessage, error) {
	encoded, err := strictjson.MarshalUnescaped(v)
	if err != nil {
		return nil, fmt.Errorf("extension: authorization_details type %q: %w", def.Type, err)
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &obj); err != nil {
		return nil, fmt.Errorf("extension: authorization_details type %q: value must encode as a JSON object: %w", def.Type, err)
	}
	if obj == nil {
		// encoded was the literal "null" (e.g. T is a nil pointer type) —
		// valid JSON, so Unmarshal above didn't error, but not a JSON
		// object either.
		return nil, fmt.Errorf("extension: authorization_details type %q: value must encode as a JSON object", def.Type)
	}
	typeValue, _ := strictjson.MarshalUnescaped(def.Type) // marshaling a string cannot fail
	obj["type"] = typeValue
	// Every value in obj is already valid JSON — either captured verbatim
	// by the Unmarshal above (each json.RawMessage decode target only
	// ever holds one already-well-formed sub-value) or typeValue,
	// freshly marshaled just above — so re-marshaling the map cannot
	// fail.
	out, _ := strictjson.MarshalUnescaped(obj)
	return out, nil
}

// RARRegistry is an immutable set of registered RARDefinitions, plus the
// bounds that apply to the authorization_details array as a whole.
type RARRegistry struct {
	byType        map[string]RegisteredRAR
	maxTotalBytes int
	maxDepth      int
}

// RARLimits bounds the authorization_details array as a whole, beside
// each RARDefinition's own bounds on its type. Both fields are required:
// NewRARRegistry refuses a zero value rather than permit unbounded size
// or nesting.
type RARLimits struct {
	// MaxTotalBytes bounds the entire authorization_details array's raw
	// size.
	MaxTotalBytes int

	// MaxDepth bounds its JSON nesting depth: an object or array literal
	// one level deep counts as depth 1.
	MaxDepth int
}

// NewRARRegistry validates and indexes defs, under limits.
func NewRARRegistry(limits RARLimits, defs ...RegisteredRAR) (*RARRegistry, error) {
	maxTotalBytes, maxDepth := limits.MaxTotalBytes, limits.MaxDepth
	if maxTotalBytes <= 0 {
		return nil, fmt.Errorf("extension: NewRARRegistry: RARLimits.MaxTotalBytes must be positive")
	}
	if maxDepth <= 0 {
		return nil, fmt.Errorf("extension: NewRARRegistry: RARLimits.MaxDepth must be positive")
	}
	byType := make(map[string]RegisteredRAR, len(defs))
	for i, d := range defs {
		if d.rarType() == "" {
			return nil, fmt.Errorf("extension: NewRARRegistry: defs[%d].Type is empty", i)
		}
		if d.maxObjects() <= 0 {
			return nil, fmt.Errorf("extension: NewRARRegistry: defs[%d].MaxObjects must be positive, for type %q", i, d.rarType())
		}
		if d.maxBytesPerObject() <= 0 {
			return nil, fmt.Errorf("extension: NewRARRegistry: defs[%d].MaxBytesPerObject must be positive, for type %q", i, d.rarType())
		}
		if err := d.checkNarrowing(); err != nil {
			return nil, fmt.Errorf("extension: NewRARRegistry: defs[%d], for type %q, %w", i, d.rarType(), err)
		}
		if _, exists := byType[d.rarType()]; exists {
			return nil, fmt.Errorf("%w: type %q", ErrDuplicateDefinition, d.rarType())
		}
		byType[d.rarType()] = d
	}
	return &RARRegistry{byType: byType, maxTotalBytes: maxTotalBytes, maxDepth: maxDepth}, nil
}

// Types returns every "type" discriminator value r was built with, in
// sorted order — for a caller advertising RFC 9396 §10's
// "authorization_details_types_supported" metadata field. Unlike plain
// Registry (see Definitions), this returns names rather than full
// registered values: RFC 9396 §10 only asks for the type strings, and
// RegisteredRAR is this package's own unexported interface, not
// something a caller outside extension could use anyway.
func (r *RARRegistry) Types() []string {
	out := make([]string, 0, len(r.byType))
	for t := range r.byType {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// rarObjectHead reads only a detail object's "type" discriminator,
// leaving the rest for the matching RARDefinition to decode strictly.
type rarObjectHead struct {
	Type string `json:"type"`
}

// Parse validates raw — the authorization_details parameter's raw JSON
// array — against the registry: total size and nesting depth bounds,
// a single JSON array, then per object: a registered type, no duplicate top-level JSON
// members, its own size and per-type object-count bounds, and strict
// decoding against its RARDefinition's type, including its Validate.
// Parse does not apply ValidateRequest; ParseRequest does.
func (r *RARRegistry) Parse(raw json.RawMessage) (RARValues, error) {
	return r.parse(raw, false)
}

// ParseRequest is Parse for the authorization_details a client submits
// to start a grant: it also applies each object's
// RARDefinition.ValidateRequest, after Validate. Details the
// authorization server grants, or that a later request echoes from an
// existing grant, go through Parse instead, so a member only the server
// may set is refused when a client supplies it but not when the server
// grants it.
//
// ParseRequest also refuses raw that encoding/json wouldn't decode as
// written: invalid UTF-8, or a \u escape of an unpaired UTF-16
// surrogate, either of which encoding/json silently reads as U+FFFD
// (RFC 8259 §8.1, §8.2). Such details would compare equal to different
// ones, and the token they were granted into couldn't be signed. Parse
// doesn't refuse them, so details already stored are still read.
func (r *RARRegistry) ParseRequest(raw json.RawMessage) (RARValues, error) {
	return r.parse(raw, true)
}

func (r *RARRegistry) parse(raw json.RawMessage, request bool) (RARValues, error) {
	if len(raw) > r.maxTotalBytes {
		return RARValues{}, ErrRARTooLarge
	}
	if request && !strictjson.DecodesLosslessly(raw) {
		return RARValues{}, errors.New("extension: authorization_details must be valid UTF-8, without unpaired surrogate escapes")
	}
	if err := checkJSONDepth(raw, r.maxDepth); err != nil {
		return RARValues{}, err
	}

	var objects []json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&objects); err != nil {
		return RARValues{}, fmt.Errorf("extension: authorization_details must be a JSON array: %w", err)
	}
	// Decode stops after the first value: of "[A] [B]" it reads A while
	// the stored parameter carries B too.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return RARValues{}, errors.New("extension: authorization_details must be a single JSON array")
	}

	values := RARValues{byType: make(map[string][]json.RawMessage)}
	counts := make(map[string]int, len(r.byType))
	for _, objRaw := range objects {
		if err := checkMembers(objRaw); err != nil {
			return RARValues{}, err
		}

		var head rarObjectHead
		if err := json.Unmarshal(objRaw, &head); err != nil || head.Type == "" {
			return RARValues{}, fmt.Errorf("extension: authorization_details object is missing type")
		}
		def, ok := r.byType[head.Type]
		if !ok {
			return RARValues{}, fmt.Errorf("%w: %q", ErrRARUnregisteredType, head.Type)
		}
		if len(objRaw) > def.maxBytesPerObject() {
			return RARValues{}, fmt.Errorf("%w: type %q", ErrRARObjectTooLarge, head.Type)
		}
		counts[head.Type]++
		if counts[head.Type] > def.maxObjects() {
			return RARValues{}, fmt.Errorf("%w: type %q", ErrRARTooManyObjects, head.Type)
		}
		if err := def.decodeCheck(objRaw, request); err != nil {
			return RARValues{}, err
		}
		values.byType[head.Type] = append(values.byType[head.Type], objRaw)
	}
	return values, nil
}

// ValidateGrant checks that granted is no more than requested was: every
// granted detail object must correspond to one of the requested objects of
// the same type not already matched to another granted object. Per type, a
// registered RARDefinition's own ValidateGrant hook decides whether a
// granted object may narrow the requested object it's matched against
// (e.g. a lower payment amount, or a subset of an "actions" list); when a
// type's ValidateGrant is nil, the two must encode the same once decoded
// into the type's Go value (see RARDefinition.ValidateGrant for what that
// can't tell apart). Matching is greedy, in array order — RFC 9396
// does not mandate a matching algorithm, only that an authorization server
// "may grant less" than was requested; this is a deliberate, documented
// choice, not a spec requirement.
//
// granted must already have been produced by this same registry's own
// Parse (so every type it names is registered and every object already
// passed its own decodeCheck) — ValidateGrant only checks granted against
// requested, not granted's own well-formedness again.
func (r *RARRegistry) ValidateGrant(requested, granted RARValues) error {
	_, err := r.matchAll(requested, granted, false)
	return err
}

// ValidateNarrowing checks that narrowed — the authorization_details a
// client asks for in a token request against an existing grant (RFC 9396
// §6.1) — is no more than granted holds. It matches objects the way
// ValidateGrant does, but per type a registered RARDefinition's own
// ValidateNarrowing hook decides whether a narrowed object may narrow the
// granted object it's matched against. A type without that hook accepts
// only an exact match: its ValidateGrant hook, which judges what the
// authorization server chose, is never asked about what a client
// chose. Use it rather than ValidateGrant wherever the
// client, not the authorization server, chooses the narrower objects.
//
// Each granted object that no narrowed object matched is then left out
// of the access token, which its type's ValidateOmission hook, if set,
// may refuse, given scope: the scope the access token will carry, nil
// when it carries none. Such a refusal wraps ErrRAROmissionRefused. A
// granted type this registry doesn't register is refused when it's left
// out, since no hook can be asked.
//
// Matching is greedy in array order, as ValidateGrant's is, and here the
// client chooses that order: with a hook that accepts more than an exact
// match (a lower amount, say), narrowed objects in one order may be
// refused while the same objects in another order are accepted, and
// which granted object counts as left out can depend on that order too.
// It never accepts a narrowing that a matcher trying every assignment
// would refuse: an accepted narrowing is one valid assignment, with
// every object it leaves out accepted by ValidateOmission.
//
// Like ValidateGrant's granted, narrowed must already have been produced
// by this same registry's own Parse.
//
// ValidateNarrowing only judges narrowed. Where only the default exact
// match judges an object, narrowed's own bytes may say less than the
// granted object they match (see RARDefinition.ValidateGrant), so
// issue the access token with what Narrow returns, not with narrowed.
func (r *RARRegistry) ValidateNarrowing(granted, narrowed RARValues, scope []string) error {
	matched, err := r.matchAll(granted, narrowed, true)
	if err != nil {
		return err
	}
	return r.checkOmissions(granted, matched, scope)
}

// Narrow is ValidateNarrowing for narrowed, the detail objects a token
// request asks for, in the order it sends them, that also returns the
// authorization_details the access token is issued with: nil when
// narrowed is empty, and otherwise an array of narrowed's objects, in
// that order. Each is compacted but otherwise as sent, except an object
// of a type that sets no ValidateNarrowing: in
// its place is the granted object it matched, likewise compacted but
// otherwise as granted holds it.
//
// Only the default exact match judges such an object, and it compares
// the two decoded into the type's Go value. There, a member that's
// absent, null or holds its zero value reads the same, as do numbers
// that round to the same float64, so the client's own object can say
// less than the grant it matched: no "limit" member, where the grant
// holds "limit":0. A resource server that reads the claim without that
// Go type, or reads an absent member differently, would read it as
// wider than what the resource owner granted. A hook, in contrast,
// judges the object the client sent, which the access token then
// carries.
//
// narrowed is checked as Parse checks an array of its objects, so it
// needn't have been parsed already; Parse's errors are returned as
// Parse returns them. granted must have been produced by this
// registry's own Parse, as for ValidateNarrowing.
func (r *RARRegistry) Narrow(granted RARValues, narrowed []json.RawMessage, scope []string) (json.RawMessage, error) {
	narrowedValues, err := r.parseObjects(narrowed)
	if err != nil {
		return nil, err
	}
	matched, err := r.matchAll(granted, narrowedValues, true)
	if err != nil {
		return nil, err
	}
	if err := r.checkOmissions(granted, matched, scope); err != nil {
		return nil, err
	}
	if len(narrowed) == 0 {
		return nil, nil
	}
	// Unescaped, as RAREncode encodes. Every object is valid JSON: narrowed's
	// passed parseObjects, and granted's were parsed from an array.
	issued, _ := strictjson.MarshalUnescaped(r.issuedObjects(granted, narrowed, matched))
	return issued, nil
}

// parseObjects is Parse for objects, the objects of an
// authorization_details array, or the zero RARValues for none.
func (r *RARRegistry) parseObjects(objects []json.RawMessage) (RARValues, error) {
	if len(objects) == 0 {
		return RARValues{}, nil
	}
	// Unescaped: json.Marshal's HTML escaping could grow the array past
	// the bounds it's checked against.
	raw, err := strictjson.MarshalUnescaped(objects)
	if err != nil {
		return RARValues{}, fmt.Errorf("extension: authorization_details object is not valid JSON: %w", err)
	}
	return r.Parse(raw)
}

// issuedObjects is Narrow's result for narrowed, which matchAll has
// matched against granted (matched): narrowed's objects in their own
// order, each replaced by the granted object it matched where its type
// narrowsExactly.
func (r *RARRegistry) issuedObjects(granted RARValues, narrowed []json.RawMessage, matched map[string][]int) []json.RawMessage {
	issued := make([]json.RawMessage, 0, len(narrowed))
	seen := make(map[string]int, len(matched)) // by type, the objects before this one
	for _, obj := range narrowed {
		var head rarObjectHead
		_ = json.Unmarshal(obj, &head) // parseObjects has already read its type
		k := seen[head.Type]
		seen[head.Type]++
		if r.byType[head.Type].narrowsExactly() {
			obj = granted.byType[head.Type][matched[head.Type][k]]
		}
		issued = append(issued, obj)
	}
	return issued
}

// matchAll is ValidateGrant (narrowing false) and ValidateNarrowing
// (narrowing true): every object of candidates must match a distinct,
// not-yet-matched object of base of the same type. It returns, by type,
// the index into base's objects of the one each of candidates' objects
// matched, in candidates' order.
func (r *RARRegistry) matchAll(base, candidates RARValues, narrowing bool) (map[string][]int, error) {
	matched := make(map[string][]int, len(candidates.byType))
	for typ, candidateRaws := range candidates.byType {
		def, ok := r.byType[typ]
		if !ok {
			return nil, fmt.Errorf("%w: %q", ErrRARUnregisteredType, typ)
		}
		baseRaws := base.byType[typ]
		usedIdx := make([]bool, len(baseRaws))
		for _, candidateRaw := range candidateRaws {
			i := matchObject(def, candidateRaw, baseRaws, usedIdx, narrowing)
			if i < 0 {
				return nil, fmt.Errorf("%w: type %q", ErrRARGrantExceedsRequest, typ)
			}
			matched[typ] = append(matched[typ], i)
		}
	}
	return matched, nil
}

// checkOmissions asks each type's RARDefinition.ValidateOmission about
// every object of granted that no narrowed object matched (matched, from
// matchAll), with scope, the access token's.
func (r *RARRegistry) checkOmissions(granted RARValues, matched map[string][]int, scope []string) error {
	for typ, raws := range granted.byType {
		for i, raw := range raws {
			if slices.Contains(matched[typ], i) {
				continue
			}
			def, ok := r.byType[typ]
			if !ok {
				return fmt.Errorf("%w: %q", ErrRARUnregisteredType, typ)
			}
			if err := def.validateOmission(raw, scope); err != nil {
				return err
			}
		}
	}
	return nil
}

// matchObject finds an unused entry of baseRaws that def accepts
// candidateRaw against (def.validateNarrowing if narrowing, otherwise
// def.validateGrant), marking it used (usedIdx) and returning its index,
// or -1 when there is none — split out of matchAll purely to keep that
// method's own cognitive complexity manageable.
func matchObject(def RegisteredRAR, candidateRaw json.RawMessage, baseRaws []json.RawMessage, usedIdx []bool, narrowing bool) int {
	check := def.validateGrant
	if narrowing {
		check = def.validateNarrowing
	}
	for i, baseRaw := range baseRaws {
		if usedIdx[i] {
			continue
		}
		if err := check(baseRaw, candidateRaw); err == nil {
			usedIdx[i] = true
			return i
		}
	}
	return -1
}

// checkJSONDepth reports whether raw's JSON nesting ever exceeds
// maxDepth, without otherwise validating its shape.
func checkJSONDepth(raw []byte, maxDepth int) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	depth := 0
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return fmt.Errorf("extension: %w", err)
		}
		if delim, ok := tok.(json.Delim); ok {
			switch delim {
			case '{', '[':
				depth++
				if depth > maxDepth {
					return ErrRARTooDeep
				}
			case '}', ']':
				depth--
			}
		}
	}
}

// checkMembers reports whether raw — expected to be a JSON object —
// repeats a member name in any object at any depth, or spells its "type"
// other than exactly so. Names that differ only in case count as
// repeats: encoding/json matches a member to a field
// case-insensitively, so of {"amount":"1","AMOUNT":"1000"} it reads the
// last, where a case-sensitive reader of the same issued token reads the
// first — nested as much as at the top, since DisallowUnknownFields
// matches names the same way — and it reads {"TYPE":"b"} as type "b"
// where that reader finds no type at all. A lone member spelled other
// than its field's tag is RARDefinition.decodeCheck's to refuse, since
// only the detail type knows its fields.
func checkMembers(raw json.RawMessage) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("extension: %w", err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return fmt.Errorf("extension: authorization_details object must be a JSON object")
	}
	return checkObjectMembers(dec, true)
}

// checkObjectMembers checks the members of the object whose "{" dec has
// just read, and everything inside them, through its "}".
func checkObjectMembers(dec *json.Decoder, top bool) error {
	seen := make(map[string]string) // by strictjson.FoldKey, the name as spelled
	typeKey := strictjson.FoldKey("type")
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("extension: %w", err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return fmt.Errorf("extension: malformed object key")
		}
		folded := strictjson.FoldKey(key)
		if first, dup := seen[folded]; dup {
			return fmt.Errorf("%w: %q and %q", ErrDuplicateMember, first, key)
		}
		if top && folded == typeKey && key != "type" {
			return fmt.Errorf("%w: %q is not \"type\"", ErrDuplicateMember, key)
		}
		seen[folded] = key
		if err := checkValueMembers(dec); err != nil {
			return err
		}
	}
	_, err := dec.Token() // "}"
	return err
}

// checkValueMembers checks the next value dec reads: any object in it,
// at any depth.
func checkValueMembers(dec *json.Decoder) error {
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("extension: %w", err)
	}
	switch tok {
	case json.Delim('{'):
		return checkObjectMembers(dec, false)
	case json.Delim('['):
		for dec.More() {
			if err := checkValueMembers(dec); err != nil {
				return err
			}
		}
		_, err := dec.Token() // "]"
		return err
	}
	return nil
}

// declaresTypeMember reports whether decoding a JSON object into t would
// read its "type" member: a field tagged "type", or an untagged field
// whose name matches it as encoding/json matches names, including
// through embedded structs.
func declaresTypeMember(t reflect.Type) bool {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct {
		return false
	}
	for i := range t.NumField() {
		if readsTypeMember(t.Field(i)) {
			return true
		}
	}
	return false
}

// readsTypeMember reports whether encoding/json decodes an object's
// "type" member into f, or into a field f embeds.
func readsTypeMember(f reflect.StructField) bool {
	tag := f.Tag.Get("json")
	if tag == "-" {
		return false
	}
	name, _, _ := strings.Cut(tag, ",")
	switch {
	case name == "" && f.Anonymous:
		return declaresTypeMember(f.Type) // its fields are promoted
	case !f.IsExported():
		return false
	case name == "":
		name = f.Name
	}
	return strings.EqualFold(name, "type")
}

// withoutTypeMember is raw, a JSON object, without its "type" member.
func withoutTypeMember(raw json.RawMessage) (json.RawMessage, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return nil, err
	}
	delete(members, "type")
	return json.Marshal(members)
}

// MarshalJSON encodes v as an authorization_details array of its
// objects, grouped by type — for storing, with the rest of an
// interaction, until the end user decides (see
// server.InteractionRequest.MarshalText).
func (v RARValues) MarshalJSON() ([]byte, error) {
	types := make([]string, 0, len(v.byType))
	for t := range v.byType {
		types = append(types, t)
	}
	sort.Strings(types)
	objects := []json.RawMessage{}
	for _, t := range types {
		objects = append(objects, v.byType[t]...)
	}
	return json.Marshal(objects)
}

// UnmarshalJSON restores values MarshalJSON encoded. It doesn't validate
// the objects against a RARRegistry: restored values are for reading
// with RARGet, as values RARRegistry.Parse returned are, and a server
// checks any grant against the request it stored itself.
func (v *RARValues) UnmarshalJSON(data []byte) error {
	var objects []json.RawMessage
	if err := json.Unmarshal(data, &objects); err != nil {
		return fmt.Errorf("extension: authorization details: %w", err)
	}
	if len(objects) == 0 {
		v.byType = nil // the zero value, as RARValues{} encodes
		return nil
	}
	byType := make(map[string][]json.RawMessage, len(objects))
	for _, obj := range objects {
		var head rarObjectHead
		if err := json.Unmarshal(obj, &head); err != nil || head.Type == "" {
			return fmt.Errorf("extension: authorization details: an object has no type")
		}
		byType[head.Type] = append(byType[head.Type], obj)
	}
	v.byType = byType
	return nil
}

// RARSet is RAREncode's earlier name. It sets nothing: it encodes.
//
// Deprecated: use RAREncode. The name is removed in the release after
// v0.103.0.
func RARSet[T any](def RARDefinition[T], v T) (json.RawMessage, error) {
	return RAREncode(def, v)
}

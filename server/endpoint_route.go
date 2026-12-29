package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/internal/dpop"
	"go.idfoundry.dev/fapigo/storage"
)

// EndpointRoute is the public route a request to one of this server's
// endpoints was received at: the endpoint's URL in Config.Endpoints, or
// its RFC 8705 §5 alias in Config.MTLSEndpoints. A DPoP proof names the
// URL of the request it is sent with (RFC 9449 §4.3), so the route
// decides which of the two its htu must name; it never matters for a
// request without a proof.
//
// Set it from the listener or trusted proxy route that received the
// request, never from anything the client sends (the Host header, the
// proof itself): FormRequest.EndpointRoute, or
// TokenEndpointRequest.SetEndpointRoute, or for every request a
// listener receives, WithEndpointRoute. The zero route (unset) is
// PrimaryEndpoint, so a server without mTLS aliases needs none of this.
type EndpointRoute uint8

const (
	// PrimaryEndpoint is the endpoint's URL in Config.Endpoints.
	PrimaryEndpoint EndpointRoute = iota + 1
	// MTLSEndpointAlias is the endpoint's alias in Config.MTLSEndpoints.
	MTLSEndpointAlias
)

// String is the route's name: "primary", "mtls_alias", "unset" for the
// zero route, or EndpointRoute(n) for a value this package doesn't
// define.
func (r EndpointRoute) String() string {
	switch r {
	case 0:
		return "unset"
	case PrimaryEndpoint:
		return "primary"
	case MTLSEndpointAlias:
		return "mtls_alias"
	default:
		return fmt.Sprintf("EndpointRoute(%d)", uint8(r))
	}
}

// endpointRouteKey is the context key WithEndpointRoute marks a
// request's route under.
type endpointRouteKey struct{}

// WithEndpointRoute returns a handler that serves each request with
// next, marked as received at route. FormRequestFromHTTP, and so each
// of this package's *FromHTTP request constructors, takes
// FormRequest.EndpointRoute from the mark, so wrapping the handler of
// the listener serving Config.MTLSEndpoints is all a deployment with
// mTLS aliases needs:
//
//	mtlsListener := &http.Server{
//		Handler:   server.WithEndpointRoute(server.MTLSEndpointAlias, mux),
//		TLSConfig: ..., // asks for a client certificate
//	}
//
// The listener serving Config.Endpoints needs no mark, since an unset
// route is PrimaryEndpoint, though WithEndpointRoute(PrimaryEndpoint,
// mux) says so explicitly. A route set on a request after it is read
// (FormRequest.EndpointRoute, TokenEndpointRequest.SetEndpointRoute)
// takes precedence, and the innermost WithEndpointRoute wins. Mark only
// what the listener or a trusted front end knows: one listener serving
// both routes, told apart by the Host header the client sends, can't
// use this.
func WithEndpointRoute(route EndpointRoute, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), endpointRouteKey{}, route)))
	})
}

// endpointRouteOf is the route WithEndpointRoute marked r with, or the
// zero route.
func endpointRouteOf(r *http.Request) EndpointRoute {
	route, _ := r.Context().Value(endpointRouteKey{}).(EndpointRoute)
	return route
}

// endpointRouteSetters names everything that sets a request's
// EndpointRoute, for the errors a route this server can't serve gets.
const endpointRouteSetters = "server.WithEndpointRoute on the listener, FormRequest.EndpointRoute or TokenEndpointRequest.SetEndpointRoute"

// dpopProofCheck is how one deployment checks a DPoP proof (RFC 9449
// §4.3) at any of its endpoints: a Server's at PAR, the token endpoint
// and the backchannel authentication endpoint, or a
// TokenRequestDPoPVerifier's at its token endpoint. Each builds one with
// a keyed literal (serverDPoPProofCheck, tokenRequestDPoPProofCheck)
// setting every field from its own settings, a test holds both to that,
// and every proof either checks goes through verify.
type dpopProofCheck struct {
	algorithms                AlgorithmSet
	minRSAModulusBits         int
	maxProofAge, maxClockSkew time.Duration
	replay                    storage.ReplayStore
	clock                     Clock
	// nonces is nil when nonce challenges are declined.
	nonces *dpopNonces
	// noAliasCause, when not "", is the cause of the 500 a request routed
	// to an mTLS alias gets when the deployment configures none at all,
	// naming the deployment's own configuration; "" when it configures an
	// alias for some endpoint.
	noAliasCause string
}

// verify checks proof, sent with a POST, for the one URL of the endpoint
// that received it — primary, or alias, its mTLS alias, by route — never
// for either (RFC 9449 §4.3): where the two routes keep separate replay
// records, a proof accepted at both could be used once at each. See
// target for the URL each route names.
//
// The checks run in this order, each only once the one before has
// passed:
//  1. The proof itself (dpop.Verify, without its replay check): its
//     signature, key, htm, htu and age. Nothing is read or written.
//  2. When nonces are configured, its nonce (§8), looked up in the
//     nonce store.
//  3. Its jti, recorded in the replay store, refusing a proof whose key
//     has used it before.
//
// So a proof refused for its nonce spends no jti: with nonces
// configured, the replay store takes no write for a proof without a
// current one, as at a resource server (resource.Verifier). A proof
// accepted is recorded exactly once, at step 3, and a replay of it is
// refused whatever nonce it carries: at step 3 when that nonce is
// current, otherwise at step 2, with the challenge any proof without a
// current nonce gets.
//
// A proof refused is a 400 invalid_dpop_proof, a nonce missing or
// stale a 400 use_dpop_nonce carrying a fresh one, and a store that
// couldn't answer a 500.
func (c *dpopProofCheck) verify(ctx context.Context, proof string, primary, alias fapi.URL, route EndpointRoute) (dpop.VerifiedProof, *Error) {
	target, targetErr := c.target(primary, alias, route)
	if targetErr != nil {
		return dpop.VerifiedProof{}, targetErr
	}
	req := dpop.VerifyRequest{
		Proof:             proof,
		Method:            "POST",
		URL:               &target,
		Now:               c.clock.Now(),
		MaxProofAge:       c.maxProofAge,
		MaxClockSkew:      c.maxClockSkew,
		Algorithms:        c.algorithms,
		MinRSAModulusBits: c.minRSAModulusBits,
	}
	verified, verifyErr := dpop.Verify(ctx, req)
	if verifyErr != nil {
		return dpop.VerifiedProof{}, newError(ErrorInvalidDPoPProof, 400, dpopProofRefused, unroutedMismatch(verifyErr, primary, alias, route))
	}
	if c.nonces != nil {
		if challenge := c.nonces.check(ctx, verified.Nonce, c.clock.Now()); challenge != nil {
			return dpop.VerifiedProof{}, challenge
		}
	}
	if err := (dpopReplayChecker{store: c.replay}).UseOnce(ctx, verified.Thumbprint, verified.JTI, dpop.ReplayExpiresAt(verified.IssuedAt, c.maxProofAge, c.maxClockSkew)); err != nil {
		return dpop.VerifiedProof{}, storeFailure(ctx, err, "failed to check DPoP proof replay", newError(ErrorInvalidDPoPProof, 400, dpopProofRefused, fmt.Errorf("dpop: replay check: %w", err)))
	}
	return verified, nil
}

// dpopProofRefused is the error_description when a proof fails
// verification.
const dpopProofRefused = "DPoP proof verification failed"

// nextNonce is the DPoP-Nonce the next proof should carry, or "" when
// nonces are declined.
func (c *dpopProofCheck) nextNonce(ctx context.Context, now time.Time) (string, *Error) {
	if c.nonces == nil {
		return "", nil
	}
	nonce, err := c.nonces.current(ctx, now)
	if err != nil {
		return "", newError(ErrorServerError, 500, "failed to issue dpop nonce", err)
	}
	return nonce, nil
}

// target is the URL a DPoP proof received at route must name:
//   - PrimaryEndpoint, or no route at all: primary. A proof naming the
//     alias, sent without a route, is refused as any other proof for
//     another URL is (see unroutedMismatch).
//   - MTLSEndpointAlias: alias. An endpoint with none, on a server
//     advertising aliases for others, was called at a URL this server
//     doesn't advertise: the client's mistake, 400 invalid_dpop_proof.
//     In a deployment configuring no alias at all (noAliasCause), no
//     request can arrive at one, so the route is the deployment's
//     mistake: 500.
//   - any other value: the deployment's mistake, 500.
func (c *dpopProofCheck) target(primary, alias fapi.URL, route EndpointRoute) (url.URL, *Error) {
	switch route {
	case 0, PrimaryEndpoint:
		return primary.URL(), nil
	case MTLSEndpointAlias:
		if !alias.IsZero() {
			return alias.URL(), nil
		}
		if c.noAliasCause != "" {
			return url.URL{}, newError(ErrorServerError, 500, "cannot determine DPoP request target", errors.New("the request's endpoint route is MTLSEndpointAlias, but "+c.noAliasCause+": set that route, with "+endpointRouteSetters+", only for requests received at an mTLS alias"))
		}
		return url.URL{}, newError(ErrorInvalidDPoPProof, 400, dpopProofRefused, errors.New("the request was received at the mTLS alias route, but Config.MTLSEndpoints configures no alias for this endpoint, so no URL there is one a DPoP proof can name"))
	default:
		return url.URL{}, newError(ErrorServerError, 500, "cannot determine DPoP request target", fmt.Errorf("the request's endpoint route %v is not one this package defines: set PrimaryEndpoint or MTLSEndpointAlias with %s", route, endpointRouteSetters))
	}
}

// unroutedMismatch is err, the reason dpop.Verify refused a proof,
// with a hint for the deployment when the request carried no route,
// the proof named another URL, and the endpoint has a distinct mTLS
// alias: a proof for the alias fails so when the listener serving it
// doesn't mark its requests. The hint is in the error's cause only,
// which the response doesn't carry.
func unroutedMismatch(err error, primary, alias fapi.URL, route EndpointRoute) error {
	if route != 0 || !errors.Is(err, dpop.ErrURIMismatch) || alias.IsZero() || alias.String() == primary.String() {
		return err
	}
	return fmt.Errorf("%w (the request had no endpoint route, so the proof was checked against %s; if it was received at the mTLS alias %s, set its route with %s)", err, primary.String(), alias.String(), endpointRouteSetters)
}

// defaultDPoPProofAlgorithms is the set an empty
// AlgorithmPolicy.DPoPProof stands for.
var defaultDPoPProofAlgorithms = AlgorithmSet{fapi.ES256, fapi.PS256, fapi.EdDSA, fapi.Ed25519}

// dpopProofAlgorithms is every algorithm this server accepts a DPoP
// proof signed with: AlgorithmPolicy.DPoPProof, or
// defaultDPoPProofAlgorithms when that's empty (see
// dpopProofAlgorithmsOr). Callers mustn't modify it.
func (s *Server) dpopProofAlgorithms() AlgorithmSet {
	return dpopProofAlgorithmsOr(s.cfg.Algorithms.DPoPProof)
}

// dpopProofAlgorithmsOr is configured, or defaultDPoPProofAlgorithms
// when that's empty: the set an AlgorithmPolicy.DPoPProof or a
// TokenRequestDPoPConfig.DPoPProofAlgorithms accepts proofs under.
func dpopProofAlgorithmsOr(configured AlgorithmSet) AlgorithmSet {
	if len(configured) == 0 {
		return defaultDPoPProofAlgorithms
	}
	return configured
}

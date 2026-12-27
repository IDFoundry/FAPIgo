package union

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/client"
	"go.idfoundry.dev/fapigo/client/sessioncookie"
	"go.idfoundry.dev/fapigo/federation"
	"go.idfoundry.dev/fapigo/keys"
	"go.idfoundry.dev/fapigo/keys/ephemeral"
	"go.idfoundry.dev/fapigo/storage"
	"go.idfoundry.dev/fapigo/storage/memstore"
)

// requestedClaims is what every service asks each citizen to share.
var requestedClaims = client.RequestedClaims{
	IDToken: []string{"given_name", "family_name", "birthdate", "nationality", "address"},
}

// relyingParty is a service in one Union country that accepts citizens
// of every country, discovering and trusting their identity providers
// through the federation alone.
type relyingParty struct {
	entity   *entity
	country  country
	w        *World
	resolver *federation.Resolver
	keys     keys.KeyManager
	authJWKS json.RawMessage
	sessions storage.SessionStore
	redirect string
	// accepts is every algorithm it accepts an ID token signed with
	// (serviceSpec.idTokenAlgorithms).
	accepts []fapi.SignatureAlgorithm
	// session binds a sign-in to the browser that began it: the session
	// handle and the identity provider, in one encrypted cookie.
	session *sessioncookie.Cookie
}

const (
	noSignIn = "No sign-in in progress"
)

func (w *World) newRelyingParty(s serviceSpec) (*relyingParty, error) {
	c := countryByKey(s.country)
	fedKey, err := newSigningKey(c.key+"-"+s.host+"-fed-1", keys.FederationEntitySigning)
	if err != nil {
		return nil, err
	}
	authKey, err := newSigningKey(s.host+"-auth-1", keys.ClientAuthentication)
	if err != nil {
		return nil, err
	}
	dpop, err := ephemeral.GenerateSigner(fapi.ES256)
	if err != nil {
		return nil, err
	}
	manager, err := keys.NewKeyManagerFromSigners([]keys.SignerSpec{
		// OpenID Federation 1.0 §12.1.1.1: the request object is signed
		// with a key from the RP's own published JWK Set, the same one
		// its client assertions use.
		{Purpose: keys.ClientAuthentication, Algorithm: fapi.ES256, Signer: keys.HoldSigner(authKey.signer), KeyID: authKey.kid},
		{Purpose: keys.RequestObjectSigning, Algorithm: fapi.ES256, Signer: keys.HoldSigner(authKey.signer), KeyID: authKey.kid},
		{Purpose: keys.DPoPProofSigning, Algorithm: fapi.ES256, Signer: keys.HoldSigner(dpop)},
	})
	if err != nil {
		return nil, err
	}

	sessionKey := make([]byte, 32)
	_, _ = rand.Read(sessionKey) // never fails: it crashes the program instead (Go 1.24+)
	session, err := sessioncookie.New([][]byte{sessionKey}, sessioncookie.Options{})
	if err != nil {
		return nil, err
	}
	rp := &relyingParty{
		country: c, w: w, keys: manager, authJWKS: authKey.jwks,
		sessions: memstore.NewSessionStore(), session: session, accepts: s.idTokenAlgorithms,
	}
	rp.entity = &entity{
		id: w.entityID(s.host), host: s.host, name: s.name, role: "service", country: c.key,
		key: fedKey, authorityHints: []string{w.authorities[c.key].id},
		metadata: rp.metadata,
	}
	rp.redirect = rp.entity.id + "/callback"
	if err := w.add(rp.entity); err != nil {
		return nil, err
	}
	// A service trusts the Union and its own country's authority.
	rp.resolver, err = w.resolverFor(s.host, w.union, w.authorities[c.key])
	if err != nil {
		return nil, err
	}
	mux := rp.entity.mux
	mux.HandleFunc("GET /{$}", rp.home)
	mux.HandleFunc("GET /login", rp.login)
	mux.HandleFunc("GET /callback", rp.callback)
	return rp, nil
}

// idTokenAlgorithms is every algorithm the service accepts an ID token
// signed with, which its metadata lists: none means ES256 alone, listing
// nothing.
func (rp *relyingParty) idTokenAlgorithms() []fapi.SignatureAlgorithm {
	if rp.entity.host == bankHost && rp.w.scenes.BankDropsES512.Load() {
		return slices.DeleteFunc(slices.Clone(rp.accepts), func(alg fapi.SignatureAlgorithm) bool { return alg == fapi.ES512 })
	}
	return rp.accepts
}

// metadata is the service's openid_relying_party metadata. It declares
// more grant types than the Union allows, so the console can show the
// Union's policy narrowing them, and asks for pairwise subs.
func (rp *relyingParty) metadata(context.Context) (map[string]json.RawMessage, error) {
	redirect := rp.redirect
	if rp.entity.host == telcoHost && rp.w.scenes.ClaimBankSector.Load() {
		// The bank's redirect URI, hoping for the bank's sector.
		redirect = rp.w.entityID(bankHost) + "/callback"
	}
	md, err := json.Marshal(federation.OpenIDRelyingPartyMetadata{ //nolint:gosec // "private_key_jwt" names an auth method, not a secret
		ClientRegistrationTypes: []string{"automatic"},
		ResponseTypes:           []string{"code"},
		RedirectURIs:            []string{redirect},
		// Its own sub for each citizen, which no other service shares
		// (OpenID Connect Core §8.1); the sector is this service's own
		// host.
		SubjectType:                 "pairwise",
		TokenEndpointAuthMethod:     "private_key_jwt",
		TokenEndpointAuthSigningAlg: fapi.ES256.String(),
		RequestObjectSigningAlg:     fapi.ES256.String(),
		// Every ID token algorithm it accepts (OpenID Connect RP Metadata
		// Choices 1.0), naming none it prefers: each identity provider
		// registers it with one of them, the provider's choice within
		// what it holds the service to.
		IDTokenSigningAlgValuesSupported: algorithmNames(rp.idTokenAlgorithms()),
		JWKS:                             rp.authJWKS,
		ClientName:                       rp.entity.name,
		Contacts:                         []string{"federation@" + rp.entity.host},
		GrantTypes:                       []string{"authorization_code", "refresh_token", "client_credentials"},
	})
	if err != nil {
		return nil, err
	}
	return map[string]json.RawMessage{"openid_relying_party": md}, nil
}

// providerStatus is how one identity provider looks from this service.
type providerStatus struct {
	ID, Name, Country, Color string
	Chain                    []string
	Reachable                bool
	Problem                  string
	LoAHigh                  bool
	LoAProblem               string
	LoAIssuer                string
}

// assess resolves provider's Trust Chain from this service and checks its
// level-of-assurance Trust Mark — for the service's home page, which
// shows every provider without signing in to any.
func (rp *relyingParty) assess(ctx context.Context, idp *identityProvider) providerStatus {
	resolved, err := rp.resolver.Resolve(ctx, idp.entity.id)
	if err != nil {
		st := rp.newStatus(idp)
		st.Problem = err.Error()
		return st
	}
	return rp.checkAssurance(ctx, idp, resolved)
}

func (rp *relyingParty) newStatus(idp *identityProvider) providerStatus {
	return providerStatus{ID: idp.entity.id, Name: idp.country.idpName, Country: idp.country.name, Color: idp.country.color}
}

// checkAssurance checks idp's resolved Trust Chain for a
// level-of-assurance Trust Mark, requiring the Union's accreditation of
// the mark's issuer.
func (rp *relyingParty) checkAssurance(ctx context.Context, idp *identityProvider, resolved federation.ResolvedEntity) providerStatus {
	st := rp.newStatus(idp)
	st.Reachable = true
	st.Chain = resolved.Chain()
	st.LoAProblem = "publishes no level-of-assurance mark"
	for _, mark := range resolved.TrustMarks() {
		if mark.TrustMarkType != rp.w.loaHighType {
			continue
		}
		claims, err := rp.resolver.VerifyTrustMark(ctx, resolved, mark, federation.RequireFederationAccreditation)
		if err != nil {
			st.LoAProblem = err.Error()
			continue
		}
		st.LoAHigh, st.LoAProblem, st.LoAIssuer = true, "", claims.Issuer
		break
	}
	return st
}

func (rp *relyingParty) home(w http.ResponseWriter, r *http.Request) {
	var providers []providerStatus
	for _, c := range countries {
		providers = append(providers, rp.assess(r.Context(), rp.w.idps[c.key]))
	}
	sort.SliceStable(providers, func(i, j int) bool {
		return providers[i].Country == rp.country.name && providers[j].Country != rp.country.name
	})
	rp.w.render(w, "service", servicePage{Page: rp.w.page(rp.entity.name, rp.country), Providers: providers, Requested: requestedClaims.IDToken})
}

// clientFor builds a client for the provider discovered through the
// federation, identified by this service's own Entity Identifier — no
// registration with the provider beforehand.
func (rp *relyingParty) clientFor(provider string, discovered client.DiscoveredMetadata) (*client.Client, error) {
	fetcher, err := rp.w.fetcher(rp.entity.host)
	if err != nil {
		return nil, err
	}
	issuerKeys, err := discovered.IssuerKeySource(fetcher, time.Minute)
	if err != nil {
		return nil, err
	}
	algorithms := client.RecommendedAlgorithms()
	algorithms.IDToken, algorithms.RequestObject = fapi.ES256, fapi.ES256
	// A provider doesn't tell a service it registered automatically
	// which of its listed ID token algorithms it chose, so the service
	// accepts all of them, from every provider.
	algorithms.IDTokenAlgorithms = rp.idTokenAlgorithms()
	limits := client.RecommendedLimits()
	// No recommended value: it's how long this provider makes its ID
	// tokens valid for (a FAPIgo server's recommendation is 10 minutes).
	limits.MaxIDTokenLifetime = 10 * time.Minute
	// Issuer and Endpoints come from discovery.
	cl, err := client.NewFromDiscovery(discovered, client.Config{
		ClientID:    fapi.ClientID(rp.entity.id),
		RedirectURI: rp.redirect,
		Profile:     client.ProfileFAPISecurity,
		// Development only: a deployment sets AssuranceProduction
		// (docs/PRODUCTION_CHECKLIST.md).
		Assurance: client.AssuranceDevelopment,
		// A service registered automatically proves control of its keys
		// with a signed request object (OpenID Federation 1.0 §12.1.1.1).
		PushedRequestEncoding: client.PushedRequestEncodingRequestObject,
		// A service talking to several providers needs RFC 9207's iss to
		// tell their responses apart.
		AuthorizationResponseIssPolicy: client.RequireAuthorizationResponseIss,
		Algorithms:                     algorithms,
		// ES512 is outside FAPI 2.0's algorithms, so a service accepting
		// it opts in.
		ExtensionAlgorithms: slices.ContainsFunc(algorithms.IDTokenAlgorithms, func(alg fapi.SignatureAlgorithm) bool { return !alg.InFAPIProfile() }),
		Limits:              limits,
	}, client.Dependencies{
		Sessions: rp.sessions, Keys: rp.keys, IssuerKeys: issuerKeys,
		HTTP: rp.w.net.Client(rp.entity.host), Clock: client.SystemClock{}, Random: rand.Reader,
	})
	if err != nil {
		return nil, err
	}
	return cl, nil
}

// signInRefusal is why a sign-in with a provider can't go ahead, as a
// page shows it.
type signInRefusal struct {
	status        int
	title, detail string
}

// discoverClient resolves idp through the federation — its Trust Chain
// and its assurance Trust Marks — and builds a client for it. Login and
// the callback both call it, so nothing about a sign-in lives only in
// this instance's memory: a callback that reaches another instance of
// the service builds the same client, after checking the provider is
// still trusted. (Its session store is per instance here, being
// memstore; a service running several instances shares one.)
func (rp *relyingParty) discoverClient(ctx context.Context, idp *identityProvider) (*client.Client, *signInRefusal) {
	// One Trust Chain resolution: discovery keeps the chain it resolved,
	// and the assurance check reads the provider's Trust Marks from it.
	discovered, err := client.DiscoverViaFederation(ctx, rp.resolver, idp.entity.id)
	if err != nil {
		return nil, &signInRefusal{http.StatusForbidden, idp.country.idpName + " is not trusted", err.Error()}
	}
	resolved, _ := discovered.ResolvedEntity()
	if status := rp.checkAssurance(ctx, idp, resolved); !status.LoAHigh {
		return nil, &signInRefusal{http.StatusForbidden, idp.country.idpName + " is not accredited at a high level of assurance", status.LoAProblem}
	}
	cl, err := rp.clientFor(idp.entity.id, discovered)
	if err != nil {
		return nil, &signInRefusal{http.StatusBadGateway, "Could not discover " + idp.country.idpName, err.Error()}
	}
	return cl, nil
}

func (rp *relyingParty) login(w http.ResponseWriter, r *http.Request) {
	provider := r.URL.Query().Get("provider")
	idp := rp.w.idpByID(provider)
	if idp == nil {
		rp.w.renderError(w, http.StatusBadRequest, "Unknown identity provider", provider)
		return
	}
	cl, refusal := rp.discoverClient(r.Context(), idp)
	if refusal != nil {
		rp.w.renderError(w, refusal.status, refusal.title, refusal.detail)
		return
	}
	session, err := cl.BeginAuthorization(r.Context(), client.BeginAuthorizationRequest{
		Scope: []string{"openid"}, Claims: requestedClaims,
	})
	if err != nil {
		rp.w.renderError(w, http.StatusBadGateway, idp.country.idpName+" refused the sign-in request", err.Error())
		return
	}
	// The session handle binds the callback to this browser (RFC 9700
	// §4.7): the callback is only accepted alongside this cookie, which
	// also names the identity provider.
	if err := rp.session.Set(w, session, provider, time.Now()); err != nil {
		rp.w.renderError(w, http.StatusInternalServerError, signInFailed, err.Error())
		return
	}
	u := session.URL()
	// Not an open redirect: provider must be one of the demo's own
	// identity providers (idpByID above), and the URL is its
	// authorization endpoint, from Trust-Chain-verified metadata.
	http.Redirect(w, r, u.String(), http.StatusFound) //nolint:gosec // G710: see above

}

func (rp *relyingParty) callback(w http.ResponseWriter, r *http.Request) {
	// The session is single-use — consumed by this callback whatever its
	// outcome — so nothing should keep presenting it.
	handle, provider, err := rp.session.Read(r, time.Now())
	rp.session.Clear(w)
	if err != nil {
		rp.w.renderError(w, http.StatusBadRequest, noSignIn, "This browser didn't start a sign-in here.")
		return
	}
	// Only one of the demo's own identity providers is looked up.
	idp := rp.w.idpByID(provider)
	if idp == nil {
		rp.w.renderError(w, http.StatusBadRequest, noSignIn, "Unknown identity provider.")
		return
	}
	cl, refusal := rp.discoverClient(r.Context(), idp)
	if refusal != nil {
		rp.w.renderError(w, refusal.status, refusal.title, refusal.detail)
		return
	}
	result, err := cl.CompleteAuthorization(r.Context(), client.AuthorizationCallback{RawQuery: r.URL.RawQuery, Session: handle})
	if err != nil {
		rp.w.renderError(w, http.StatusBadGateway, signInFailed, err.Error())
		return
	}
	switch res := result.(type) {
	case client.CompletionSuccess:
		claims := res.Tokens.IDTokenClaims
		var shared []sharedClaim
		for _, name := range requestedClaims.IDToken {
			row := sharedClaim{Label: claimLabels[name]}
			if raw, ok := claims.Parameters[name]; ok {
				row.Value, row.Shared = displayClaim(raw), true
			}
			shared = append(shared, row)
		}
		rp.w.render(w, "welcome", welcomePage{
			Page: rp.w.page(rp.entity.name, rp.country), Provider: idp.country.idpName, ProviderCountry: idp.country.name,
			Subject: res.Tokens.Subject, Issuer: claims.Issuer, Claims: shared,
			CrossBorder: idp.country.key != rp.country.key, IDTokenAlgorithm: idTokenAlgorithm(res.Tokens.IDToken),
		})
	case client.CompletionDenied:
		rp.w.renderError(w, http.StatusForbidden, "Sign-in declined", res.Code+": "+res.Description)
	default:
		rp.w.renderError(w, http.StatusBadGateway, signInFailed, fmt.Sprintf("unexpected result %T", result))
	}
}

// idTokenAlgorithm is the alg in token's header, for the welcome page.
// The client has already verified the token, refusing one signed with
// an algorithm the service doesn't accept.
func idTokenAlgorithm(token fapi.Secret) string {
	header, _, _ := strings.Cut(token.Reveal(), ".")
	raw, err := base64.RawURLEncoding.DecodeString(header)
	if err != nil {
		return ""
	}
	var h struct {
		Alg string `json:"alg"`
	}
	if json.Unmarshal(raw, &h) != nil {
		return ""
	}
	return h.Alg
}

// sharedClaim is one requested claim on the welcome page.
type sharedClaim struct {
	Label, Value string
	Shared       bool
}

// displayClaim renders a JSON claim value for the page: a string as-is,
// an address by its formatted form.
func displayClaim(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var addr struct {
		Formatted string `json:"formatted"`
	}
	if json.Unmarshal(raw, &addr) == nil && addr.Formatted != "" {
		return addr.Formatted
	}
	return string(raw)
}

func (w *World) idpByID(id string) *identityProvider {
	for _, p := range w.idps {
		if p.entity.id == id {
			return p
		}
	}
	return nil
}

// displayName is the organisation name of the entity with id, for pages.
func (w *World) displayName(id string) string {
	for _, e := range w.entities {
		if e.id == id {
			return e.name
		}
	}
	return id
}

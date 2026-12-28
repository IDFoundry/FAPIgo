package fedregistration

import (
	"context"
	"encoding/json"
	"errors"
	"go.idfoundry.dev/fapigo/federation"
	"slices"
	"strings"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	intfed "go.idfoundry.dev/fapigo/internal/federation"
	"go.idfoundry.dev/fapigo/storage"
)

// registerWithMetadata builds the registration repo makes from the
// fixture RP's metadata plus members, under limits.
func registerWithMetadata(t *testing.T, repo *AutomaticClientRepository, members string, limits choiceLimits) (registration, error) {
	t.Helper()
	raw := `{` + members + `"redirect_uris":["https://rp.example.org/cb"],"token_endpoint_auth_method":"private_key_jwt","jwks":` + testRPJWKS + `}`
	return repo.registeredClientConfigFromMetadata(context.Background(), "https://rp.example.org", json.RawMessage(raw), limits)
}

// signingAlgorithms is the algorithms cfg registers for each purpose
// automatic registration chooses one for.
type signingAlgorithms struct {
	requestObject, idToken, jarm, userInfo fapi.SignatureAlgorithm
}

func registeredSigningAlgorithms(cfg storage.RegisteredClientConfig) signingAlgorithms {
	return signingAlgorithms{cfg.RequestObjectAlgorithm, cfg.IDTokenSigningAlgorithm, cfg.AuthorizationResponseSigningAlgorithm, cfg.UserInfoSigningAlgorithm}
}

// offersES256AndPS256 is an OP offering ES256 and PS256 for every
// purpose, preferring ES256, except UserInfo, where it prefers PS256.
var offersES256AndPS256 = AutomaticRegistrationConfig{
	AllowedScopes:                          []string{"openid"},
	ClientAssertionAlgorithms:              []fapi.SignatureAlgorithm{fapi.ES256, fapi.PS256},
	RequestObjectAlgorithms:                []fapi.SignatureAlgorithm{fapi.ES256, fapi.PS256},
	IDTokenSigningAlgorithms:               []fapi.SignatureAlgorithm{fapi.ES256, fapi.PS256},
	AuthorizationResponseSigningAlgorithms: []fapi.SignatureAlgorithm{fapi.ES256, fapi.PS256},
	UserInfoSigningAlgorithms:              []fapi.SignatureAlgorithm{fapi.PS256, fapi.ES256},
}

// TestRegistrationChoosesSigningAlgorithms covers OpenID Connect RP
// Metadata Choices 1.0 for the purposes automatic registration
// registers one algorithm for: a declared algorithm must be in the
// list beside it (§2) and is used when the OP permits it; otherwise the
// OP's first algorithm the list names is (§4: an unsupported preference
// isn't an error when there is an alternative); and with nothing
// permitted the RP isn't registered. An RP naming neither parameter
// gets the OP's first ID token and JARM algorithm, which the OP signs
// with whatever it names, and no request object or UserInfo algorithm,
// which it gets only by asking.
func TestRegistrationChoosesSigningAlgorithms(t *testing.T) {
	es, ps := fapi.ES256, fapi.PS256
	for _, tc := range []struct {
		name    string
		members string
		want    signingAlgorithms
		wantErr string
	}{
		{"nothing named", ``, signingAlgorithms{idToken: es, jarm: es}, ""},

		{"ID token: declared", `"id_token_signed_response_alg":"PS256",`, signingAlgorithms{idToken: ps, jarm: es}, ""},
		{"ID token: declared, not offered", `"id_token_signed_response_alg":"RS256",`, signingAlgorithms{}, "id_token_signed_response_alg"},
		{"ID token: declared, implemented but not offered", `"id_token_signed_response_alg":"EdDSA",`, signingAlgorithms{}, "id_token_signed_response_alg"},
		{"ID token: declared, not in its list", `"id_token_signed_response_alg":"PS256","id_token_signing_alg_values_supported":["ES256"],`, signingAlgorithms{}, `"PS256" is not among id_token_signing_alg_values_supported`},
		{"ID token: list, in the OP's order", `"id_token_signing_alg_values_supported":["PS256","ES256"],`, signingAlgorithms{idToken: es, jarm: es}, ""},
		{"ID token: list naming one", `"id_token_signing_alg_values_supported":["RS256","PS256"],`, signingAlgorithms{idToken: ps, jarm: es}, ""},
		{"ID token: unsupported preference, alternative listed", `"id_token_signed_response_alg":"RS256","id_token_signing_alg_values_supported":["RS256","PS256"],`, signingAlgorithms{idToken: ps, jarm: es}, ""},
		{"ID token: list naming nothing offered", `"id_token_signing_alg_values_supported":["RS256"],`, signingAlgorithms{}, "id_token_signing_alg_values_supported"},
		{"ID token: empty list", `"id_token_signing_alg_values_supported":[],`, signingAlgorithms{}, "id_token_signing_alg_values_supported"},

		{"JARM: declared", `"authorization_signed_response_alg":"PS256",`, signingAlgorithms{idToken: es, jarm: ps}, ""},
		{"JARM: list", `"authorization_signing_alg_values_supported":["RS256","PS256"],`, signingAlgorithms{idToken: es, jarm: ps}, ""},
		{"JARM: declared, not offered", `"authorization_signed_response_alg":"RS256",`, signingAlgorithms{}, "authorization_signed_response_alg"},
		{"JARM: declared, not in its list", `"authorization_signed_response_alg":"ES256","authorization_signing_alg_values_supported":["PS256"],`, signingAlgorithms{}, "is not among authorization_signing_alg_values_supported"},

		{"UserInfo: declared", `"userinfo_signed_response_alg":"ES256",`, signingAlgorithms{idToken: es, jarm: es, userInfo: es}, ""},
		{"UserInfo: list, in the OP's order", `"userinfo_signing_alg_values_supported":["ES256","PS256"],`, signingAlgorithms{idToken: es, jarm: es, userInfo: ps}, ""},
		{"UserInfo: list naming nothing offered", `"userinfo_signing_alg_values_supported":["RS256"],`, signingAlgorithms{}, "userinfo_signing_alg_values_supported"},

		{"request object: declared", `"request_object_signing_alg":"PS256",`, signingAlgorithms{requestObject: ps, idToken: es, jarm: es}, ""},
		{"request object: list", `"request_object_signing_alg_values_supported":["RS256","PS256"],`, signingAlgorithms{requestObject: ps, idToken: es, jarm: es}, ""},
		{"request object: declared, not offered", `"request_object_signing_alg":"RS256",`, signingAlgorithms{}, "request_object_signing_alg"},
		{"request object: unsupported preference, alternative listed", `"request_object_signing_alg":"RS256","request_object_signing_alg_values_supported":["RS256","ES256"],`, signingAlgorithms{requestObject: es, idToken: es, jarm: es}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reg, err := registerWithMetadata(t, newTestAutomaticClientRepository(offersES256AndPS256), tc.members, choiceLimits{})
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("registration = %+v, %v; want an error naming %s", registeredSigningAlgorithms(reg.cfg), err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("registration: %v", err)
			}
			if got := registeredSigningAlgorithms(reg.cfg); got != tc.want {
				t.Errorf("registered %+v, want %+v", got, tc.want)
			}
		})
	}
}

// TestRegistrationHoldsClientAssertionsToTheOPsAlgorithms: the
// algorithms an RP is registered to sign its client assertions with are
// held to the OP's ClientAssertionAlgorithms, as every other purpose's
// are to the OP's set for it. A declared token_endpoint_auth_signing_alg
// outside them fails the registration, naming the parameter, rather than
// registering a client whose every assertion the server then refuses;
// it isn't replaced by another algorithm from the RP's list either,
// since the RP signs with the one it declared. A list is narrowed to the
// OP's algorithms, and one naming none of them fails the registration.
// An OP with no ClientAssertionAlgorithms leaves what the RP names
// unchecked.
func TestRegistrationHoldsClientAssertionsToTheOPsAlgorithms(t *testing.T) {
	es, ps := fapi.ES256, fapi.PS256
	noDefaults := offersES256AndPS256
	noDefaults.ClientAssertionAlgorithms = nil
	for _, tc := range []struct {
		name    string
		cfg     AutomaticRegistrationConfig
		members string
		want    []fapi.SignatureAlgorithm
		wantErr string
	}{
		{"declared, offered", offersES256AndPS256, `"token_endpoint_auth_signing_alg":"PS256",`, []fapi.SignatureAlgorithm{ps}, ""},
		{"declared ES512, not offered", offersES256AndPS256, `"token_endpoint_auth_signing_alg":"ES512",`, nil, `token_endpoint_auth_signing_alg "ES512" is not one this OP accepts`},
		{"declared ML-DSA-87, not offered", offersES256AndPS256, `"token_endpoint_auth_signing_alg":"ML-DSA-87",`, nil, `token_endpoint_auth_signing_alg "ML-DSA-87" is not one this OP accepts`},
		{"declared, not offered, offered alternative listed", offersES256AndPS256, `"token_endpoint_auth_signing_alg":"ES512","token_endpoint_auth_signing_alg_values_supported":["ES512","ES256"],`, nil, `token_endpoint_auth_signing_alg "ES512" is not one this OP accepts`},
		{"list narrowed to the OP's", offersES256AndPS256, `"token_endpoint_auth_signing_alg_values_supported":["ES512","ES256"],`, []fapi.SignatureAlgorithm{es}, ""},
		{"list narrowed, in its order", offersES256AndPS256, `"token_endpoint_auth_signing_alg_values_supported":["ML-DSA-87","PS256","ES384","ES256"],`, []fapi.SignatureAlgorithm{ps, es}, ""},
		{"list naming none of the OP's", offersES256AndPS256, `"token_endpoint_auth_signing_alg_values_supported":["ES512","ML-DSA-87"],`, nil, "token_endpoint_auth_signing_alg_values_supported"},
		{"nothing named", offersES256AndPS256, ``, []fapi.SignatureAlgorithm{es, ps}, ""},
		{"no OP algorithms: declared", noDefaults, `"token_endpoint_auth_signing_alg":"ES512",`, []fapi.SignatureAlgorithm{fapi.ES512}, ""},
		{"no OP algorithms: list", noDefaults, `"token_endpoint_auth_signing_alg_values_supported":["ES512","ES256"],`, []fapi.SignatureAlgorithm{fapi.ES512, es}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkClientAssertionAlgorithms(t, tc.cfg, tc.members, tc.want, tc.wantErr)
		})
	}
}

// checkClientAssertionAlgorithms registers an RP publishing members
// with an OP configured as cfg, and checks that it is registered, and
// reported to OnRegistered, with the client assertion algorithms want,
// or, when wantErr is set, refused with an error naming it.
func checkClientAssertionAlgorithms(t *testing.T, cfg AutomaticRegistrationConfig, members string, want []fapi.SignatureAlgorithm, wantErr string) {
	t.Helper()
	reg, err := registerWithMetadata(t, newTestAutomaticClientRepository(cfg), members, choiceLimits{})
	if wantErr != "" {
		if err == nil || !strings.Contains(err.Error(), wantErr) {
			t.Fatalf("registration = %v, %v; want an error naming %s", reg.cfg.ClientAssertionAlgorithms, err, wantErr)
		}
		return
	}
	if err != nil {
		t.Fatalf("registration: %v", err)
	}
	if !slices.Equal(reg.cfg.ClientAssertionAlgorithms, want) {
		t.Errorf("ClientAssertionAlgorithms = %v, want %v", reg.cfg.ClientAssertionAlgorithms, want)
	}
	if !slices.Equal(reg.algorithms.ClientAssertion.Registered, want) {
		t.Errorf("OnRegistered's ClientAssertion.Registered = %v, want %v", reg.algorithms.ClientAssertion.Registered, want)
	}
}

// TestRegistrationLeavesUnofferedPurposesUnread: an OP with no
// algorithms for a purpose (no ID tokens, no JARM, no request objects)
// registers none and doesn't read the RP's parameters for it, so an RP
// publishing them generically still registers. The exception is an RP
// asking for signed UserInfo responses from an OP signing none.
func TestRegistrationLeavesUnofferedPurposesUnread(t *testing.T) {
	offersNothing := AutomaticRegistrationConfig{AllowedScopes: []string{"openid"}, ClientAssertionAlgorithms: []fapi.SignatureAlgorithm{fapi.ES256}}
	for _, tc := range []struct {
		name    string
		members string
		wantErr string
	}{
		{"ID token", `"id_token_signed_response_alg":"RS256","id_token_signing_alg_values_supported":["RS256"],`, ""},
		{"JARM", `"authorization_signed_response_alg":"RS256","authorization_signing_alg_values_supported":["RS256"],`, ""},
		{"request object", `"request_object_signing_alg":"RS256","request_object_signing_alg_values_supported":["RS256"],`, ""},
		{"UserInfo list", `"userinfo_signing_alg_values_supported":["ES256"],`, ""},
		{"UserInfo declared", `"userinfo_signed_response_alg":"ES256",`, "doesn't sign UserInfo"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reg, err := registerWithMetadata(t, newTestAutomaticClientRepository(offersNothing), tc.members, choiceLimits{})
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("registration = %v, want an error naming %s", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("registration: %v", err)
			}
			if got := registeredSigningAlgorithms(reg.cfg); got != (signingAlgorithms{}) {
				t.Errorf("registered %+v, want none", got)
			}
		})
	}
}

// TestEntityRequirementsNarrowTheChoice: a requirement holds an entity
// to its algorithms whatever its metadata advertises. Listing another
// algorithm too doesn't widen it, and an entity advertising nothing the
// requirement allows fails to register rather than getting another.
func TestEntityRequirementsNarrowTheChoice(t *testing.T) {
	ps := fapi.PS256
	requirePS256 := federation.EntityRequirements{
		ClientAssertion: []fapi.SignatureAlgorithm{ps},
		RequestObject:   []fapi.SignatureAlgorithm{ps},
		IDToken:         []fapi.SignatureAlgorithm{ps},
		JARM:            []fapi.SignatureAlgorithm{ps},
		UserInfo:        []fapi.SignatureAlgorithm{ps},
	}
	for _, tc := range []struct {
		name        string
		members     string
		want        signingAlgorithms
		wantClient  []fapi.SignatureAlgorithm
		wantErrPart string
	}{
		{"nothing named", ``, signingAlgorithms{idToken: ps, jarm: ps}, []fapi.SignatureAlgorithm{ps}, ""},
		{"ID token: preference outside, requirement listed", `"id_token_signed_response_alg":"ES256","id_token_signing_alg_values_supported":["ES256","PS256"],`, signingAlgorithms{idToken: ps, jarm: ps}, []fapi.SignatureAlgorithm{ps}, ""},
		{"ID token: only outside", `"id_token_signed_response_alg":"ES256",`, signingAlgorithms{}, nil, "id_token_signed_response_alg"},
		{"ID token: list outside", `"id_token_signing_alg_values_supported":["ES256"],`, signingAlgorithms{}, nil, "id_token_signing_alg_values_supported"},
		{"JARM: list outside", `"authorization_signing_alg_values_supported":["ES256"],`, signingAlgorithms{}, nil, "authorization_signing_alg_values_supported"},
		{"UserInfo: declared outside", `"userinfo_signed_response_alg":"ES256",`, signingAlgorithms{}, nil, "userinfo_signed_response_alg"},
		{"request object: declared outside", `"request_object_signing_alg":"ES256",`, signingAlgorithms{}, nil, "request_object_signing_alg"},
		{"assertions: list narrowed", `"token_endpoint_auth_signing_alg_values_supported":["ES256","PS256"],`, signingAlgorithms{idToken: ps, jarm: ps}, []fapi.SignatureAlgorithm{ps}, ""},
		{"assertions: list outside", `"token_endpoint_auth_signing_alg_values_supported":["ES256"],`, signingAlgorithms{}, nil, "token_endpoint_auth_signing_alg_values_supported"},
		// The RP signs with the algorithm it declares, so one outside the
		// requirement isn't replaced by another from its list.
		{"assertions: declared outside", `"token_endpoint_auth_signing_alg":"ES256","token_endpoint_auth_signing_alg_values_supported":["ES256","PS256"],`, signingAlgorithms{}, nil, "entity's requirements"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reg, err := registerUnderRequirements(t, requirePS256, tc.members)
			if tc.wantErrPart != "" {
				wantRegistrationRefused(t, reg, err, tc.wantErrPart)
				return
			}
			if err != nil {
				t.Fatalf("registration: %v", err)
			}
			if got := registeredSigningAlgorithms(reg.cfg); got != tc.want {
				t.Errorf("registered %+v, want %+v", got, tc.want)
			}
			if !slices.Equal(reg.cfg.ClientAssertionAlgorithms, tc.wantClient) {
				t.Errorf("ClientAssertionAlgorithms = %v, want %v", reg.cfg.ClientAssertionAlgorithms, tc.wantClient)
			}
		})
	}
}

// registerUnderRequirements is the registration, with the fixture RP's
// metadata plus members, by an OP whose EntityRequirements hook returns
// requirements. It fails the test unless the hook is asked about that RP
// once.
func registerUnderRequirements(t *testing.T, requirements federation.EntityRequirements, members string) (registration, error) {
	t.Helper()
	cfg := offersES256AndPS256
	var asked []string
	cfg.EntityRequirements = func(_ context.Context, entityID string) (federation.EntityRequirements, error) {
		asked = append(asked, entityID)
		return requirements, nil
	}
	reg, err := registerWithMetadata(t, newTestAutomaticClientRepository(cfg), members, choiceLimits{})
	if !slices.Equal(asked, []string{"https://rp.example.org"}) {
		t.Errorf("EntityRequirements asked about %q, want the RP's Entity Identifier once", asked)
	}
	return reg, err
}

// wantRegistrationRefused fails the test unless err, returned with reg,
// refuses the registration with a message containing part.
func wantRegistrationRefused(t *testing.T, reg registration, err error, part string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), part) {
		t.Fatalf("registration = %+v, %v; want an error naming %s", registeredSigningAlgorithms(reg.cfg), err, part)
	}
}

// TestEntityRequirementsErrorsFailTheRegistration: an error from the
// hook, or a requirement naming no algorithm this package implements,
// fails the registration rather than falling back to the unnarrowed
// choice, and the hook's error stays in the chain.
func TestEntityRequirementsErrorsFailTheRegistration(t *testing.T) {
	errDown := errors.New("requirements store down")
	for _, tc := range []struct {
		name string
		hook func(context.Context, string) (federation.EntityRequirements, error)
		want func(error) bool
	}{
		{"hook error", func(context.Context, string) (federation.EntityRequirements, error) {
			return federation.EntityRequirements{}, errDown
		},
			func(err error) bool { return errors.Is(err, errDown) }},
		{"invalid algorithm", func(context.Context, string) (federation.EntityRequirements, error) {
			return federation.EntityRequirements{UserInfo: []fapi.SignatureAlgorithm{0}}, nil
		}, func(err error) bool { return err != nil && strings.Contains(err.Error(), "user_info") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := offersES256AndPS256
			cfg.EntityRequirements = tc.hook
			_, err := registerWithMetadata(t, newTestAutomaticClientRepository(cfg), ``, choiceLimits{})
			if !tc.want(err) {
				t.Fatalf("registration error = %v", err)
			}
		})
	}
}

// TestMetadataPolicyBoundsSigningAlgorithmChoices: a superior's policy
// on the single-valued parameter acts only when the RP names it
// (OpenID Federation 1.0 §6.1.3.1), so the algorithm chosen from the
// RP's list, or from the OP's own when it names neither, is held to
// what that policy permits too.
func TestMetadataPolicyBoundsSigningAlgorithmChoices(t *testing.T) {
	onlyPS256 := &permittedValues{values: []string{"PS256"}}
	limits := choiceLimits{requestObjectAlgs: onlyPS256, idTokenAlgs: onlyPS256, jarmAlgs: onlyPS256, userInfoAlgs: onlyPS256}
	for _, tc := range []struct {
		name    string
		members string
		want    signingAlgorithms
		wantErr bool
	}{
		{"nothing named", ``, signingAlgorithms{idToken: fapi.PS256, jarm: fapi.PS256}, false},
		{"lists", `"id_token_signing_alg_values_supported":["ES256","PS256"],"authorization_signing_alg_values_supported":["ES256","PS256"],"userinfo_signing_alg_values_supported":["ES256","PS256"],"request_object_signing_alg_values_supported":["ES256","PS256"],`,
			signingAlgorithms{requestObject: fapi.PS256, idToken: fapi.PS256, jarm: fapi.PS256, userInfo: fapi.PS256}, false},
		{"list outside the policy", `"id_token_signing_alg_values_supported":["ES256"],`, signingAlgorithms{}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reg, err := registerWithMetadata(t, newTestAutomaticClientRepository(offersES256AndPS256), tc.members, limits)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("registered %+v, want the registration refused", registeredSigningAlgorithms(reg.cfg))
				}
				return
			}
			if err != nil {
				t.Fatalf("registration: %v", err)
			}
			if got := registeredSigningAlgorithms(reg.cfg); got != tc.want {
				t.Errorf("registered %+v, want %+v", got, tc.want)
			}
		})
	}
}

// TestRegistrationRefusesWhenNothingIsPermitted: an RP naming no ID
// token algorithm gets the first the OP permits, so when the metadata
// policy permits none of the OP's it fails to register, rather than
// being registered with none (and its ID tokens then signed with the
// set's only entry, which the policy forbids).
func TestRegistrationRefusesWhenNothingIsPermitted(t *testing.T) {
	limits := choiceLimits{idTokenAlgs: &permittedValues{values: []string{"RS256"}}}
	reg, err := registerWithMetadata(t, newTestAutomaticClientRepository(offersES256AndPS256), ``, limits)
	if err == nil || !strings.Contains(err.Error(), "id_token_signed_response_alg is absent") {
		t.Fatalf("registration = %+v, %v; want it refused, naming id_token_signed_response_alg", registeredSigningAlgorithms(reg.cfg), err)
	}
}

// TestChoiceLimitsHoldTheSingularToItsPlural: for each singular
// parameter automatic registration pairs with an RP Metadata Choices 1.0
// plural, what a superior's policy lets the plural hold (its subset_of,
// value or one_of) limits the singular too, whether or not either is
// present, within whatever the singular's own policy permits. A value
// null removes the plural rather than restricting it.
func TestChoiceLimitsHoldTheSingularToItsPlural(t *testing.T) {
	for _, pair := range []struct {
		single, plural string
		limit          func(choiceLimits) *permittedValues
	}{
		{"token_endpoint_auth_method", "token_endpoint_auth_methods_supported", func(l choiceLimits) *permittedValues { return l.authMethods }},
		{"token_endpoint_auth_signing_alg", "token_endpoint_auth_signing_alg_values_supported", func(l choiceLimits) *permittedValues { return l.signingAlgs }},
		{"request_object_signing_alg", "request_object_signing_alg_values_supported", func(l choiceLimits) *permittedValues { return l.requestObjectAlgs }},
		{"id_token_signed_response_alg", "id_token_signing_alg_values_supported", func(l choiceLimits) *permittedValues { return l.idTokenAlgs }},
		{"authorization_signed_response_alg", "authorization_signing_alg_values_supported", func(l choiceLimits) *permittedValues { return l.jarmAlgs }},
		{"userinfo_signed_response_alg", "userinfo_signing_alg_values_supported", func(l choiceLimits) *permittedValues { return l.userInfoAlgs }},
	} {
		for _, tc := range []struct {
			name           string
			single, plural string // the operators on each, if any
			want           []string
		}{
			{name: "no policy"},
			{name: "singular only", single: `{"one_of":["a","b"]}`, want: []string{"a", "b"}},
			{name: "plural subset_of only", plural: `{"subset_of":["b","c"]}`, want: []string{"b", "c"}},
			{name: "both", single: `{"one_of":["a","b"]}`, plural: `{"subset_of":["b","c"]}`, want: []string{"b"}},
			{name: "plural one_of", plural: `{"one_of":[["c"],["b","c"]]}`, want: []string{"c", "b", "c"}},
			{name: "plural emptied", plural: `{"subset_of":[]}`, want: []string{}},
			{name: "plural value null", single: `{"one_of":["a","b"]}`, plural: `{"value":null}`, want: []string{"a", "b"}},
		} {
			t.Run(pair.single+"/"+tc.name, func(t *testing.T) {
				limits, err := choiceLimitsFromPolicy(policyOnParameters(t, map[string]string{pair.single: tc.single, pair.plural: tc.plural}))
				if err != nil {
					t.Fatalf("choiceLimitsFromPolicy: %v", err)
				}
				checkLimit(t, pair.limit(limits), tc.want)
			})
		}
	}
}

// policyOnParameters is the metadata policy whose operators on each
// parameter are the JSON object given for it, leaving out a parameter
// given "".
func policyOnParameters(t *testing.T, operators map[string]string) map[string]intfed.PolicyOperators {
	t.Helper()
	policy := map[string]intfed.PolicyOperators{}
	for param, raw := range operators {
		if raw == "" {
			continue
		}
		var ops intfed.PolicyOperators
		if err := json.Unmarshal([]byte(raw), &ops); err != nil {
			t.Fatalf("unmarshal %s: %v", raw, err)
		}
		policy[param] = ops
	}
	return policy
}

// checkLimit fails the test unless got permits exactly the values want,
// in order, or, when want is nil, there is no limit. An empty want is a
// limit that permits nothing.
func checkLimit(t *testing.T, got *permittedValues, want []string) {
	t.Helper()
	if want == nil {
		if got != nil {
			t.Fatalf("limit = %q, want none", got.values)
		}
		return
	}
	if got == nil || !slices.Equal(got.values, want) {
		t.Fatalf("limit = %+v, want %q", got, want)
	}
}

// TestRegistrationRecordsAlgorithmChoices: the registration reports,
// for OnRegistered, what the RP's metadata names for each purpose and
// what it was registered with.
func TestRegistrationRecordsAlgorithmChoices(t *testing.T) {
	reg, err := registerWithMetadata(t, newTestAutomaticClientRepository(offersES256AndPS256),
		`"id_token_signed_response_alg":"RS256","id_token_signing_alg_values_supported":["RS256","PS256"],"token_endpoint_auth_signing_alg_values_supported":["ES256","PS256"],`, choiceLimits{})
	if err != nil {
		t.Fatalf("registration: %v", err)
	}
	want := federation.RegisteredAlgorithms{
		EntityID:        "https://rp.example.org",
		ClientAssertion: federation.AlgorithmChoice{Supported: []string{"ES256", "PS256"}, Registered: []fapi.SignatureAlgorithm{fapi.ES256, fapi.PS256}},
		IDToken:         federation.AlgorithmChoice{Declared: "RS256", Supported: []string{"RS256", "PS256"}, Registered: []fapi.SignatureAlgorithm{fapi.PS256}},
		JARM:            federation.AlgorithmChoice{Registered: []fapi.SignatureAlgorithm{fapi.ES256}},
	}
	got := reg.algorithms
	if got.EntityID != want.EntityID {
		t.Errorf("EntityID = %q, want %q", got.EntityID, want.EntityID)
	}
	for _, c := range []struct {
		name      string
		got, want federation.AlgorithmChoice
	}{
		{"ClientAssertion", got.ClientAssertion, want.ClientAssertion},
		{"RequestObject", got.RequestObject, want.RequestObject},
		{"IDToken", got.IDToken, want.IDToken},
		{"JARM", got.JARM, want.JARM},
		{"UserInfo", got.UserInfo, want.UserInfo},
	} {
		if c.got.Declared != c.want.Declared || !slices.Equal(c.got.Supported, c.want.Supported) || !slices.Equal(c.got.Registered, c.want.Registered) {
			t.Errorf("%s = %+v, want %+v", c.name, c.got, c.want)
		}
	}
}

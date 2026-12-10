package federation

import (
	"bytes"
	"context"
	"encoding/json"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/storage"
)

// relyingPartyMetadataNames is every member name relyingPartyMetadata
// reads.
func relyingPartyMetadataNames() []string {
	t := reflect.TypeOf(relyingPartyMetadata{})
	names := make([]string, 0, t.NumField())
	for i := range t.NumField() {
		if name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ","); name != "" {
			names = append(names, name)
		}
	}
	return names
}

// FuzzRegisteredClientConfigFromMetadata exercises automatic
// registration's reading of a Relying Party's openid_relying_party
// metadata, which the RP itself publishes. Beyond never panicking:
//
//   - a member naming a known parameter only in a different case is
//     always refused, never read (superiors' metadata policy only ever
//     sees the exact name);
//   - what the operator grants — scopes, client_credentials, CIBA, the
//     allowed authentication methods — never comes from the metadata,
//     which can only narrow it;
//   - client_credentials and CIBA go only to an RP whose grant_types
//     lists them, CIBA only with a backchannel_token_delivery_mode;
//   - an accepted configuration may still be refused by
//     storage.NewRegisteredClient, which is fail-closed, but must not
//     panic it.
//
// jwks_uri inputs are skipped: fetching is fapihttp's concern, and a
// fuzz run must not make network requests.
func FuzzRegisteredClientConfigFromMetadata(f *testing.F) {
	f.Add(validRPMetadataJSON(), uint8(0))
	f.Add(`{"redirect_uris":["https://rp.example.org/cb"],"token_endpoint_auth_methods_supported":["tls_client_auth","private_key_jwt"],"tls_client_auth_subject_dn":"CN=rp","jwks":`+testRPJWKS+`}`, uint8(0b1100))
	f.Add(`{"redirect_uris":["https://rp.example.org/cb"],"Token_Endpoint_Auth_Method":"tls_client_auth","tls_client_auth_subject_dn":"CN=rp","jwks":`+testRPJWKS+`}`, uint8(0))
	f.Add(`{"redirect_uris":["https://rp.example.org/cb"],"token_endpoint_auth_method":"private_key_jwt","jwks":`+testRPJWKS+`,"backchannel_token_delivery_mode":"ping","backchannel_client_notification_endpoint":"https://rp.example.org/n"}`, uint8(0b0101))
	f.Add(`{"redirect_uris":["https://rp.example.org/cb"],"grant_types":["client_credentials","urn:openid:params:grant-type:ciba"],"token_endpoint_auth_method":"private_key_jwt","jwks":`+testRPJWKS+`,"backchannel_authentication_request_signing_alg":"ES256","backchannel_token_delivery_mode":"poll"}`, uint8(0b0111))
	names := relyingPartyMetadataNames()
	const id = fapi.ClientID("https://rp.example.org")

	f.Fuzz(func(t *testing.T, raw string, flags uint8) {
		var members map[string]json.RawMessage
		if json.Unmarshal([]byte(raw), &members) != nil {
			return
		}
		if _, ok := members["jwks_uri"]; ok {
			return
		}
		cfg := fuzzAutomaticRegistrationConfig(flags)
		repo := &AutomaticClientRepository{cfg: cfg}

		reg, err := repo.registeredClientConfigFromMetadata(context.Background(), id, json.RawMessage(raw), choiceLimits{})
		got, jwks := reg.cfg, reg.jwks

		if err == nil {
			checkNoCaseVariantMember(t, members, names)
		}
		if err != nil {
			return
		}
		if got.ID != id || !got.AutomaticFederationRegistration || len(got.RedirectURIs) == 0 || len(jwks) == 0 {
			t.Fatalf("accepted config %+v (jwks %d bytes) lacks its id, redirect URIs, jwks or federation marker", got, len(jwks))
		}
		checkOperatorGrants(t, cfg, got)
		checkListedGrants(t, members, got)
		_, _ = storage.NewRegisteredClient(got) // may refuse; must not panic
	})
}

// fuzzAutomaticRegistrationConfig is the operator configuration flags'
// bits select: CIBA, client_credentials, client assertion algorithms,
// and a private_key_jwt-only method allowlist.
func fuzzAutomaticRegistrationConfig(flags uint8) AutomaticRegistrationConfig {
	cfg := AutomaticRegistrationConfig{AllowedScopes: []string{"openid"}}
	cfg.AllowsCIBA = flags&1 != 0
	cfg.AllowsClientCredentialsGrant = flags&2 != 0
	if flags&4 != 0 {
		cfg.ClientAssertionAlgorithms = []fapi.SignatureAlgorithm{fapi.ES256, fapi.PS256}
	}
	if flags&8 != 0 {
		cfg.AllowedClientAuthMethods = []storage.ClientAuthMethod{storage.ClientAuthMethodPrivateKeyJWT}
	}
	return cfg
}

// checkNoCaseVariantMember fails t if accepted metadata had a member
// naming one of names only in a different case.
func checkNoCaseVariantMember(t *testing.T, members map[string]json.RawMessage, names []string) {
	t.Helper()
	for member := range members {
		for _, name := range names {
			if member != name && strings.EqualFold(member, name) {
				t.Fatalf("member %q, a case variant of %q, was accepted", member, name)
			}
		}
	}
}

// checkOperatorGrants fails t if what the operator grants in cfg — scopes,
// client_credentials, CIBA, the allowed methods — came from anywhere but
// cfg in got. The metadata may withhold client_credentials (see
// checkListedGrants), never add it.
func checkOperatorGrants(t *testing.T, cfg AutomaticRegistrationConfig, got storage.RegisteredClientConfig) {
	t.Helper()
	if !slices.Equal(got.AllowedScopes, cfg.AllowedScopes) || got.AllowsClientCredentialsGrant && !cfg.AllowsClientCredentialsGrant {
		t.Fatalf("scopes %v / client_credentials %v came from somewhere other than the operator's config", got.AllowedScopes, got.AllowsClientCredentialsGrant)
	}
	if !cfg.AllowsCIBA && (got.BackchannelTokenDeliveryMode != 0 || got.BackchannelAuthenticationRequestAlgorithm != 0) {
		t.Fatalf("CIBA configured (%v) although the operator doesn't allow it", got.BackchannelTokenDeliveryMode)
	}
	if len(cfg.AllowedClientAuthMethods) == 0 {
		return
	}
	for _, m := range append(slices.Clone(got.ClientAuthMethods), got.ClientAuthMethod) {
		if m != 0 && !slices.Contains(cfg.AllowedClientAuthMethods, m) {
			t.Fatalf("registered method %v outside AllowedClientAuthMethods", m)
		}
	}
}

// checkListedGrants fails t if got has client_credentials or CIBA that
// the metadata's grant_types (in members) doesn't list — an RP leaving
// grant_types out gets the authorization code flow alone — or CIBA
// without the backchannel_token_delivery_mode CIBA Core 1.0 §4 requires.
func checkListedGrants(t *testing.T, members map[string]json.RawMessage, got storage.RegisteredClientConfig) {
	t.Helper()
	var grantTypes []string
	_ = json.Unmarshal(members["grant_types"], &grantTypes) // left out or malformed lists nothing
	if got.AllowsClientCredentialsGrant && !slices.Contains(grantTypes, clientCredentialsGrantType) {
		t.Fatalf("client_credentials registered, though grant_types %s doesn't list it", members["grant_types"])
	}
	if got.BackchannelAuthenticationRequestAlgorithm == 0 {
		return
	}
	if _, named := members["backchannel_token_delivery_mode"]; !named || !slices.Contains(grantTypes, cibaGrantType) {
		t.Fatalf("CIBA registered, though grant_types %s doesn't list it or no delivery mode is named", members["grant_types"])
	}
}

// FuzzDomainNameConstraintMatches checks naming-constraint matching
// (OpenID Federation 1.0 §6.2.2, RFC 5280 §4.2.1.10 syntax) against a
// plain reference that folds ASCII case alone, and for any input that a "."
// constraint never matches the bare domain, and that exclusion always
// wins over permission.
func FuzzDomainNameConstraintMatches(f *testing.F) {
	f.Add(".example.com", "host.example.com")
	f.Add(".example.com", "example.com")
	f.Add("example.com", "EXAMPLE.com")
	f.Add(".com", "a.b.com")
	f.Add(".", "a.")
	f.Add("", "")
	f.Add("key.example", "\u212Aey.example")
	f.Add(".bank.example", "x.\u0130bank.example")
	f.Add(".ba\u017Fe.example", "x.base.example")

	f.Fuzz(func(t *testing.T, constraint, host string) {
		got := domainNameConstraintMatches(constraint, host)

		if want := referenceDomainMatch(constraint, host); got != want {
			t.Fatalf("domainNameConstraintMatches(%q, %q) = %v, want %v", constraint, host, got, want)
		}
		if strings.HasPrefix(constraint, ".") && domainNameConstraintMatches(constraint, constraint[1:]) {
			t.Fatalf("subtree constraint %q matches its bare domain", constraint)
		}

		checkNamingConstraintAgrees(t, constraint, host, got)
	})
}

// checkNamingConstraintAgrees fails t unless checkNamingConstraint, for
// the Entity Identifier with host, agrees with got, the host match: an
// entity both permitted and excluded is refused, and permission alone
// follows the match. A host that makes no valid Entity Identifier is
// skipped.
func checkNamingConstraintAgrees(t *testing.T, constraint, host string, got bool) {
	t.Helper()
	entityID := "https://" + host
	if ValidEntityID(entityID) != nil {
		return
	}
	nc := NamingConstraints{Permitted: []string{constraint}, Excluded: []string{constraint}}
	if err := checkNamingConstraint(nc, entityID); got && err == nil {
		t.Fatalf("entity %q both permitted and excluded by %q was accepted", entityID, constraint)
	}
	permitted := checkNamingConstraint(NamingConstraints{Permitted: []string{constraint}}, entityID) == nil
	if u, _ := url.Parse(entityID); permitted != domainNameConstraintMatches(constraint, u.Hostname()) {
		t.Fatalf("checkNamingConstraint(permitted %q, %q) = %v, disagreeing with the host match", constraint, entityID, permitted)
	}
}

// referenceDomainMatch is domainNameConstraintMatches' plain reference
// for ASCII names: a "." constraint matches strict subdomains, any other
// the name itself, case-insensitively.
// referenceDomainMatch lowercases ASCII letters alone, byte by byte,
// as domain names compare (RFC 4343) — not strings.ToLower, whose
// Unicode case mapping folds the Kelvin sign (U+212A) to "k" and "İ"
// (U+0130) to "i", though IDNA makes a host with either another DNS
// name than its ASCII look-alike.
func referenceDomainMatch(constraint, host string) bool {
	c, h := referenceLowerASCII(constraint), referenceLowerASCII(host)
	if strings.HasPrefix(c, ".") {
		return len(h) > len(c) && strings.HasSuffix(h, c)
	}
	return c == h
}

func referenceLowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c | 0x20
		}
	}
	return string(b)
}

// FuzzApplySuperiorMetadata exercises applying a superior's metadata to
// its subject (OpenID Federation 1.0 §3.1.1, §6.1.4.2) with arbitrary
// metadata from both. On success, the subject's input is unchanged, the
// result has exactly the subject's Entity Types, each parameter the
// superior sets carries the superior's value, and every other
// parameter keeps the subject's.
func FuzzApplySuperiorMetadata(f *testing.F) {
	f.Add(`{"openid_relying_party":{"client_name":"RP","contacts":["a@rp"]}}`, `{"openid_relying_party":{"contacts":["ops@ta"]},"openid_provider":{"issuer":"x"}}`)
	f.Add(`{"openid_relying_party":null}`, `{"openid_relying_party":{"a":1}}`)
	f.Add(`{"x":{"a":1}}`, `{}`)

	f.Fuzz(func(t *testing.T, subjectJSON, superiorJSON string) {
		var subject, superior map[string]json.RawMessage
		if json.Unmarshal([]byte(subjectJSON), &subject) != nil || json.Unmarshal([]byte(superiorJSON), &superior) != nil {
			return
		}
		before := make(map[string]string, len(subject))
		for k, v := range subject {
			before[k] = string(v)
		}

		out, err := applySuperiorMetadata(subject, superior)

		for k, v := range subject {
			if before[k] != string(v) || len(before) != len(subject) {
				t.Fatalf("subject metadata modified")
			}
		}
		if err != nil {
			return
		}
		checkAppliedMetadata(t, subject, superior, out)
	})
}

// checkAppliedMetadata fails t unless out, the superior's metadata
// applied to subject's, has exactly subject's Entity Types, each
// unchanged unless the superior sets it, and then merged.
func checkAppliedMetadata(t *testing.T, subject, superior, out map[string]json.RawMessage) {
	t.Helper()
	if len(out) != len(subject) {
		t.Fatalf("result has %d entity types, subject %d", len(out), len(subject))
	}
	for entityType, raw := range subject {
		result, ok := out[entityType]
		if !ok {
			t.Fatalf("entity type %q dropped", entityType)
		}
		override, overridden := superior[entityType]
		if !overridden || len(superior) == 0 {
			if string(result) != string(raw) {
				t.Fatalf("%s changed without a superior value", entityType)
			}
			continue
		}
		checkMergedEntityType(t, entityType, raw, override, result)
	}
}

// checkMergedEntityType fails t unless result, entityType's metadata once
// the superior's override is applied to the subject's raw, carries each
// parameter the superior sets with the superior's value, every other
// parameter with the subject's, and nothing else.
func checkMergedEntityType(t *testing.T, entityType string, raw, override, result json.RawMessage) {
	t.Helper()
	var params, overrides, merged map[string]json.RawMessage
	_ = json.Unmarshal(raw, &params)
	_ = json.Unmarshal(override, &overrides)
	if err := json.Unmarshal(result, &merged); err != nil {
		t.Fatalf("%s result is not a JSON object: %v", entityType, err)
	}
	for name, value := range overrides {
		if !jsonValuesEqual(t, merged[name], value) {
			t.Fatalf("%s.%s = %s, want the superior's %s", entityType, name, merged[name], value)
		}
	}
	for name, value := range params {
		if _, set := overrides[name]; !set && !jsonValuesEqual(t, merged[name], value) {
			t.Fatalf("%s.%s = %s, want the subject's %s", entityType, name, merged[name], value)
		}
	}
	if len(merged) != len(params)+countNew(overrides, params) {
		t.Fatalf("%s has %d parameters, want the subject's and the superior's", entityType, len(merged))
	}
}

func countNew(overrides, params map[string]json.RawMessage) int {
	n := 0
	for name := range overrides {
		if _, ok := params[name]; !ok {
			n++
		}
	}
	return n
}

func jsonValuesEqual(t *testing.T, a, b json.RawMessage) bool {
	t.Helper()
	av, aok := decodeExactJSON(a)
	bv, bok := decodeExactJSON(b)
	return aok && bok && reflect.DeepEqual(av, bv)
}

// decodeExactJSON is raw decoded with its numbers kept as their text
// (json.Number), so a number outside float64's range, which encoding/json
// can't decode into a float64, still compares equal to the same number:
// applySuperiorMetadata carries a value through as written.
func decodeExactJSON(raw json.RawMessage) (any, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	return v, dec.Decode(&v) == nil
}

// FuzzValidEntityID checks ValidEntityID against OpenID Federation 1.0
// §1.2: an accepted Entity Identifier is an https URL with a host and
// optionally a port and path — no query, fragment or userinfo — and
// its well-known URL stays on that same host.
func FuzzValidEntityID(f *testing.F) {
	for _, seed := range []string{
		"https://rp.example.org", "https://rp.example.org/tenant/a", "https://rp.example.org:8443",
		"https://[::1]", "http://rp.example.org", "https://rp.example.org?x=1", "https://rp.example.org#",
		"https://u:p@rp.example.org", "https://", "https:///path",
	} {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, id string) {
		if ValidEntityID(id) != nil {
			return
		}
		u, err := url.Parse(id)
		if err != nil {
			t.Fatalf("accepted %q, which doesn't parse: %v", id, err)
		}
		if u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || strings.Contains(id, "#") || u.Opaque != "" {
			t.Fatalf("accepted %q: scheme %q, host %q, userinfo %v, query %q, fragment or opaque part", id, u.Scheme, u.Host, u.User, u.RawQuery)
		}
		wk, err := wellKnownURL(id)
		if err != nil {
			t.Fatalf("wellKnownURL(%q): %v", id, err)
		}
		if wk.Host != u.Host || wk.Scheme != "https" || !strings.HasSuffix(wk.Path, WellKnownPath) || wk.RawQuery != "" {
			t.Fatalf("wellKnownURL(%q) = %s leaves the entity's own host or path", id, wk)
		}
	})
}

// FuzzEntityIDHostAgreement: for an Entity ID ValidEntityID accepts,
// the host naming constraints compare (entityIDHost) is exactly the
// host the entity configuration is fetched from, including after the
// .well-known URL is serialized and parsed again, and it's ASCII.
func FuzzEntityIDHostAgreement(f *testing.F) {
	for _, s := range []string{"https://op.example", "https://OP.example:443/path/", "https://op.example./", "https://op%2Eexample", "https://[::1]:8443",
		"https://op.example/a%2F..%2F", "https://op.example\\@evil.example", "https://op.example%00.evil", "https://xn--bcher-kva.example", "https://op.example/;x"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, id string) {
		if ValidEntityID(id) != nil {
			return
		}
		host, err := entityIDHost(id)
		if err != nil {
			t.Fatalf("ValidEntityID accepted %q but entityIDHost failed: %v", id, err)
		}
		wk, err := wellKnownURL(id)
		if err != nil {
			t.Fatalf("ValidEntityID accepted %q but wellKnownURL failed: %v", id, err)
		}
		if wk.Hostname() != host {
			t.Fatalf("%q: constraints see host %q, the fetch targets %q", id, host, wk.Hostname())
		}
		checkWellKnownReparse(t, id, wk, host)
	})
}

// checkWellKnownReparse fails t unless the serialized .well-known URL wk
// for id parses again to the same https host, with no userinfo, and that
// host is ASCII.
func checkWellKnownReparse(t *testing.T, id string, wk *url.URL, host string) {
	t.Helper()
	again, err := url.Parse(wk.String())
	if err != nil || again.Hostname() != host || again.Scheme != "https" || again.User != nil {
		t.Fatalf("%q: .well-known URL %q re-parses to host %q (err %v), not %q", id, wk.String(), again.Hostname(), err, host)
	}
	for i := 0; i < len(host); i++ {
		if host[i] >= 0x80 {
			t.Fatalf("%q: non-ASCII host %q accepted", id, host)
		}
	}
}

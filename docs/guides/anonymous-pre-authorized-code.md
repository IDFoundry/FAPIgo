# Anonymous pre-authorized codes in Go

[OpenID4VCI 1.0] §6.1 lets an authorization server redeem a
pre-authorized code without client authentication, when its metadata
says so (`pre-authorized_grant_anonymous_access_supported`, §12.3).
That is outside FAPI 2.0 and HAIP 1.0, which authenticate every client,
and a `server.Server` issues tokens only to clients it authenticated.
So for such a request the server checks the DPoP proof, and you issue
the access token yourself, through the same `Dependencies.AccessTokens`
the server uses. Everything `Server.IssueAccessToken` checks, sets and
audits for an authenticated client becomes yours: this guide is that
recipe, and the list of what moves to you.

A wallet that authenticates with a Wallet Attestation gets its tokens
from `AuthenticateAttestedClient`, `VerifyTokenRequestBinding` and
`IssueAccessToken` instead: see "Serving a grant this package doesn't"
in [GETTING_STARTED §6](../../GETTING_STARTED.md#6-the-rest-of-the-http-surface)
and [A FAPI 2.0 wallet in Go](native-wallet.md). The wallet side of an
anonymous redemption is `client.PublicClient`.

## Choose the path before checking the proof

List the grant type in `Config.AdditionalGrantTypes`, so `Metadata`
advertises it, and route your token endpoint's requests by
`GrantType()`. A request carrying any client authentication, an
attestation header or a `client_assertion`, goes down the
authenticated path, where `AuthenticateAttestedClient` authenticates it
or refuses it. Only a request with none is anonymous.

```go
func (c *credentialIssuer) token(w http.ResponseWriter, r *http.Request) {
	req, err := server.TokenEndpointRequestFromHTTP(r)
	if err != nil {
		server.WriteError(w, err)
		return
	}
	if req.GrantType() != preAuthorizedCodeGrant {
		// authorization_code, refresh_token: GETTING_STARTED §6
		return
	}
	params, err := req.Parameters()
	if err != nil {
		server.WriteError(w, err)
		return
	}
	auth := req.AttestedClientAuthentication()
	if len(auth.ClientAttestations) > 0 || len(auth.ClientAttestationPoPs) > 0 ||
		params["client_assertion"] != "" || params["client_assertion_type"] != "" {
		c.attestedPreAuthorizedCode(w, r, req) // AuthenticateAttestedClient, VerifyTokenRequestBinding, IssueAccessToken
		return
	}
	c.anonymousPreAuthorizedCode(w, r, req, params)
}
```

Decide before checking the proof: `VerifyTokenRequestDPoP` and
`VerifyTokenRequestBinding` share one replay record, so a proof one of
them accepted, the other refuses. A `client_id` an anonymous request
names proves nothing, and may be a registered client's: don't put it in
the token.

## Issue the token yourself

`VerifyTokenRequestDPoP` makes `VerifyTokenRequestBinding`'s DPoP
checks without a client: exactly one proof, for POST to the token
endpoint, within `Limits.MaxDPoPProofAge` and `MaxClockSkew`, not seen
before, and carrying a current nonce when `Dependencies.Nonces` is set.
It returns the key's thumbprint and the next `DPoP-Nonce`, and records
an `AuditEventVerifyTokenRequestDPoP` with no client ID. The rest is
yours:

```go
// anonymousClientID is the client_id of every access token issued for
// an anonymously redeemed code: RFC 9068 §2.2 requires one, and no
// registered client has this one.
const anonymousClientID fapi.ClientID = "anonymous-wallet"

// preAuthorizedGrant is what a pre-authorized code grants: yours to
// define, record when you make the offer, and look up.
type preAuthorizedGrant struct {
	ID                   string          // a new random grant ID, or ""
	Subject              string          // the token's sub
	Scope                []string        // never "openid"
	AuthorizationDetails json.RawMessage // a JSON array checked with Config.RAR, or nil
}

type credentialIssuer struct {
	srv   *server.Server
	cfg   server.Config       // what server.New was given
	deps  server.Dependencies // likewise
	codes interface {
		// Redeem spends code, once, checking txCode and its expiry.
		Redeem(ctx context.Context, code, txCode string) (preAuthorizedGrant, error)
	}
}

func (c *credentialIssuer) anonymousPreAuthorizedCode(w http.ResponseWriter, r *http.Request, req server.TokenEndpointRequest, params map[string]string) {
	ctx := r.Context()
	// The proof before the code: a use_dpop_nonce answer has the wallet
	// retry with the same code.
	binding, err := c.srv.VerifyTokenRequestDPoP(ctx, req)
	if err != nil {
		server.WriteError(w, err)
		return
	}
	grant, err := c.codes.Redeem(ctx, params["pre-authorized_code"], params["tx_code"])
	if err != nil {
		server.WriteError(w, server.NewError(server.ErrorInvalidGrant, http.StatusBadRequest, "the pre-authorized code is invalid, expired or already used"))
		return
	}

	claims := map[string]json.RawMessage{}
	if grant.ID != "" {
		claims[server.GrantIDClaim], _ = json.Marshal(grant.ID) // a string always marshals
	}
	if grant.AuthorizationDetails != nil {
		claims[extension.AuthorizationDetailsClaim] = grant.AuthorizationDetails
	}
	claimsBytes := 0
	for name, value := range claims {
		claimsBytes += len(name) + len(value)
	}
	serverError := server.NewError(server.ErrorServerError, http.StatusInternalServerError, "")
	if claimsBytes > c.cfg.Limits.MaxAccessTokenClaimsBytes {
		server.WriteError(w, serverError)
		return
	}
	accessToken, _, err := c.deps.AccessTokens.IssueAccessToken(ctx, server.AccessTokenParams{
		ClientID:        anonymousClientID,
		Subject:         grant.Subject,
		Scope:           grant.Scope,
		Thumbprint:      binding.Thumbprint,
		SenderConstrain: storage.SenderConstrainDPoP,
		Claims:          claims,
		Issuer:          c.cfg.Issuer.String(),
		Audience:        c.cfg.Issuer.String(),
		Now:             c.deps.Clock.Now(),
		Lifetime:        c.cfg.Limits.AccessTokenLifetime,
		Random:          c.deps.Random,
	})
	if err != nil || len(accessToken) > c.cfg.Limits.MaxAccessTokenBytes() {
		server.WriteError(w, serverError)
		return
	}
	// Record the issuance in your audit trail here.
	server.TokenResult{
		AccessToken:          fapi.NewSecret(accessToken),
		TokenType:            "DPoP",
		ExpiresIn:            c.cfg.Limits.AccessTokenLifetime,
		Scope:                strings.Join(grant.Scope, " "),
		AuthorizationDetails: grant.AuthorizationDetails,
		NextDPoPNonce:        binding.NextDPoPNonce,
	}.WriteJSON(w)
}
```

What each `AccessTokenParams` field holds:

- **`ClientID`** is required: RFC 9068 §2.2 makes `client_id` a
  required claim, and `JWTAccessTokens` refuses an empty one. Nothing
  authenticated a client: use a fixed value of your own that no
  registered client has, so a resource server can't take the token for
  a registered client's.
- **`Subject`** is the token's `sub`, and there is no pairwise one to
  derive: leave `InternalSubject` empty. A resource server reads `sub`
  as both `InternalSubject` and `ClientSubject`, and the wallet can read
  it in a JWT access token.
- **`Thumbprint`** is the proof's, with `SenderConstrainDPoP`: the
  token is bound (`cnf.jkt`, in a JWT) to the key that proved
  possession.
- **`Issuer`**, **`Audience`** and **`Lifetime`** are your `Config`'s:
  its `Issuer`, the audience your resource servers check (the issuer,
  as for this server's tokens without resource indicators), and
  `Limits.AccessTokenLifetime`. A `resource` parameter
  (`req.Resources()`) isn't checked for you: refuse or check it before
  setting `Audiences`.
- **`Claims`** carries granted `authorization_details`
  (`extension.AuthorizationDetailsClaim`), the grant's ID under
  `server.GrantIDClaim`, and claims of your own, never one the server
  sets from a grant it recorded:
  - `grant_type`: a `resource.Verifier` refuses any value but
    `client_credentials`, and that one makes the token read as a
    client's own, with the `sub` as its client_id;
  - `code_grant_id`, which names an authorization the server recorded,
    and `pairwise_sector` and `client_sub`, which describe a pairwise
    subject;
  - `requested_userinfo_claims` and `requested_userinfo_claim_values`
    (`server.RequestedUserInfoClaimsKey`,
    `RequestedUserInfoClaimValuesKey`), which release identity claims at
    a UserInfo endpoint.

  `JWTAccessTokens` refuses a claim it sets itself (`iss`, `sub`,
  `aud`, `client_id`, `scope`, `exp`, `iat`, `jti`, `cnf`) or one that
  changes how a JWT is processed, such as `events`, but none of these;
  `OpaqueAccessTokens` refuses none.
- Discard the second result, the token's revocation-lookup key: end a
  token early through its grant ID.

## What moves to you

| `IssueAccessToken`, for an authenticated client | For an anonymous grant |
|---|---|
| Scope must be among the client's `AllowedScopes`, and never `openid` | No registration to check: grant what the offer was for, never `openid` |
| `AuthorizationDetails` are parsed with `Config.RAR`, in the client's registered types | Parse them with `Config.RAR` yourself (`ParseRequest` for details the wallet sent) |
| `Resources` are checked against the client's `AllowedResources`, `Config.Resources` and `ResourcePolicy`, and become the audience | Nothing is checked: refuse `resource`, or check it yourself |
| `GrantID` must be 1 to 128 characters from `A-Z`, `a-z`, `0-9`, `.`, `_`, `~` and `-`, with a `Dependencies.Revocation` other than `server.NoRevocation{}`; one already revoked is `invalid_grant` | Make a new random ID for each grant, in those characters, and never reuse one; `RevokeGrant` needs that `Dependencies.Revocation` too |
| `sub` is derived for the client's subject type and sector | Your subject, as is |
| Claims over `Limits.MaxAccessTokenClaimsBytes`, or a token over `MaxAccessTokenBytes()`, are `server_error` | Check both, as above: a resource server refuses a JWT over its `MaxTokenBytes` (16 KiB by default) |
| `AuditEventIssueAccessToken` is recorded, and under a fail-closed `AuditSink` a failed record revokes the token | Record the issuance yourself, before sending the token if your audit must fail closed |
| `IssueAccessTokenRequest.IssueRefreshToken` adds a refresh token, bound to the client's instance key | No refresh token: one needs an `AuthenticatedClient`, and `RefreshAccessToken` authenticates the client |

`client.PublicClient` refreshes with an authorization server that
issues refresh tokens to public clients; a FAPIgo server issues none
for an anonymous grant, so the wallet's access ends when the access
token expires.

`Server.Metadata` advertises the grant type but has no member for
`pre-authorized_grant_anonymous_access_supported`: add it to the
metadata you serve yourself.

## Ending the grant

With a grant ID in the token, `srv.RevokeGrant(ctx, grant.ID)` ends
it: a `resource.Verifier` checking the revocation store the server
writes to refuses the token with `invalid_token`. Without one, the
token lasts until it expires: keep `Limits.AccessTokenLifetime` short.

## The resource server

The Credential Issuer's credential endpoint verifies the token like any
other, with `resource.Verifier` (see [DPoP in Go](dpop.md)). For an
anonymous token, `SubjectKind` is `SubjectEndUser`, `ClientSubject`
and `InternalSubject` are its `sub`, `GrantID()` is its grant ID, and
`ClientID` is your fixed value: authorize by what the token grants,
never by `ClientID`.

## A token endpoint without a Server

A token endpoint no `server.Server` serves checks the proof with a
`server.TokenRequestDPoPVerifier` (`NewTokenRequestDPoPVerifier`) and
issues with an `AccessTokenIssuer` of its own, such as
`server.NewJWTAccessTokens`, as above. With no `RevokeGrant` there, a
token lasts until it expires; keep it within what your resource
servers accept (`resource.JWTAccessTokens.MaxTokenBytes`).

## Further reading

- The `server` package documentation: `AccessTokenIssuer`,
  `VerifyTokenRequestDPoP` and `GrantIDClaim`.
- The `client` package documentation: `PublicClient`.
- [Rich Authorization Requests in Go](rar.md), for the
  `authorization_details` a Credential Offer grants.

[OpenID4VCI 1.0]: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html

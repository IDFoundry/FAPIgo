package client

import (
	"context"
	"slices"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/storage"
)

// PreAuthorizedCodeGrantType is the grant_type of an OpenID4VCI 1.0
// pre-authorized code token request (§4.1.1, §6.1).
const PreAuthorizedCodeGrantType = "urn:ietf:params:oauth:grant-type:pre-authorized_code"

// PreAuthorizedCodeRequest is the input to
// Client.ExchangePreAuthorizedCode: what a Credential Offer's
// pre-authorized_code grant gives the wallet (OpenID4VCI 1.0 §4.1.1),
// and what the End-User entered for it.
type PreAuthorizedCodeRequest struct {
	// PreAuthorizedCode is the grant's pre-authorized_code. Required.
	PreAuthorizedCode fapi.Secret

	// HasTxCode records that the grant carried a tx_code object, even an
	// empty one: the token request then MUST carry the transaction code
	// the End-User entered (§6.1), TxCode, which must not be empty.
	// Without it, TxCode must be empty, so a code meant for one offer is
	// never sent with another.
	HasTxCode bool
	TxCode    fapi.Secret

	// Resource, when not empty, names the resource servers the access
	// token is for (RFC 8707 §2), each an absolute URI without a
	// fragment, as ClientCredentialsTokenRequest.Resource does: for
	// OpenID4VCI, the Credential Issuer that made the offer. The result's
	// Resource records them, for RefreshTokens.
	Resource []string
}

// ExchangePreAuthorizedCode redeems an OpenID4VCI 1.0 pre-authorized
// code (§6.1) at Config.Endpoints.Token, authenticating this client as
// for its other token requests — with a Wallet Attestation under
// storage.ClientAuthMethodAttestation, as HAIP 1.0 §4.4.1 requires —
// and, under SenderConstrainDPoP, presenting a DPoP proof the access
// token is bound to. With a Wallet Attestation the request also names
// Config.ClientID in client_id, as OpenID4VCI wallets do for this grant:
// an authorization server that doesn't redeem codes anonymously learns
// the client from it, and refuses one that isn't the attestation's
// subject (draft-ietf-oauth-attestation-based-client-auth-12 §7.1 rule
// 7). It retries once for a DPoP nonce challenge and, with a Wallet
// Attestation, once for an attestation Challenge, in either order, as
// every token request does. A wallet that redeems a code without
// authenticating any client has no client to configure here.
//
// The code and transaction code go to this client's authorization
// server: use a client configured for the one the Credential Issuer's
// metadata names for the offer (its authorization_servers), never one
// the offer alone suggests.
//
// The result is a TokenSet whose AuthorizationDetails carries what the
// server granted (the credential identifiers of §6.2, when it sends
// them), whose Resource is req.Resource, and which RefreshTokens
// refreshes and RevokeToken revokes like any other. No authentication
// request precedes this grant, so the server has no reason to issue an
// ID token: one it sends anyway is validated, with no nonce to expect,
// and refused when Config.OAuthOnly is set.
//
// A refused code or transaction code is a *Error whose ServerResponse
// carries the server's OAuth error code and HTTP status — invalid_grant
// for a wrong transaction code (§6.3) — so a wallet can ask the
// End-User again. Don't resend a code after a lost response: the server
// may have redeemed it.
func (c *Client) ExchangePreAuthorizedCode(ctx context.Context, req PreAuthorizedCodeRequest) (TokenSet, error) {
	if err := c.checkTrustChain(); err != nil {
		return TokenSet{}, err
	}
	params, reqErr := preAuthorizedCodeParameters(req)
	if reqErr != nil {
		return TokenSet{}, reqErr
	}
	if c.cfg.ClientAuthMethod == storage.ClientAuthMethodAttestation {
		params["client_id"] = c.cfg.ClientID.String()
	}
	assertionSigner, assertionKID, dpopSigner, err := c.resolveClientAuthAndDPoPSigners(ctx)
	if err != nil {
		return TokenSet{}, newError(ErrorInternal, "failed to resolve signing keys", err)
	}
	tokenURL := c.cfg.Endpoints.Token.URL()
	buildTokenForm := c.tokenFormBuilder(ctx, params, assertionSigner, assertionKID)
	form, headers, err := buildTokenForm()
	if err != nil {
		return TokenSet{}, newError(ErrorInternal, "failed to build client assertion", err)
	}
	body, tokenErr := c.sendTokenRequest(ctx, dpopSigner, &tokenURL, buildTokenForm, form, headers)
	if tokenErr != nil {
		return TokenSet{}, tokenErr
	}
	result, idErr := c.tokenSetFromResponse(ctx, body, "")
	if idErr != nil {
		return TokenSet{}, idErr
	}
	result.Resource = slices.Clone(req.Resource)
	return result, nil
}

// preAuthorizedCodeParameters is req's token request parameters, before
// client authentication, or the reason req can't be sent.
func preAuthorizedCodeParameters(req PreAuthorizedCodeRequest) (map[string]string, *Error) {
	code, txCode := req.PreAuthorizedCode.Reveal(), req.TxCode.Reveal()
	switch {
	case code == "":
		return nil, newError(ErrorInvalidRequest, "the pre-authorized code is required", nil)
	case req.HasTxCode && txCode == "":
		return nil, newError(ErrorInvalidRequest, "the offer asks for a transaction code, and none was given", nil)
	case !req.HasTxCode && txCode != "":
		return nil, newError(ErrorInvalidRequest, "a transaction code was given for an offer that asks for none", nil)
	}
	if err := checkResources(req.Resource); err != nil {
		return nil, err
	}
	params := map[string]string{
		"grant_type":          PreAuthorizedCodeGrantType,
		"pre-authorized_code": code,
	}
	if req.HasTxCode {
		params["tx_code"] = txCode
	}
	setResources(params, req.Resource)
	return params, nil
}

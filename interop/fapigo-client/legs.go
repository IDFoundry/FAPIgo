package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"

	"go.idfoundry.dev/fapigo/client"
)

// run is what every leg gets: the run's configuration, its own client
// registration, and the CIBA ping notifications the driver's endpoint
// received.
type run struct {
	cfg           runConfig
	leg           legConfig
	notifications <-chan client.BackchannelNotification
}

// codeDPoP is leg 1: authorization code + PAR + PKCE + private_key_jwt
// + DPoP-bound tokens; the ID token, UserInfo, and a refresh.
func codeDPoP(ctx context.Context, r run) error {
	return codeFlow(ctx, r, clientShape{profile: client.ProfileFAPISecurity}, "DPoP")
}

// codeMTLS is leg 2: authorization code + PAR + PKCE with
// mutual-TLS client authentication (self_signed_tls_client_auth, or
// tls_client_auth where the leg says so) and certificate-bound tokens,
// through the server's mtls_endpoint_aliases.
func codeMTLS(ctx context.Context, r run) error {
	return codeFlow(ctx, r, clientShape{profile: client.ProfileFAPISecurity, authMTLS: true, senderMTLS: true}, "Bearer")
}

// messageSigning is leg 3: a signed request object (JAR) pushed via
// PAR, a JARM response, private_key_jwt + DPoP.
func messageSigning(ctx context.Context, r run) error {
	return codeFlow(ctx, r, clientShape{profile: client.ProfileFAPISecurityWithMessageSigning}, "DPoP")
}

// authorize runs the authorization request for the leg's client up to
// the client's completion of the callback: PAR, the user at the server
// (refusing, when the user agent is one that refuses), and
// CompleteAuthorization.
func authorize(ctx context.Context, r run, shape clientShape, browser *userAgent) (*client.Client, client.CompletionResult, error) {
	cl, err := newClient(ctx, r.cfg, r.leg, shape)
	if err != nil {
		return nil, nil, err
	}
	session, err := cl.BeginAuthorization(ctx, client.BeginAuthorizationRequest{
		Scope: r.leg.Scope, Resource: r.leg.Resource, Prompt: r.leg.Prompt, AuthorizationDetails: r.leg.AuthorizationDetails,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("begin authorization: %w", err)
	}
	rawQuery, err := browser.authorize(session.URL().String(), r.leg.RedirectURI)
	if err != nil {
		return nil, nil, fmt.Errorf("user agent: %w", err)
	}
	callback := client.AuthorizationCallback{RawQuery: rawQuery, Session: session.Handle()}
	if err := refusedWithoutIss(ctx, cl, callback); err != nil {
		return nil, nil, err
	}
	completion, err := cl.CompleteAuthorization(ctx, callback)
	if err != nil {
		return nil, nil, fmt.Errorf("complete authorization: %w", err)
	}
	return cl, completion, nil
}

// refusedWithoutIss checks that cl requires the authorization
// response's iss (RFC 9207), which a FAPI 2.0 server sends and says it
// sends. The driver's own configuration tolerates a response without
// one, so only NewFromDiscovery, reading the server's metadata, can
// have made cl require it. The check hands cl the server's response
// with the iss taken out, as a response mixed in from another server
// would arrive, and wants it refused. cl refuses it before it consumes
// the session, so the response as the server sent it then completes.
//
// A JARM response has no iss parameter to take out: the client checks
// the issuer inside the signed response.
func refusedWithoutIss(ctx context.Context, cl *client.Client, callback client.AuthorizationCallback) error {
	params, err := url.ParseQuery(callback.RawQuery)
	if err != nil {
		return fmt.Errorf("authorization response: %w", err)
	}
	if params.Has("response") {
		return nil
	}
	if !params.Has("iss") {
		return errors.New("authorization response carries no iss (RFC 9207), which FAPI 2.0 requires of the server")
	}
	params.Del("iss")
	callback.RawQuery = params.Encode()
	_, err = cl.CompleteAuthorization(ctx, callback)
	var refused *client.Error
	if !errors.As(err, &refused) || refused.Code() != client.ErrorInvalidResponse {
		return fmt.Errorf("authorization response without iss: %v, want it refused as an invalid response: the client doesn't require iss, though the server says it sends it", err)
	}
	return nil
}

// signIn is authorize with the user consenting: the tokens of the
// code exchange, checked, with a refresh token among them.
func signIn(ctx context.Context, r run, shape clientShape, wantTokenType string) (*client.Client, client.TokenSet, error) {
	browser, err := newUserAgent(r.cfg)
	if err != nil {
		return nil, client.TokenSet{}, err
	}
	cl, completion, err := authorize(ctx, r, shape, browser)
	if err != nil {
		return nil, client.TokenSet{}, err
	}
	success, ok := completion.(client.CompletionSuccess)
	if !ok {
		return nil, client.TokenSet{}, fmt.Errorf("authorization was not granted: %+v", completion)
	}
	tokens := success.Tokens
	if err := checkTokens(r, tokens, wantTokenType); err != nil {
		return nil, client.TokenSet{}, err
	}
	if !tokens.HasRefreshToken {
		return nil, client.TokenSet{}, errors.New("token response carried no refresh token")
	}
	return cl, tokens, nil
}

func codeFlow(ctx context.Context, r run, shape clientShape, wantTokenType string) error {
	cl, tokens, err := signIn(ctx, r, shape, wantTokenType)
	if err != nil {
		return err
	}
	if err := checkUserInfo(ctx, r, cl, tokens); err != nil {
		return err
	}
	refreshed, err := cl.RefreshTokens(ctx, client.RefreshTokenRequest{Tokens: tokens})
	if err != nil {
		return fmt.Errorf("refresh: %w", err)
	}
	if refreshed.AccessToken.Reveal() == tokens.AccessToken.Reveal() {
		return errors.New("refresh returned the same access token")
	}
	if err := checkTokens(r, refreshed, wantTokenType); err != nil {
		return fmt.Errorf("refreshed tokens: %w", err)
	}
	if err := checkUserInfo(ctx, r, cl, refreshed); err != nil {
		return fmt.Errorf("refreshed tokens: %w", err)
	}
	return nil
}

// revocation is the token revocation leg (RFC 7009): the client signs
// in, revokes its refresh token at the server's revocation endpoint,
// which NewFromDiscovery took from the metadata, and then meets what a
// client whose token was revoked meets: the refresh is refused with
// invalid_grant, which RefreshTokens reports as the server's response.
//
// The client authenticates with private_key_jwt and holds DPoP-bound
// tokens, or, where the leg gives it a certificate and no signing key,
// authenticates with the certificate and holds certificate-bound ones.
func revocation(ctx context.Context, r run) error {
	shape, tokenType := clientShape{profile: client.ProfileFAPISecurity}, "DPoP"
	if r.leg.TLSClient != nil && r.leg.SigningKeyFile == "" {
		shape.authMTLS, shape.senderMTLS, tokenType = true, true, "Bearer"
	}
	cl, tokens, err := signIn(ctx, r, shape, tokenType)
	if err != nil {
		return err
	}
	if err := cl.RevokeToken(ctx, tokens); err != nil {
		return fmt.Errorf("revoke: %w", err)
	}
	_, err = cl.RefreshTokens(ctx, client.RefreshTokenRequest{Tokens: tokens})
	var refused *client.Error
	if !errors.As(err, &refused) {
		return fmt.Errorf("refresh with the revoked token: %v, want the server's refusal", err)
	}
	if response, ok := refused.ServerResponse(); !ok || response.Code != "invalid_grant" {
		return fmt.Errorf("refresh with the revoked token: %w, want the server's invalid_grant", err)
	}
	// A second revocation is answered like the first (RFC 7009 §2.2).
	if err := cl.RevokeToken(ctx, tokens); err != nil {
		return fmt.Errorf("revoke again: %w", err)
	}
	return nil
}

// consentDenied is the leg where the user denies consent in the
// authorization code flow: the server's error response reaches
// CompleteAuthorization, which reports it as a denial.
func consentDenied(ctx context.Context, r run) error {
	return denied(ctx, r, clientShape{profile: client.ProfileFAPISecurity})
}

// messageSigningDenied is consentDenied under Message Signing: the
// error arrives in a JARM response, which the client verifies first.
func messageSigningDenied(ctx context.Context, r run) error {
	return denied(ctx, r, clientShape{profile: client.ProfileFAPISecurityWithMessageSigning})
}

func denied(ctx context.Context, r run, shape clientShape) error {
	browser, err := newUserAgent(r.cfg)
	if err != nil {
		return err
	}
	browser.refuse()
	_, completion, err := authorize(ctx, r, shape, browser)
	if err != nil {
		return err
	}
	denial, ok := completion.(client.CompletionDenied)
	if !ok {
		return fmt.Errorf("the denied authorization completed as %T, want client.CompletionDenied", completion)
	}
	if denial.Code != accessDenied {
		return fmt.Errorf("denial code %q, want %s", denial.Code, accessDenied)
	}
	return nil
}

// accessDenied is the error code of a user's refusal (RFC 6749
// §4.1.2.1, CIBA Core §11).
const accessDenied = "access_denied"

// clientCredentials is leg 4: client_credentials + private_key_jwt +
// DPoP, with a resource indicator (RFC 8707) where the leg names one.
func clientCredentials(ctx context.Context, r run) error {
	cl, err := newClient(ctx, r.cfg, r.leg, clientShape{profile: client.ProfileFAPISecurity})
	if err != nil {
		return err
	}
	result, err := cl.RequestClientCredentialsToken(ctx, client.ClientCredentialsTokenRequest{Scope: r.leg.Scope, Resource: r.leg.Resource})
	if err != nil {
		return fmt.Errorf("client_credentials: %w", err)
	}
	if result.AccessToken.Reveal() == "" {
		return errors.New("no access token")
	}
	if result.TokenType != "DPoP" {
		return fmt.Errorf("token_type %q, want DPoP", result.TokenType)
	}
	if got := strings.Fields(result.Scope); !slices.Equal(got, r.leg.Scope) {
		return fmt.Errorf("granted scope %q, want %q", result.Scope, strings.Join(r.leg.Scope, " "))
	}
	return nil
}

func checkTokens(r run, tokens client.TokenSet, wantTokenType string) error {
	if tokens.AccessToken.Reveal() == "" {
		return errors.New("no access token")
	}
	if tokens.TokenType != wantTokenType {
		return fmt.Errorf("token_type %q, want %s", tokens.TokenType, wantTokenType)
	}
	if !tokens.HasIDToken {
		return errors.New("no ID token")
	}
	if tokens.Subject != r.cfg.Subject {
		return fmt.Errorf("ID token sub %q, want %q", tokens.Subject, r.cfg.Subject)
	}
	if want := r.leg.IDTokenSignedResponseAlg; want != "" {
		if got, err := jwsAlgorithm(tokens.IDToken.Reveal()); err != nil || got != want {
			return fmt.Errorf("ID token signed with %q (%v), want %s, the registered algorithm", got, err, want)
		}
	}
	return nil
}

// jwsAlgorithm is the "alg" of compact, a JWS the client has already
// verified.
func jwsAlgorithm(compact string) (string, error) {
	encoded, _, _ := strings.Cut(compact, ".")
	header, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	var h struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(header, &h); err != nil {
		return "", err
	}
	return h.Alg, nil
}

// checkUserInfo calls the UserInfo endpoint with tokens' access token,
// sender-constrained as the client is configured; FetchUserInfo checks
// the response's sub against the ID token's.
func checkUserInfo(ctx context.Context, r run, cl *client.Client, tokens client.TokenSet) error {
	info, err := cl.FetchUserInfo(ctx, tokens)
	if err != nil {
		return fmt.Errorf("userinfo: %w", err)
	}
	if info.Subject != r.cfg.Subject {
		return fmt.Errorf("userinfo sub %q, want %q", info.Subject, r.cfg.Subject)
	}
	return nil
}

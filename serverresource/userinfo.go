package serverresource

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"

	"go.idfoundry.dev/fapigo/internal/claimnames"
	"go.idfoundry.dev/fapigo/internal/claimvalues"
	"go.idfoundry.dev/fapigo/internal/resourceerr"
	"go.idfoundry.dev/fapigo/internal/strictjson"
	"go.idfoundry.dev/fapigo/resource"
	"go.idfoundry.dev/fapigo/server"
)

// UserInfoClaims builds a UserInfo response's claims (OIDC Core §5.3.2)
// for authz, the verified access token a UserInfo endpoint hosted with
// the server was called with:
//
//   - a token without the openid scope is refused, as a 403
//     insufficient_scope *resource.Error;
//   - the claims are the ones the client requested and the user approved
//     (server.RequestedUserInfoClaimsKey, carried in the token, since a
//     UserInfo call has no other link to its authorization), resolved by
//     source, which isn't asked at all when none were — never every
//     claim source knows;
//   - a claim source returns that wasn't requested is dropped, whatever
//     source does, and so is one whose value isn't one the request asked
//     for with "value" or "values" (OIDC Core §5.5.1, carried in the
//     token as server.RequestedUserInfoClaimValuesKey), and one a signed
//     UserInfo response may never
//     carry, which server.Server.SignUserInfoResponse would refuse
//     ("iss", "aud", "events", "code" and the like);
//   - "sub" is the sub the client was given for the user
//     (resource.AuthorizationContext.ClientSubject): its pairwise
//     subject for a client with pairwise subjects, while source is asked
//     about the user by the internal subject (InternalSubject). With
//     claims to resolve and no InternalSubject (a verifier with
//     resource.PairwiseClientSubjectsOnly, which doesn't map a pairwise
//     sub back), it's an error: source is never asked about "";
//   - a client credentials token (resource.SubjectClient) is refused as
//     a 403 insufficient_scope: it names no end user.
//
// A claim whose value repeats a member name with differing copies, or
// as a case variant, at any depth, or whose name differs only in case
// from another's, is an error: relying parties refuse such a response.
// A requested-claims entry the token carries malformed is an error, not
// an empty request. An error from source is returned wrapped. Sign the
// result with SignUserInfoResponse when the client registered for
// signed UserInfo, or write it as JSON.
//
// The response is yours to write, and it holds the user's claims: set
// Cache-Control: no-store on a successful one, whether JSON, signed or
// encrypted, so that no cache keeps them. Nothing here writes the
// response, so nothing sets the header for you.
func UserInfoClaims(ctx context.Context, authz resource.AuthorizationContext, source server.IdentityClaimsSource) (map[string]json.RawMessage, error) {
	if !slices.Contains(authz.Scopes, "openid") {
		return nil, resource.NewInsufficientScopeError(authz, "the access token wasn't granted the openid scope")
	}
	if authz.SubjectKind == resource.SubjectClient {
		return nil, resource.NewInsufficientScopeError(authz, "the access token wasn't issued for an end user")
	}
	names, values, err := requestedUserInfoClaims(authz)
	if err != nil {
		return nil, err
	}
	claims := map[string]json.RawMessage{}
	if len(names) > 0 {
		if authz.InternalSubject == "" {
			// Under resource.PairwiseClientSubjectsOnly a pairwise sub
			// isn't mapped back to the end user, so there is no one to
			// ask the source about.
			return nil, errors.New("serverresource: the access token's subject isn't mapped to an end user: a UserInfo endpoint can't use resource.PairwiseClientSubjectsOnly")
		}
		resolved, err := source.ResolveIdentityClaims(ctx, server.IdentityClaimsRequest{
			Subject: authz.InternalSubject, ClientID: authz.ClientID, Names: slices.Clone(names),
		})
		if err != nil {
			return nil, fmt.Errorf("serverresource: resolving UserInfo claims: %w", err)
		}
		for name, value := range resolved {
			if slices.Contains(names, name) && !claimnames.Reserved(claimnames.UserInfo, claimnames.Embedder, name) && values.Allows(name, value) {
				claims[name] = value
			}
		}
	}
	// A string always encodes.
	claims["sub"], _ = json.Marshal(clientSubjectOf(authz))
	// A relying party, this module's client included, refuses a UserInfo
	// response repeating a member with differing copies, or as a case
	// variant, at any depth, and readers keeping the first copy and the
	// last would take different claims from it.
	if name, err := strictjson.CheckConflictingObject(claims); err != nil {
		return nil, fmt.Errorf("serverresource: UserInfo claim %q from the claims source conflicts with another member of the same name: %w", name, err)
	}
	return claims, nil
}

// requestedUserInfoClaims reads the claim names authz's access token
// says were requested and approved for UserInfo
// (server.RequestedUserInfoClaimsKey), and the values requested of them
// (server.RequestedUserInfoClaimValuesKey).
func requestedUserInfoClaims(authz resource.AuthorizationContext) ([]string, claimvalues.Acceptable, error) {
	var names []string
	if raw, ok := authz.Claims[server.RequestedUserInfoClaimsKey]; ok {
		if err := json.Unmarshal(raw, &names); err != nil {
			return nil, nil, fmt.Errorf("serverresource: the access token's requested UserInfo claims are malformed: %w", err)
		}
	}
	var values claimvalues.Acceptable
	if raw, ok := authz.Claims[server.RequestedUserInfoClaimValuesKey]; ok {
		if err := json.Unmarshal(raw, &values); err != nil {
			return nil, nil, fmt.Errorf("serverresource: the access token's requested UserInfo claim values are malformed: %w", err)
		}
	}
	return names, values, nil
}

// clientSubjectOf is authz's ClientSubject, or, in an
// AuthorizationContext built by hand without one, its InternalSubject.
func clientSubjectOf(authz resource.AuthorizationContext) string {
	if authz.ClientSubject != "" {
		return authz.ClientSubject
	}
	return authz.InternalSubject
}

// SignUserInfoResponse signs claims (and encrypts them, if the client
// registered for that) with srv.SignUserInfoResponse for the client the
// access token behind authz was issued to — its aud, its encryption
// key — so the signed response can't be addressed to any other client.
// srv looks the client up, one registered automatically through OpenID
// Federation included.
//
// claims must carry the sub the client was given for the token's user
// as "sub" (OIDC Core §5.3.2; resource.AuthorizationContext.ClientSubject),
// as UserInfoClaims' result does; a "sub" for anyone else, or none, is
// refused, so the response can't vouch for another end user either. A
// client srv doesn't know is a 401 invalid_token *resource.Error: the
// token is for a client no longer registered. A store that couldn't
// answer (its error wraps storage.ErrStoreUnavailable, or the context
// was cancelled or timed out) is a 500 server_error *resource.Error
// instead. Either keeps the store's error as its cause. Any other
// failure to sign is srv's *server.Error.
//
// Write the result as application/jwt, with Cache-Control: no-store as
// for a JSON response (see UserInfoClaims).
func SignUserInfoResponse(ctx context.Context, srv *server.Server, authz resource.AuthorizationContext, claims map[string]json.RawMessage) (string, error) {
	var sub string
	if raw, ok := claims["sub"]; !ok || json.Unmarshal(raw, &sub) != nil || sub != clientSubjectOf(authz) || sub == "" {
		return "", errors.New("serverresource: the UserInfo claims' sub isn't the access token's subject")
	}
	signed, err := srv.SignUserInfoResponse(ctx, authz.ClientID, claims)
	if err == nil {
		return signed, nil
	}
	var refused *server.Error
	switch {
	case !errors.As(err, &refused):
		return "", err
	case refused.Code() == server.ErrorInvalidClient:
		return "", resourceerr.NewWithCause(string(resource.ErrorInvalidToken), http.StatusUnauthorized, "the access token's client is unknown", err)
	case resourceerr.StoreUnavailable(err):
		return "", resourceerr.NewWithCause(string(resource.ErrorServerError), http.StatusInternalServerError, refused.PublicDescription(), err)
	default:
		return "", err
	}
}

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	"go.idfoundry.dev/fapigo/client"
)

// richAuthorization is the Rich Authorization Requests leg (RFC 9396):
// the client pushes authorization_details beside its scope, as the JSON
// text of a form parameter, the user approves some of them, and the
// token response of the code exchange, and of a refresh, carries the
// ones granted, which the client hands on as the server gave them.
func richAuthorization(ctx context.Context, r run) error {
	return richAuthorizationFlow(ctx, r, clientShape{profile: client.ProfileFAPISecurity})
}

// richAuthorizationSigned is richAuthorization under Message Signing:
// the details are a JSON array claim of the signed request object.
func richAuthorizationSigned(ctx context.Context, r run) error {
	return richAuthorizationFlow(ctx, r, clientShape{profile: client.ProfileFAPISecurityWithMessageSigning})
}

func richAuthorizationFlow(ctx context.Context, r run, shape clientShape) error {
	if len(r.leg.AuthorizationDetails) == 0 || len(r.leg.GrantedAuthorizationDetails) == 0 {
		return errors.New("the leg's configuration gives no authorization_details and granted_authorization_details")
	}
	cl, tokens, err := signIn(ctx, r, shape, "DPoP")
	if err != nil {
		return err
	}
	if err := checkGrantedDetails(r.leg, tokens); err != nil {
		return err
	}
	refreshed, err := cl.RefreshTokens(ctx, client.RefreshTokenRequest{Tokens: tokens})
	if err != nil {
		return fmt.Errorf("refresh: %w", err)
	}
	if err := checkGrantedDetails(r.leg, refreshed); err != nil {
		return fmt.Errorf("refreshed tokens: %w", err)
	}
	return nil
}

// checkGrantedDetails compares the authorization_details of a token
// response (RFC 9396 §7) with the ones the leg's configuration says the
// server grants, as JSON values: the order of an object's members and
// the spacing are the server's to choose.
func checkGrantedDetails(leg legConfig, tokens client.TokenSet) error {
	var got, want any
	if err := json.Unmarshal(leg.GrantedAuthorizationDetails, &want); err != nil {
		return fmt.Errorf("granted_authorization_details: %w", err)
	}
	if len(tokens.AuthorizationDetails) == 0 {
		return errors.New("token response carried no authorization_details (RFC 9396 §7)")
	}
	if err := json.Unmarshal(tokens.AuthorizationDetails, &got); err != nil {
		return fmt.Errorf("token response authorization_details: %w", err)
	}
	if !reflect.DeepEqual(got, want) {
		wanted, _ := json.Marshal(want) // the value just decoded
		return fmt.Errorf("token response authorization_details %s, want %s", tokens.AuthorizationDetails, wanted)
	}
	return nil
}

package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"log/slog"

	"go.idfoundry.dev/fapigo/server"
)

// The server's one user. The sign-in form is filled in with both, since
// the suite's browser only presses a button.
const (
	username = "conformance-test-user"
	pin      = "0000"
)

// signedIn reports whether the form's username and PIN are the user's.
func signedIn(name, entered string) bool {
	return subtle.ConstantTimeCompare([]byte(name), []byte(username))&
		subtle.ConstantTimeCompare([]byte(entered), []byte(pin)) == 1
}

// identityClaims are the user's, every one claims_supported names. The
// values are fixed, updated_at included, so that the ID token one instance
// signs and the UserInfo response another gives agree.
var identityClaims = map[string]any{
	"name":               "Conformance Test User",
	"given_name":         "Conformance",
	"family_name":        "User",
	"email":              "conformance-test-user@example.com",
	"email_verified":     true,
	"preferred_username": username,
	"zoneinfo":           "Europe/London",
	"locale":             "en-GB",
	"updated_at":         1735689600,
}

// user implements server.IdentityClaimsSource.
type user struct{}

func (user) ResolveIdentityClaims(_ context.Context, request server.IdentityClaimsRequest) (map[string]json.RawMessage, error) {
	subject, names := request.Subject, request.Names
	if subject != username {
		return nil, nil
	}
	claims := map[string]json.RawMessage{}
	for _, name := range names {
		value, ok := identityClaims[name]
		if !ok {
			continue
		}
		encoded, err := json.Marshal(value)
		if err != nil {
			return nil, err
		}
		claims[name] = encoded
	}
	return claims, nil
}

// auditLog implements server.AuditSink: one log line an event, without the
// user it concerns.
type auditLog struct{ log *slog.Logger }

func (a auditLog) Record(ctx context.Context, e server.AuditEvent) error {
	a.log.InfoContext(ctx, "audit", "type", e.Type, "client", e.ClientID, "outcome", e.Outcome, "description", e.Description, "cause", e.Cause)
	return nil
}

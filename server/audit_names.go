package server

import (
	"encoding/json"
	"fmt"
	"slices"
)

// auditEventTypeNames holds each AuditEventType's name: its constant's,
// without AuditEvent, in snake case.
//
// G101 false positive: gosec reads the names with "token" in them as
// credentials.
var auditEventTypeNames = []string{ //nolint:gosec
	AuditEventPushAuthorizationRequest:          "push_authorization_request",
	AuditEventBeginAuthorization:                "begin_authorization",
	AuditEventCompleteAuthorization:             "complete_authorization",
	AuditEventExchangeAuthorizationCode:         "exchange_authorization_code",
	AuditEventRefreshAccessToken:                "refresh_access_token",
	AuditEventBeginBackchannelAuthentication:    "begin_backchannel_authentication",
	AuditEventCompleteBackchannelAuthentication: "complete_backchannel_authentication",
	AuditEventExchangeBackchannelAuthentication: "exchange_backchannel_authentication",
	AuditEventRequestClientCredentialsToken:     "request_client_credentials_token",
	AuditEventAuthenticateAttestedClient:        "authenticate_attested_client",
	AuditEventVerifyTokenRequestBinding:         "verify_token_request_binding",
	AuditEventIssueRefreshToken:                 "issue_refresh_token",
	AuditEventRevokeToken:                       "revoke_token",
	AuditEventIssueAccessToken:                  "issue_access_token",
	AuditEventVerifyTokenRequestDPoP:            "verify_token_request_dpop",
	AuditEventRevokeReusedAuthorizationCode:     "revoke_reused_authorization_code",
}

// auditOutcomeNames holds each AuditOutcome's name.
var auditOutcomeNames = []string{
	AuditOutcomeSuccess: "success",
	AuditOutcomeFailure: "failure",
}

// String returns t's name, such as "exchange_authorization_code": the
// constant's, without AuditEvent, in snake case. It returns "" if t isn't
// one of the constants. A name never changes, and never names another
// event.
func (t AuditEventType) String() string { return auditName(auditEventTypeNames, uint8(t)) }

// MarshalText implements encoding.TextMarshaler: t's name, so an event's
// type is readable in JSON and in log/slog's output.
func (t AuditEventType) MarshalText() ([]byte, error) { return []byte(t.String()), nil }

// UnmarshalText implements encoding.TextUnmarshaler, for a name String
// returns.
func (t *AuditEventType) UnmarshalText(text []byte) error {
	return parseAuditName(auditEventTypeNames, "AuditEventType", string(text), (*uint8)(t))
}

// UnmarshalJSON implements json.Unmarshaler: t's name, or its number,
// which an event encoded before v0.102.0 has.
func (t *AuditEventType) UnmarshalJSON(data []byte) error {
	return decodeAuditName(auditEventTypeNames, "AuditEventType", data, (*uint8)(t))
}

// String returns "success" or "failure", or "" if o is neither.
func (o AuditOutcome) String() string { return auditName(auditOutcomeNames, uint8(o)) }

// MarshalText implements encoding.TextMarshaler, as AuditEventType's does.
func (o AuditOutcome) MarshalText() ([]byte, error) { return []byte(o.String()), nil }

// UnmarshalText implements encoding.TextUnmarshaler, for a name String
// returns.
func (o *AuditOutcome) UnmarshalText(text []byte) error {
	return parseAuditName(auditOutcomeNames, "AuditOutcome", string(text), (*uint8)(o))
}

// UnmarshalJSON implements json.Unmarshaler, as AuditEventType's does.
func (o *AuditOutcome) UnmarshalJSON(data []byte) error {
	return decodeAuditName(auditOutcomeNames, "AuditOutcome", data, (*uint8)(o))
}

func auditName(names []string, value uint8) string {
	if int(value) >= len(names) {
		return ""
	}
	return names[value]
}

// parseAuditName sets value to what name names. "", which the zero value
// is written as, sets zero.
func parseAuditName(names []string, typ, name string, value *uint8) error {
	i := slices.Index(names, name)
	if i < 0 {
		return fmt.Errorf("server: %q isn't an %s", name, typ)
	}
	*value = uint8(i) // #nosec G115 -- names has a few entries
	return nil
}

// decodeAuditName sets value from data, a JSON string naming it or a JSON
// number that is it. null leaves it as it is, as encoding/json does.
func decodeAuditName(names []string, typ string, data []byte, value *uint8) error {
	var name *string
	if err := json.Unmarshal(data, &name); err == nil {
		if name == nil {
			return nil
		}
		return parseAuditName(names, typ, *name, value)
	}
	var number uint8
	if err := json.Unmarshal(data, &number); err != nil || int(number) >= len(names) {
		return fmt.Errorf("server: %s isn't an %s", data, typ)
	}
	*value = number
	return nil
}

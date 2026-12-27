package storage

import (
	"fmt"

	"go.idfoundry.dev/fapigo/internal/enumtext"
)

// String returns the canonical wire value for c — the same value a
// config-driven deployment would read from a client_auth_method (RFC
// 8705 §2.1's registered token_endpoint_auth_method values, plus this
// package's own tls_client_auth_san_* names for which certificate field
// ClientAuthMethodTLSClientAuth's four SAN siblings match, matching
// each constant's own doc comment) field — or "" if c is not one of
// this package's recognized values.
func (c ClientAuthMethod) String() string {
	switch c {
	case ClientAuthMethodPrivateKeyJWT:
		return "private_key_jwt"
	case ClientAuthMethodSelfSignedTLSClientAuth:
		return "self_signed_tls_client_auth"
	case ClientAuthMethodTLSClientAuth:
		return "tls_client_auth"
	case ClientAuthMethodTLSClientAuthSANDNS:
		return "tls_client_auth_san_dns"
	case ClientAuthMethodTLSClientAuthSANURI:
		return "tls_client_auth_san_uri"
	case ClientAuthMethodTLSClientAuthSANIP:
		return "tls_client_auth_san_ip"
	case ClientAuthMethodTLSClientAuthSANEmail:
		return "tls_client_auth_san_email"
	case ClientAuthMethodAttestation:
		// draft-ietf-oauth-attestation-based-client-auth-12 §15.6's own
		// IANA "OAuth Token Endpoint Authentication Methods" registration.
		return "attest_jwt_client_auth"
	default:
		return ""
	}
}

// IsValid reports whether c is one of this package's recognized
// ClientAuthMethod values — every declared constant, including the
// zero value ClientAuthMethodPrivateKeyJWT, which (unlike fapi's
// algorithm enums) is a real, meaningful default rather than a
// reserved invalid marker.
func (c ClientAuthMethod) IsValid() bool {
	switch c {
	case ClientAuthMethodPrivateKeyJWT, ClientAuthMethodSelfSignedTLSClientAuth, ClientAuthMethodTLSClientAuth,
		ClientAuthMethodTLSClientAuthSANDNS, ClientAuthMethodTLSClientAuthSANURI,
		ClientAuthMethodTLSClientAuthSANIP, ClientAuthMethodTLSClientAuthSANEmail,
		ClientAuthMethodAttestation:
		return true
	default:
		return false
	}
}

// ParseClientAuthMethod maps a wire value (see String) to its
// ClientAuthMethod. It rejects every string outside this package's own
// closed set, including "" — a caller whose own config format treats an
// absent field as the default (ClientAuthMethodPrivateKeyJWT) makes
// that policy decision itself before calling Parse, the same way an
// absent JOSE "alg" header is a caller decision, not
// ParseSignatureAlgorithm's.
func ParseClientAuthMethod(s string) (ClientAuthMethod, error) {
	switch s {
	case "private_key_jwt":
		return ClientAuthMethodPrivateKeyJWT, nil
	case "self_signed_tls_client_auth":
		return ClientAuthMethodSelfSignedTLSClientAuth, nil
	case "tls_client_auth":
		return ClientAuthMethodTLSClientAuth, nil
	case "tls_client_auth_san_dns":
		return ClientAuthMethodTLSClientAuthSANDNS, nil
	case "tls_client_auth_san_uri":
		return ClientAuthMethodTLSClientAuthSANURI, nil
	case "tls_client_auth_san_ip":
		return ClientAuthMethodTLSClientAuthSANIP, nil
	case "tls_client_auth_san_email":
		return ClientAuthMethodTLSClientAuthSANEmail, nil
	case "attest_jwt_client_auth":
		return ClientAuthMethodAttestation, nil
	default:
		return 0, fmt.Errorf("storage: unrecognized client auth method %q", s)
	}
}

// MarshalText implements encoding.TextMarshaler: c's name, as String
// gives it, so encoding/json and log/slog write c by name.
func (c ClientAuthMethod) MarshalText() ([]byte, error) { return []byte(c.String()), nil }

// UnmarshalText implements encoding.TextUnmarshaler: it reads a name as
// ParseClientAuthMethod does.
func (c *ClientAuthMethod) UnmarshalText(text []byte) error {
	return enumtext.Unmarshal(c, text, ParseClientAuthMethod)
}

// UnmarshalJSON implements json.Unmarshaler: it reads the name
// MarshalText writes, and the number releases before v0.103.0 wrote.
func (c *ClientAuthMethod) UnmarshalJSON(data []byte) error {
	return enumtext.UnmarshalJSON(c, data, "storage.ClientAuthMethod", ParseClientAuthMethod)
}

// String returns the canonical wire value for s ("dpop" or "mtls"), the
// same value a config-driven deployment would read from a
// sender_constrain field — or "" if s is not one of this package's
// recognized values.
func (s SenderConstrain) String() string {
	switch s {
	case SenderConstrainDPoP:
		return "dpop"
	case SenderConstrainMTLS:
		return "mtls"
	default:
		return ""
	}
}

// IsValid reports whether s is one of this package's recognized
// SenderConstrain values — both declared constants, including the zero
// value SenderConstrainDPoP, which is a real, meaningful default rather
// than a reserved invalid marker.
func (s SenderConstrain) IsValid() bool {
	switch s {
	case SenderConstrainDPoP, SenderConstrainMTLS:
		return true
	default:
		return false
	}
}

// ParseSenderConstrain maps a wire value (see String) to its
// SenderConstrain. It rejects every string outside this package's own
// closed set, including "" — see ParseClientAuthMethod's own doc
// comment for why an absent-field default is a caller decision, not
// Parse's.
func ParseSenderConstrain(s string) (SenderConstrain, error) {
	switch s {
	case "dpop":
		return SenderConstrainDPoP, nil
	case "mtls":
		return SenderConstrainMTLS, nil
	default:
		return 0, fmt.Errorf("storage: unrecognized sender constrain %q", s)
	}
}

// MarshalText implements encoding.TextMarshaler: s's name, as String
// gives it, so encoding/json and log/slog write s by name.
func (s SenderConstrain) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// UnmarshalText implements encoding.TextUnmarshaler: it reads a name as
// ParseSenderConstrain does.
func (s *SenderConstrain) UnmarshalText(text []byte) error {
	return enumtext.Unmarshal(s, text, ParseSenderConstrain)
}

// UnmarshalJSON implements json.Unmarshaler: it reads the name
// MarshalText writes, and the number releases before v0.103.0 wrote.
func (s *SenderConstrain) UnmarshalJSON(data []byte) error {
	return enumtext.UnmarshalJSON(s, data, "storage.SenderConstrain", ParseSenderConstrain)
}

// String returns the canonical wire value for m — CIBA Core 1.0's own
// backchannel_token_delivery_mode client metadata values ("poll" or
// "ping"; "push" is a third registered value this package does not
// implement, per BackchannelTokenDeliveryMode's own doc comment) — or
// "" if m is not one of this package's recognized values.
func (m BackchannelTokenDeliveryMode) String() string {
	switch m {
	case BackchannelTokenDeliveryModePoll:
		return "poll"
	case BackchannelTokenDeliveryModePing:
		return "ping"
	default:
		return ""
	}
}

// IsValid reports whether m is one of this package's recognized
// BackchannelTokenDeliveryMode values — both declared constants,
// including the zero value BackchannelTokenDeliveryModePoll, which is a
// real, meaningful default rather than a reserved invalid marker.
func (m BackchannelTokenDeliveryMode) IsValid() bool {
	switch m {
	case BackchannelTokenDeliveryModePoll, BackchannelTokenDeliveryModePing:
		return true
	default:
		return false
	}
}

// ParseBackchannelTokenDeliveryMode maps a wire value (see String) to
// its BackchannelTokenDeliveryMode. It rejects every string outside
// this package's own closed set, including "" and "push" — see
// ParseClientAuthMethod's own doc comment for why an absent-field
// default is a caller decision, not Parse's; "push" is rejected because
// this package doesn't implement it, not because it's an unrecognized
// CIBA value.
func ParseBackchannelTokenDeliveryMode(s string) (BackchannelTokenDeliveryMode, error) {
	switch s {
	case "poll":
		return BackchannelTokenDeliveryModePoll, nil
	case "ping":
		return BackchannelTokenDeliveryModePing, nil
	default:
		return 0, fmt.Errorf("storage: unrecognized backchannel token delivery mode %q", s)
	}
}

// MarshalText implements encoding.TextMarshaler: m's name, as String
// gives it, so encoding/json and log/slog write m by name.
func (m BackchannelTokenDeliveryMode) MarshalText() ([]byte, error) { return []byte(m.String()), nil }

// UnmarshalText implements encoding.TextUnmarshaler: it reads a name as
// ParseBackchannelTokenDeliveryMode does.
func (m *BackchannelTokenDeliveryMode) UnmarshalText(text []byte) error {
	return enumtext.Unmarshal(m, text, ParseBackchannelTokenDeliveryMode)
}

// UnmarshalJSON implements json.Unmarshaler: it reads the name
// MarshalText writes, and the number releases before v0.103.0 wrote.
func (m *BackchannelTokenDeliveryMode) UnmarshalJSON(data []byte) error {
	return enumtext.UnmarshalJSON(m, data, "storage.BackchannelTokenDeliveryMode", ParseBackchannelTokenDeliveryMode)
}

// String returns the canonical wire value for t — OpenID Connect Dynamic
// Client Registration's application_type, "web" or "native" — or "" if t
// is not one of this package's recognized values.
func (t ApplicationType) String() string {
	switch t {
	case ApplicationTypeWeb:
		return "web"
	case ApplicationTypeNative:
		return "native"
	default:
		return ""
	}
}

// IsValid reports whether t is one of this package's recognized
// ApplicationType values, including the zero value ApplicationTypeWeb.
func (t ApplicationType) IsValid() bool {
	return t == ApplicationTypeWeb || t == ApplicationTypeNative
}

// ParseApplicationType maps a wire value (see String) to its
// ApplicationType. It rejects every other string, including "": OpenID
// Connect's own default when the field is absent is "web", but that is
// the caller's decision, as for ParseClientAuthMethod.
func ParseApplicationType(s string) (ApplicationType, error) {
	switch s {
	case "web":
		return ApplicationTypeWeb, nil
	case "native":
		return ApplicationTypeNative, nil
	default:
		return 0, fmt.Errorf("storage: unrecognized application type %q", s)
	}
}

// MarshalText implements encoding.TextMarshaler: t's name, as String
// gives it, so encoding/json and log/slog write t by name.
func (t ApplicationType) MarshalText() ([]byte, error) { return []byte(t.String()), nil }

// UnmarshalText implements encoding.TextUnmarshaler: it reads a name as
// ParseApplicationType does.
func (t *ApplicationType) UnmarshalText(text []byte) error {
	return enumtext.Unmarshal(t, text, ParseApplicationType)
}

// UnmarshalJSON implements json.Unmarshaler: it reads the name
// MarshalText writes, and the number releases before v0.103.0 wrote.
func (t *ApplicationType) UnmarshalJSON(data []byte) error {
	return enumtext.UnmarshalJSON(t, data, "storage.ApplicationType", ParseApplicationType)
}

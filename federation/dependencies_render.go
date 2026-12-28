package federation

import (
	"errors"
	"fmt"
	"log/slog"

	"go.idfoundry.dev/fapigo/internal/redact"
	"go.idfoundry.dev/fapigo/keys"
)

// The issuers' *IssueDependencies hold the key manager that signs the
// issuer's statements, which may hold the private key itself. So each
// prints a shadow of itself in which Keys is only [REDACTED], under
// every fmt verb and flag and in log/slog (see package redact), and
// refuses encoding/json, encoding/xml and every other encoder that
// takes an encoding.TextMarshaler: see
// ErrIssueDependenciesSerialization.

// ErrIssueDependenciesSerialization is returned by the MarshalText and
// MarshalJSON methods of HistoricalKeysIssueDependencies,
// ResolveIssueDependencies, SelfIssueDependencies,
// SubordinateIssueDependencies and TrustMarkIssueDependencies, so their
// Keys, which may hold the private key itself, is never serialized
// (into a JSON response, a config dump, a log line) by an encoder that
// doesn't know what it holds. Publish the entity's public keys as its
// JWKS instead.
var ErrIssueDependenciesSerialization = errors.New("federation: issuer dependencies cannot be marshaled, since their Keys may hold the private key")

// issueDependenciesShadow is what every issuer's dependencies print.
type issueDependenciesShadow struct {
	Keys  redact.Hidden
	Clock Clock
}

// keysMask is [REDACTED] for a key manager, and empty for none.
func keysMask(manager keys.KeyManager) redact.Hidden {
	if manager == nil {
		return ""
	}
	return redact.Redacted
}

func formatDependencies(f fmt.State, verb rune, manager keys.KeyManager, clock Clock, typeName string) {
	sh := issueDependenciesShadow{Keys: keysMask(manager), Clock: clock}
	redact.Format(f, verb, sh, "federation.issueDependenciesShadow", typeName)
}

func dependenciesLogValue(manager keys.KeyManager, clock Clock) slog.Value {
	return slog.GroupValue(slog.String("Keys", string(keysMask(manager))), slog.Any("Clock", clock))
}

// Format implements fmt.Formatter: d prints its fields, with only
// [REDACTED] for Keys, under every verb and flag.
func (d HistoricalKeysIssueDependencies) Format(f fmt.State, verb rune) {
	formatDependencies(f, verb, d.Keys, d.Clock, "federation.HistoricalKeysIssueDependencies")
}

// LogValue implements slog.LogValuer: d's fields, with only
// [REDACTED] for Keys.
func (d HistoricalKeysIssueDependencies) LogValue() slog.Value {
	return dependenciesLogValue(d.Keys, d.Clock)
}

// MarshalText implements encoding.TextMarshaler by refusing: see
// ErrIssueDependenciesSerialization.
func (HistoricalKeysIssueDependencies) MarshalText() ([]byte, error) {
	return nil, ErrIssueDependenciesSerialization
}

// MarshalJSON implements json.Marshaler by refusing: see
// ErrIssueDependenciesSerialization.
func (HistoricalKeysIssueDependencies) MarshalJSON() ([]byte, error) {
	return nil, ErrIssueDependenciesSerialization
}

// Format implements fmt.Formatter: d prints its fields, with only
// [REDACTED] for Keys, under every verb and flag.
func (d ResolveIssueDependencies) Format(f fmt.State, verb rune) {
	formatDependencies(f, verb, d.Keys, d.Clock, "federation.ResolveIssueDependencies")
}

// LogValue implements slog.LogValuer: d's fields, with only
// [REDACTED] for Keys.
func (d ResolveIssueDependencies) LogValue() slog.Value {
	return dependenciesLogValue(d.Keys, d.Clock)
}

// MarshalText implements encoding.TextMarshaler by refusing: see
// ErrIssueDependenciesSerialization.
func (ResolveIssueDependencies) MarshalText() ([]byte, error) {
	return nil, ErrIssueDependenciesSerialization
}

// MarshalJSON implements json.Marshaler by refusing: see
// ErrIssueDependenciesSerialization.
func (ResolveIssueDependencies) MarshalJSON() ([]byte, error) {
	return nil, ErrIssueDependenciesSerialization
}

// Format implements fmt.Formatter: d prints its fields, with only
// [REDACTED] for Keys, under every verb and flag.
func (d SelfIssueDependencies) Format(f fmt.State, verb rune) {
	formatDependencies(f, verb, d.Keys, d.Clock, "federation.SelfIssueDependencies")
}

// LogValue implements slog.LogValuer: d's fields, with only
// [REDACTED] for Keys.
func (d SelfIssueDependencies) LogValue() slog.Value {
	return dependenciesLogValue(d.Keys, d.Clock)
}

// MarshalText implements encoding.TextMarshaler by refusing: see
// ErrIssueDependenciesSerialization.
func (SelfIssueDependencies) MarshalText() ([]byte, error) {
	return nil, ErrIssueDependenciesSerialization
}

// MarshalJSON implements json.Marshaler by refusing: see
// ErrIssueDependenciesSerialization.
func (SelfIssueDependencies) MarshalJSON() ([]byte, error) {
	return nil, ErrIssueDependenciesSerialization
}

// Format implements fmt.Formatter: d prints its fields, with only
// [REDACTED] for Keys, under every verb and flag.
func (d SubordinateIssueDependencies) Format(f fmt.State, verb rune) {
	formatDependencies(f, verb, d.Keys, d.Clock, "federation.SubordinateIssueDependencies")
}

// LogValue implements slog.LogValuer: d's fields, with only
// [REDACTED] for Keys.
func (d SubordinateIssueDependencies) LogValue() slog.Value {
	return dependenciesLogValue(d.Keys, d.Clock)
}

// MarshalText implements encoding.TextMarshaler by refusing: see
// ErrIssueDependenciesSerialization.
func (SubordinateIssueDependencies) MarshalText() ([]byte, error) {
	return nil, ErrIssueDependenciesSerialization
}

// MarshalJSON implements json.Marshaler by refusing: see
// ErrIssueDependenciesSerialization.
func (SubordinateIssueDependencies) MarshalJSON() ([]byte, error) {
	return nil, ErrIssueDependenciesSerialization
}

// Format implements fmt.Formatter: d prints its fields, with only
// [REDACTED] for Keys, under every verb and flag.
func (d TrustMarkIssueDependencies) Format(f fmt.State, verb rune) {
	formatDependencies(f, verb, d.Keys, d.Clock, "federation.TrustMarkIssueDependencies")
}

// LogValue implements slog.LogValuer: d's fields, with only
// [REDACTED] for Keys.
func (d TrustMarkIssueDependencies) LogValue() slog.Value {
	return dependenciesLogValue(d.Keys, d.Clock)
}

// MarshalText implements encoding.TextMarshaler by refusing: see
// ErrIssueDependenciesSerialization.
func (TrustMarkIssueDependencies) MarshalText() ([]byte, error) {
	return nil, ErrIssueDependenciesSerialization
}

// MarshalJSON implements json.Marshaler by refusing: see
// ErrIssueDependenciesSerialization.
func (TrustMarkIssueDependencies) MarshalJSON() ([]byte, error) {
	return nil, ErrIssueDependenciesSerialization
}

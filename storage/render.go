package storage

import (
	"fmt"
	"log/slog"

	"go.idfoundry.dev/fapigo/internal/redact"
)

// A CIBA auth_req_id is what a client redeems the user's approval with,
// so it is kept out of logs like the other credentials the server issues.
// NewBackchannelAuthentication and DecidedBackchannelAuthentication carry
// it as a string, for a store to write, so they print without it.

type newBackchannelAuthenticationShadow NewBackchannelAuthentication

func (r NewBackchannelAuthentication) shadow() newBackchannelAuthenticationShadow {
	r.AuthReqID = string(redact.MaskString(r.AuthReqID))
	return newBackchannelAuthenticationShadow(r)
}

// Format implements fmt.Formatter: r prints its AuthReqID as [REDACTED],
// under every verb and flag. A store reads the field itself.
func (r NewBackchannelAuthentication) Format(f fmt.State, verb rune) {
	redact.Format(f, verb, r.shadow(), "storage.newBackchannelAuthenticationShadow", "storage.NewBackchannelAuthentication")
}

// String is r's %v rendering, without its AuthReqID.
func (r NewBackchannelAuthentication) String() string { return fmt.Sprint(r.shadow()) }

// LogValue implements slog.LogValuer: r as Format prints it.
func (r NewBackchannelAuthentication) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprintf("%+v", r.shadow()))
}

type decidedBackchannelAuthenticationShadow DecidedBackchannelAuthentication

func (d DecidedBackchannelAuthentication) shadow() decidedBackchannelAuthenticationShadow {
	d.AuthReqID = string(redact.MaskString(d.AuthReqID))
	return decidedBackchannelAuthenticationShadow(d)
}

// Format implements fmt.Formatter: d prints its AuthReqID as [REDACTED],
// under every verb and flag. The server reads the field itself.
func (d DecidedBackchannelAuthentication) Format(f fmt.State, verb rune) {
	redact.Format(f, verb, d.shadow(), "storage.decidedBackchannelAuthenticationShadow", "storage.DecidedBackchannelAuthentication")
}

// String is d's %v rendering, without its AuthReqID.
func (d DecidedBackchannelAuthentication) String() string { return fmt.Sprint(d.shadow()) }

// LogValue implements slog.LogValuer: d as Format prints it.
func (d DecidedBackchannelAuthentication) LogValue() slog.Value {
	return slog.StringValue(fmt.Sprintf("%+v", d.shadow()))
}

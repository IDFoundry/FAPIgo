// Package fapi holds value types shared across the client, server and
// resource packages because their semantics are identical regardless of
// role: identifiers, algorithm enums and other data with a single, stable
// meaning on the wire. This includes Secret (a self-redacting wrapper for
// any token, code or credential value — fmt under every verb, log/slog,
// String and GoString all redact, MarshalText fails, and the value sits
// in no string field fmt's reflection could print; Reveal is the only
// way out, and Equal, not ==, compares two) and URL (constructed only
// via ParseIssuerURL, ParseEndpointURL or ParseRedirectURL, never a bare
// string, enforcing HTTPS but for an explicitly enabled loopback
// exception or a native app's private-use redirect scheme, no fragment,
// no embedded credentials and a normalized host).
//
// It must never hold workflow types, configuration, or anything whose
// meaning differs between an authorization request a client is about to
// send and one a server has already validated. Those stay in their
// respective role packages — see ARCHITECTURE.md, "Shared value types
// only where semantics match".
package fapi

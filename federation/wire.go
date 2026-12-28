package federation

// The wire_*.go files are this package's wire-level primitives: one JWT
// at a time, with no fetching, no Trust Chain and no trust decision.
//
// They build, sign, parse and verify an Entity Statement (an Entity
// Configuration when iss equals sub, a Subordinate Statement
// otherwise), a Trust Mark and a Trust Mark Delegation (OpenID
// Federation 1.0 §7), a Trust Mark Status Response (§8.4.2), a Resolve
// Response (§8.3.2) and a Federation Historical Keys response (§8.7.2).
// Each kind has the same four parts: createX signs one from its
// parameters, parseX reads one without verifying its signature and
// refuses another kind's typ, the parsed value's Verify checks the
// signature and the claims against a policy naming what the caller
// expects, and the claims it returns are safe to act on. They also
// merge, validate and apply the metadata policy operators of §6.1 to
// one metadata object (mergePolicy, validateMetadataPolicy,
// applyPolicy).
//
// Walking a multi-hop Trust Chain, fetching its statements, merging
// policy across its links and honouring constraints are the Resolver's.
// Signing for an entity with its key manager is the issuers'. Both are
// built on these files, and nothing in them is exported: the content of
// these JWTs that the package's API takes and returns is declared in
// types.go.
//
// Signing and verifying are not split by role, as they are for the
// JWTs of this module's other protocols: an authorization server (as
// an OpenID Provider) and a client (as a Relying Party) both self-issue
// an Entity Configuration and both verify a peer's statements while
// resolving a Trust Chain.

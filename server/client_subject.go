package server

import (
	"context"
	"errors"
	"fmt"
	"strings"

	fapi "go.idfoundry.dev/fapigo"
	"go.idfoundry.dev/fapigo/pairwise"
	"go.idfoundry.dev/fapigo/storage"
)

// ClientSubject returns the sub that subject has at the client clientID:
// subject's own ID for a client whose end users get public subjects, or
// its pairwise subject for that client's sector (OpenID Connect Core
// §8), exactly as the client's ID tokens carry it.
//
// subject is a user the application knows, who needn't have
// authenticated: use it to compare one with a sub a client
// sent: a pairwise client's login_hint, the RequiredSubject of an
// interaction when the server can't map a pairwise sub back to a user
// (a one-way deriver, no resolver), or the sub of an ID token VerifyIDTokenHint
// returned. Errors are *Error: an unknown client, a zero subject, or a
// pairwise subject that couldn't be derived, as for a subject beginning
// with Config.Subjects' non-empty Prefix at a pairwise client.
func (s *Server) ClientSubject(ctx context.Context, clientID fapi.ClientID, subject SubjectID) (string, error) {
	if subject.value == "" {
		return "", newError(ErrorServerError, 500, "subject is zero (use NewSubjectID)", nil)
	}
	client, err := s.deps.Clients.ResolveClient(ctx, clientID)
	if err != nil {
		return "", newError(ErrorInvalidClient, 401, "client is not registered", err)
	}
	sub, _, subErr := s.clientSubjectFor(ctx, client, subject.value)
	if subErr != nil {
		return "", subErr
	}
	return sub, nil
}

// ResolveClientSubject maps sub, a sub the client clientID was given
// (sent back as a login_hint, say), to its end user's internal subject:
// sub itself for a client whose end users get public subjects; for a
// pairwise client, through Dependencies.PairwiseSubjects when it
// implements pairwise.Lookup, or otherwise
// Dependencies.PairwiseSubjectResolver. It only says whose sub it is, never that the user
// is authenticated now.
//
// It returns an error wrapping ErrNoPairwiseSubjectLookup for a pairwise
// client when nothing can map a pairwise sub back; check a user the
// application knows with ClientSubject instead. Other errors are *Error:
// an unknown client (invalid_client), a sub this server never gave the
// client (invalid_request), or a mapping that couldn't be read
// (server_error).
func (s *Server) ResolveClientSubject(ctx context.Context, clientID fapi.ClientID, sub string) (string, error) {
	client, err := s.deps.Clients.ResolveClient(ctx, clientID)
	if err != nil {
		return "", newError(ErrorInvalidClient, 401, "client is not registered", err)
	}
	if sub == "" {
		return "", newError(ErrorInvalidRequest, 400, "sub is empty", nil)
	}
	return s.internalSubjectFor(ctx, client, sub)
}

// ResolveIDTokenHint is VerifyIDTokenHint followed by
// ResolveClientSubject: the internal subject of the end user hint, an ID
// token this server issued to clientID, is about. As with
// VerifyIDTokenHint, its expiry isn't checked, so the result only says
// who the token was about, never that the user is authenticated now. For
// RP-Initiated Logout with no session to match against, say. Errors are
// VerifyIDTokenHint's and ResolveClientSubject's.
func (s *Server) ResolveIDTokenHint(ctx context.Context, hint string, clientID fapi.ClientID) (string, error) {
	sub, err := s.VerifyIDTokenHint(ctx, hint, clientID)
	if err != nil {
		return "", err
	}
	return s.ResolveClientSubject(ctx, clientID, sub)
}

// subjectAtClient is clientSubjectFor for the client clientID. The
// client is resolved even when the server's configuration has no
// pairwise default or deriver: a client registered for pairwise subjects
// must then fail closed, not get the internal subject.
func (s *Server) subjectAtClient(ctx context.Context, clientID fapi.ClientID, internal string) (string, string, *Error) {
	client, err := s.deps.Clients.ResolveClient(ctx, clientID)
	if err != nil {
		return "", "", newError(ErrorServerError, 500, "failed to resolve the client for its subject type", err)
	}
	return s.clientSubjectFor(ctx, client, internal)
}

// subjectTypeFor returns the subject type client's end users get: its
// registered one, or Config.Subjects' Default. Under
// SubjectTypesPairwiseOnly a client registered as public is refused, so
// no client can opt out.
func (s *Server) subjectTypeFor(client storage.RegisteredClient) (fapi.SubjectType, *Error) {
	subjects := effectiveSubjects(s.cfg)
	subjectType := client.SubjectType()
	if subjectType == 0 {
		subjectType = subjects.Default
	}
	if subjects.Enforcement == SubjectTypesPairwiseOnly && subjectType != fapi.SubjectTypePairwise {
		return 0, newError(ErrorServerError, 500, "the client is registered for public subjects, but this server issues only pairwise subjects", nil)
	}
	return subjectType, nil
}

// clientSubjectFor returns the sub the end user internal has at client,
// and the sector it was derived for: internal itself and "" for a public
// client, otherwise Config.Subjects' Prefix followed by what
// Dependencies.PairwiseSubjects derives for the client's sector, and
// that sector. It fails closed: a pairwise client never falls back to
// the internal subject. An internal subject beginning with a non-empty
// Prefix gets no pairwise sub, so no grant at a pairwise client holds an
// internal subject that reads as a pairwise sub (see
// SignUserInfoResponse). A grant made before keeps its sub: a grant's
// sub is never derived again.
func (s *Server) clientSubjectFor(ctx context.Context, client storage.RegisteredClient, internal string) (string, string, *Error) {
	subjectType, typeErr := s.subjectTypeFor(client)
	if typeErr != nil {
		return "", "", typeErr
	}
	if subjectType != fapi.SubjectTypePairwise {
		return internal, "", nil
	}
	if s.deps.PairwiseSubjects == nil {
		return "", "", newError(ErrorServerError, 500, "the client is registered for pairwise subjects, but Dependencies.PairwiseSubjects is nil", nil)
	}
	if prefix := effectiveSubjects(s.cfg).Prefix.String(); prefix != "" && strings.HasPrefix(internal, prefix) {
		return "", "", newError(ErrorServerError, 500, "the end user's internal subject begins with Config.Subjects.Prefix, so it would read as a pairwise sub: internal subjects must not begin with the prefix", nil)
	}
	sector := client.Sector()
	in, err := pairwise.NewInput(s.cfg.Issuer.String(), sector, internal)
	if err != nil {
		return "", "", newError(ErrorServerError, 500, "the client's pairwise subject can't be derived (does it have a sector?)", err)
	}
	ctx, cancel := context.WithTimeout(ctx, keyCheckTimeout)
	defer cancel()
	body, err := s.deps.PairwiseSubjects.DerivePairwiseSubject(ctx, in)
	if err == nil {
		err = pairwise.CheckBody(body)
	}
	if errors.Is(err, pairwise.ErrSubjectTooLong) {
		return "", "", newError(ErrorServerError, 500, fmt.Sprintf("the end user's internal subject is longer than the reversible pairwise deriver's %d-byte limit (pairwise.MaxReversibleSubjectLength)", pairwise.MaxReversibleSubjectLength), err)
	}
	if err != nil {
		return "", "", newError(ErrorServerError, 500, "failed to derive the client's pairwise subject", err)
	}
	sub := effectiveSubjects(s.cfg).Prefix.String() + body
	if _, err := NewSubjectID(sub); err != nil {
		return "", "", newError(ErrorServerError, 500, "the derived pairwise subject isn't a usable sub", err)
	}
	return sub, sector, nil
}

// checkClientSubjectIssuable refuses, before any user interaction (at
// PAR and at the backchannel authentication endpoint), a client this
// server couldn't give a sub at completion: one registered as public at a
// server that issues only pairwise subs, or one that gets pairwise subs
// with no sector to derive them for (a native client, one permitted
// CIBA or attestation, or one with redirect URIs on several hosts, that
// inherits a pairwise default without setting Sector). Otherwise its
// user would log in and consent, only for completion to fail.
func (s *Server) checkClientSubjectIssuable(client storage.RegisteredClient) *Error {
	subjectType, typeErr := s.subjectTypeFor(client)
	if typeErr != nil {
		return typeErr
	}
	switch {
	case subjectType != fapi.SubjectTypePairwise:
		return nil
	case s.deps.PairwiseSubjects == nil:
		return newError(ErrorServerError, 500, "the client is registered for pairwise subjects, but Dependencies.PairwiseSubjects is nil", nil)
	case client.Sector() == "":
		return newError(ErrorServerError, 500, "the client gets pairwise subjects but has no sector to derive them for (set its Sector)", nil)
	}
	return nil
}

// ErrNoPairwiseSubjectLookup reports that this server can't map a
// client's pairwise sub back to its end user: Dependencies.PairwiseSubjects
// is one-way (doesn't implement pairwise.Lookup, as pairwise.NewHMAC's
// doesn't), and no Dependencies.PairwiseSubjectResolver is set.
// ResolveClientSubject and ResolveIDTokenHint return it for a pairwise
// client then; check a user the application knows with ClientSubject
// instead.
var ErrNoPairwiseSubjectLookup = errors.New("pairwise subjects are derived one way (Dependencies.PairwiseSubjects doesn't implement pairwise.Lookup) and no Dependencies.PairwiseSubjectResolver is set, so a pairwise sub can't be mapped back to its end user")

// internalSubjectFor maps sub, as the client client sees it, back to the
// end user's internal subject: sub itself for a public client; for a
// pairwise client, through Dependencies.PairwiseSubjects when it
// implements pairwise.Lookup, or otherwise through
// Dependencies.PairwiseSubjectResolver. It returns ErrNoPairwiseSubjectLookup, unwrapped, when
// the server can't map pairwise subs back, and otherwise an
// invalid_request *Error for a sub that names no end user of this server
// at this client, or a server_error *Error when the mapping couldn't be
// read.
func (s *Server) internalSubjectFor(ctx context.Context, client storage.RegisteredClient, sub string) (string, error) {
	subjectType, typeErr := s.subjectTypeFor(client)
	if typeErr != nil {
		return "", typeErr
	}
	if subjectType != fapi.SubjectTypePairwise {
		return sub, nil
	}
	subjects := effectiveSubjects(s.cfg)
	lookup, canLookUp := s.deps.PairwiseSubjects.(pairwise.Lookup)
	resolver := s.deps.PairwiseSubjectResolver
	if !canLookUp && resolver == nil {
		return "", ErrNoPairwiseSubjectLookup
	}
	body, hasPrefix := strings.CutPrefix(sub, subjects.Prefix.String())
	if !hasPrefix || pairwise.CheckBody(body) != nil {
		return "", newError(ErrorInvalidRequest, 400, "the sub isn't a pairwise subject this server issued to the client", nil)
	}
	ctx, cancel := context.WithTimeout(ctx, keyCheckTimeout)
	defer cancel()
	var internal string
	var err error
	if canLookUp {
		internal, err = lookup.LookupInternalSubject(ctx, s.cfg.Issuer.String(), client.Sector(), body)
	} else {
		internal, err = resolver.ResolveSubject(ctx, s.cfg.Issuer.String(), client.Sector(), sub)
	}
	switch {
	case errors.Is(err, pairwise.ErrSubjectNotFound):
		return "", newError(ErrorInvalidRequest, 400, "the sub isn't a pairwise subject this server issued to the client", err)
	case err != nil:
		return "", newError(ErrorServerError, 500, "failed to look up the client's pairwise subject", err)
	}
	return internal, nil
}

// distinctClientSubject returns clientSub for grantRecord.ClientSubject:
// "" when it is the internal subject itself (a public client), so the
// grants of public clients are stored as before.
func distinctClientSubject(clientSub, internal string) string {
	if clientSub == internal {
		return ""
	}
	return clientSub
}

// requiredInternalSubject maps required, the end user a pairwise client's
// request named (see requiredSubject), back to the internal subject the
// application knows, for requestRecord.RequiredInternalSubject. It
// returns "" when there is nothing to map (no required subject, or a
// public client, whose view is the internal subject), and unmappable
// when the client is pairwise but the server can't map its subs back
// (a one-way deriver, no resolver): then the application gets the client's view, which
// it can compare with ClientSubject. A pairwise sub this server never
// issued to the client is invalid_request.
func (s *Server) requiredInternalSubject(ctx context.Context, client storage.RegisteredClient, required string) (internal string, unmappable bool, mapErr *Error) {
	if required == "" {
		return "", false, nil
	}
	mapped, err := s.internalSubjectFor(ctx, client, required)
	var serverErr *Error
	switch {
	case errors.Is(err, ErrNoPairwiseSubjectLookup):
		return "", true, nil
	case errors.As(err, &serverErr):
		return "", false, serverErr
	case err != nil:
		return "", false, newError(ErrorServerError, 500, "failed to map the required subject", err)
	}
	return distinctClientSubject(mapped, required), false, nil
}

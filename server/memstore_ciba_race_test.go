package server_test

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"testing"
	"time"

	"go.idfoundry.dev/fapigo/internal/clientassertion"
	"go.idfoundry.dev/fapigo/server"
)

// A CIBA request's decisions racing each other, its client's polls and
// a bulk denial, and its end user's inbox cap under concurrent
// requests, through Server's API on memstore's stores (see
// memstore_race_test.go).

// cibaBeginRequest is the client's CIBA request for "openid accounts",
// naming user-1, made ahead of time so a goroutine can send it; for a
// ping client, with a client_notification_token of its own.
func (r *memRace) cibaBeginRequest() server.BeginBackchannelAuthenticationRequest {
	r.t.Helper()
	params := standardBackchannelParams(r.t)
	if r.ping {
		params["client_notification_token"] = jsonRaw(r.t, rand.Text())
	}
	return server.BeginBackchannelAuthenticationRequest{
		HTTP: server.FormRequest{Parameters: backchannelFormParams(r.h.clientAssertion(r.t), r.h.backchannelRequestObject(r.t, params))},
	}
}

// beginCIBA sends a CIBA request, which must be accepted.
func (r *memRace) beginCIBA() server.BackchannelInteractionRequired {
	r.t.Helper()
	action, err := r.h.server.BeginBackchannelAuthentication(context.Background(), r.cibaBeginRequest())
	if err != nil {
		r.t.Fatalf("BeginBackchannelAuthentication: %v", err)
	}
	return requireFiled(r.t, action, "a CIBA request")
}

// pollRequest is the client's token request for authReqID, made ahead of
// time.
func (r *memRace) pollRequest(authReqID string) server.BackchannelTokenExchangeRequest {
	r.t.Helper()
	return server.BackchannelTokenExchangeRequest{
		HTTP: server.FormRequest{Parameters: []server.FormParameter{
			formParam("client_assertion", r.h.clientAssertion(r.t)),
			formParam("client_assertion_type", clientassertion.AssertionType),
			formParam("grant_type", server.CIBAGrantType),
			formParam("auth_req_id", authReqID),
		}},
		DPoPProofs: []string{createDPoPProof(r.t, r.dpopKey, r.h.now)},
	}
}

// poll sends req.
func (r *memRace) poll(req server.BackchannelTokenExchangeRequest) error {
	_, err := r.h.server.ExchangeBackchannelAuthentication(context.Background(), req)
	return err
}

// cibaApproval is user-1's approval of "openid accounts", authenticated
// now by r's clock.
func (r *memRace) cibaApproval() server.InteractionResult {
	r.t.Helper()
	subject, authn := r.authenticated()
	return server.Authorize(subject, authn, server.GrantedAuthorization{Scope: []string{"openid", "accounts"}})
}

// decide completes request with result.
func (r *memRace) decide(request server.BackchannelInteractionRequired, result server.InteractionResult) error {
	return r.h.server.CompleteBackchannelAuthentication(context.Background(), server.CompleteBackchannelAuthenticationRequest{Handle: request.Handle, Result: result})
}

// denyAll denies every request awaiting user-1, returning how many.
func (r *memRace) denyAll(ctx context.Context) (int, error) {
	return r.h.server.DenyBackchannelInteractions(ctx, mustSubjectID(r.t, "user-1"), "the account is closed")
}

// wantPinged fails r's test unless r's client was pinged once more than
// before (its notification count before the race), for request.
func (r *memRace) wantPinged(before int, request server.BackchannelInteractionRequired) {
	r.t.Helper()
	if !r.ping {
		return
	}
	if got := r.notifier.callCount() - before; got != 1 {
		r.t.Errorf("one decided request pinged its client %d times, want 1", got)
		return
	}
	if got := r.notifier.lastCall().AuthReqID; got != request.AuthReqID.String() {
		r.t.Errorf("the ping named auth_req_id %q, want the request's %q", got, request.AuthReqID)
	}
}

// wantInboxEmpty fails r's test unless user-1's inbox lists nothing.
func (r *memRace) wantInboxEmpty(what string) {
	r.t.Helper()
	if left := inboxOf(r.t, r.h, "user-1"); len(left) != 0 {
		r.t.Errorf("%s: user-1's inbox lists %d requests, want none", what, len(left))
	}
}

// The end user's approval and denial of one CIBA request racing each
// other and its client's polls, on memstore, for a poll client and a
// ping client: exactly one decision is recorded, the other refused with
// invalid_request; a ping client is pinged exactly once; the request
// yields tokens exactly once if it was approved, and never if it was
// denied, across the racing polls and one made once the poll interval
// has passed, each of which is otherwise authorization_pending,
// slow_down, access_denied or, once the request is spent, invalid_grant;
// and the request leaves the inbox.
func TestCIBADecisionsRacingPollsOnMemstore(t *testing.T) {
	for _, ping := range []bool{false, true} {
		t.Run(fmt.Sprintf("ping %v", ping), func(t *testing.T) {
			r := newMemRace(t, memRaceConfig{ping: ping})
			approved := 0
			for range memRaceIterations {
				approved += oneIf(r.raceCIBADecisions())
			}
			t.Logf("%d races, %d approvals won", memRaceIterations, approved)
		})
	}
}

// raceCIBADecisions runs one race of an approval, a denial and
// memRaceCallers polls of a new CIBA request, then a poll once the
// interval has passed, checks what they returned, and reports whether
// the approval won.
func (r *memRace) raceCIBADecisions() bool {
	r.t.Helper()
	request := r.beginCIBA()
	approval := r.cibaApproval()
	polls := make([]server.BackchannelTokenExchangeRequest, memRaceCallers)
	for i := range polls {
		polls[i] = r.pollRequest(request.AuthReqID.String())
	}
	pinged := r.notifier.callCount()
	var approveErr, denyErr error
	pollErrs := make([]error, memRaceCallers)
	concurrently(memRaceCallers+2, func(i int) error {
		switch i {
		case memRaceCallers:
			approveErr = r.decide(request, approval)
		case memRaceCallers + 1:
			denyErr = r.decide(request, server.Deny("the user declined"))
		default:
			pollErrs[i] = r.poll(polls[i])
		}
		return nil
	})
	r.advance(r.h.cfg.Limits.BackchannelAuthenticationPollInterval + time.Second)
	pollErrs = append(pollErrs, r.poll(r.pollRequest(request.AuthReqID.String())))

	approved := approveErr == nil
	if approved == (denyErr == nil) {
		r.t.Fatalf("racing decisions: approve = %v, deny = %v, want exactly one recorded", approveErr, denyErr)
	}
	if loser := errors.Join(approveErr, denyErr); raceErrorCode(loser) != server.ErrorInvalidRequest {
		r.t.Errorf("the losing decision = %v, want invalid_request", loser)
	}
	r.checkPolls(pollErrs, approved)
	r.wantPinged(pinged, request)
	r.wantInboxEmpty("after racing decisions")
	return approved
}

// checkPolls checks a request's polls: tokens exactly once if approved,
// never if denied, and no access_denied if approved.
func (r *memRace) checkPolls(errs []error, approved bool) {
	r.t.Helper()
	tokens, denials := 0, 0
	for _, err := range errs {
		switch raceErrorCode(err) {
		case "":
			if err != nil {
				r.t.Errorf("a poll = %v, want a server error", err)
			}
			tokens += oneIf(err == nil)
		case server.ErrorAccessDenied:
			denials++
		case server.ErrorAuthorizationPending, server.ErrorSlowDown, server.ErrorInvalidGrant:
		default:
			r.t.Errorf("a poll = %v, want tokens, authorization_pending, slow_down, access_denied or invalid_grant", err)
		}
	}
	if want := oneIf(approved); tokens != want {
		r.t.Errorf("the request (approved %v) yielded tokens %d times, want %d; polls %v", approved, tokens, want, errs)
	}
	if approved && denials != 0 {
		r.t.Errorf("an approved request's polls were access_denied %d times; polls %v", denials, errs)
	}
}

// The end user's approval of a CIBA request racing a bulk denial of
// their pending requests (DenyBackchannelInteractions), on memstore,
// for a ping client: exactly one decision is recorded, the approval
// refused with invalid_request or the request passed over by the
// denial, which counts only what it denied and fails for nothing; the
// client is pinged exactly once; its poll gets tokens or access_denied
// as the winner decided; and the request leaves the inbox.
func TestCIBAApprovalRacingBulkDenialOnMemstore(t *testing.T) {
	r := newMemRace(t, memRaceConfig{ping: true})
	approved := 0
	for range memRaceIterations {
		request := r.beginCIBA()
		approval, poll := r.cibaApproval(), r.pollRequest(request.AuthReqID.String())
		pinged := r.notifier.callCount()
		var approveErr, denyErr error
		var denied int
		concurrently(2, func(i int) error {
			if i == 0 {
				approveErr = r.decide(request, approval)
			} else {
				denied, denyErr = r.denyAll(context.Background())
			}
			return nil
		})
		switch {
		case denyErr != nil:
			t.Fatalf("a bulk denial racing an approval: %v", denyErr)
		case (approveErr == nil) == (denied == 1) || denied > 1:
			t.Fatalf("an approval (%v) racing a bulk denial (%d denied): want exactly one decision", approveErr, denied)
		case approveErr != nil && raceErrorCode(approveErr) != server.ErrorInvalidRequest:
			t.Errorf("the approval losing to a bulk denial = %v, want invalid_request", approveErr)
		}
		r.checkPolls([]error{r.poll(poll)}, approveErr == nil)
		r.wantPinged(pinged, request)
		r.wantInboxEmpty("after an approval racing a bulk denial")
		approved += oneIf(approveErr == nil)
	}
	t.Logf("%d races, %d approvals won", memRaceIterations, approved)
}

// A bulk denial that has listed a CIBA request, with the end user's
// approval of it recorded before the denial is, on memstore, for a ping
// client: the approval wins, and the denial passes the request over,
// counting nothing and failing for nothing; the client is pinged
// exactly once, by the approval; its poll gets tokens, once; and the
// request leaves the inbox.
func TestBulkDenialListingARequestTheUserThenApproves(t *testing.T) {
	r := newMemRace(t, memRaceConfig{ping: true})
	request := r.beginCIBA()
	approval, poll := r.cibaApproval(), r.pollRequest(request.AuthReqID.String())
	pinged := r.notifier.callCount()
	var approveErr error
	ctx, hook := withRaceHook(context.Background(), beforeDenialRecorded, func() { approveErr = r.decide(request, approval) })
	denied, err := r.denyAll(ctx)
	if !hook.fired.Load() {
		t.Fatalf("the bulk denial (%d, %v) never recorded a denial", denied, err)
	}
	if approveErr != nil {
		t.Fatalf("the approval recorded after the bulk denial listed the request: %v", approveErr)
	}
	if denied != 0 || err != nil {
		t.Errorf("the bulk denial = %d, %v, want 0, nil: the request it listed was approved before it could deny it", denied, err)
	}
	r.wantPinged(pinged, request)
	r.checkPolls([]error{r.poll(poll)}, true)
	r.wantInboxEmpty("after the approval")
}

// pendingCap is the cap on user-1's pending CIBA requests
// TestBackchannelInboxCapUnderConcurrentRequests sets.
const pendingCap = 3

// Concurrent CIBA requests for one end user, on memstore, more than
// their inbox's cap on pending requests: no more are accepted than the
// cap, though requests filed at the same moment may be refused together
// (checkPendingBackchannelRequests); every other is refused with
// access_denied (403) and leaves the inbox, which lists exactly those
// accepted. Requests sent one at a time afterwards fill it to the cap
// and no further, and a bulk denial empties it.
func TestBackchannelInboxCapUnderConcurrentRequests(t *testing.T) {
	r := newMemRace(t, memRaceConfig{pendingCap: pendingCap})
	admittedAtOnce := 0
	for range memRaceIterations {
		requests := make([]server.BeginBackchannelAuthenticationRequest, 2*memRaceCallers)
		for i := range requests {
			requests[i] = r.cibaBeginRequest()
		}
		actions := make([]server.BackchannelAuthenticationAction, len(requests))
		errs := concurrently(len(requests), func(i int) error {
			var err error
			actions[i], err = r.h.server.BeginBackchannelAuthentication(context.Background(), requests[i])
			return err
		})
		admitted := r.countAdmitted(actions, errs)
		if admitted > pendingCap {
			t.Fatalf("%d concurrent requests for one user admitted %d, over the cap of %d", len(requests), admitted, pendingCap)
		}
		if listed := len(inboxOf(t, r.h, "user-1")); listed != admitted {
			t.Fatalf("user-1's inbox lists %d requests after %d were admitted", listed, admitted)
		}
		for range pendingCap - admitted {
			r.beginCIBA()
		}
		action, err := r.h.server.BeginBackchannelAuthentication(context.Background(), r.cibaBeginRequest())
		if err != nil {
			t.Fatalf("BeginBackchannelAuthentication: %v", err)
		}
		requireOverCap(t, action, "a request past the cap")
		if denied, err := r.denyAll(context.Background()); denied != pendingCap || err != nil {
			t.Fatalf("DenyBackchannelInteractions = %d, %v, want %d, nil", denied, err, pendingCap)
		}
		r.wantInboxEmpty("after the bulk denial")
		admittedAtOnce += admitted
	}
	t.Logf("%d races of %d requests: %d admitted", memRaceIterations, 2*memRaceCallers, admittedAtOnce)
}

// countAdmitted counts the requests actions accepted, failing r's test
// for any outcome other than an acceptance or access_denied (403).
func (r *memRace) countAdmitted(actions []server.BackchannelAuthenticationAction, errs []error) int {
	r.t.Helper()
	admitted := 0
	for i, action := range actions {
		switch a := action.(type) {
		case server.BackchannelInteractionRequired:
			admitted++
		case server.BackchannelAuthenticationLocalError:
			if a.Error.Code() != server.ErrorAccessDenied || a.Error.HTTPStatus() != 403 {
				r.t.Errorf("a concurrent request refused with %s %d, want access_denied 403", a.Error.Code(), a.Error.HTTPStatus())
			}
		default:
			r.t.Errorf("a concurrent request = %T, %v", action, errs[i])
		}
	}
	return admitted
}

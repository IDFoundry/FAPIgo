package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"go.idfoundry.dev/fapigo/client"
)

const (
	// cibaBindingMessage is shown on both devices (CIBA Core §7.1).
	cibaBindingMessage = "fapigo-interop"

	// maxCIBAPolls bounds polling after approval.
	maxCIBAPolls = 5

	// pingTimeout bounds the wait for the server's ping after the
	// user's decision.
	pingTimeout = 20 * time.Second
)

// cibaPoll is leg 5: a signed CIBA request, private_key_jwt,
// certificate-bound tokens; polling meets authorization_pending before
// the approval hook approves the request.
func cibaPoll(ctx context.Context, r run) error {
	cl, session, err := beginCIBA(ctx, r, false)
	if err != nil {
		return err
	}
	result, err := cl.PollBackchannelAuthentication(ctx, session)
	if err != nil {
		return fmt.Errorf("poll before approval: %w", err)
	}
	pending, ok := result.(client.BackchannelAuthenticationPending)
	if !ok {
		return fmt.Errorf("poll before approval returned %T, want authorization_pending", result)
	}
	session = pending.Session
	if err := approveCIBA(r, session); err != nil {
		return err
	}
	return redeemCIBA(ctx, r, cl, session)
}

// cibaPing is leg 6: as leg 5 in ping mode. The driver serves the
// client_notification_endpoint; after approval it checks the ping's
// bearer token against the session and then redeems the auth_req_id.
func cibaPing(ctx context.Context, r run) error {
	cl, session, err := beginCIBA(ctx, r, true)
	if err != nil {
		return err
	}
	if session.NotificationToken() == "" {
		return errors.New("ping session has no client_notification_token")
	}
	if err := approveCIBA(r, session); err != nil {
		return err
	}
	if err := awaitPing(ctx, r, session); err != nil {
		return err
	}
	return redeemCIBA(ctx, r, cl, session)
}

func beginCIBA(ctx context.Context, r run, ping bool) (*client.Client, client.BackchannelAuthenticationSession, error) {
	cl, err := newClient(ctx, r.cfg, r.leg, clientShape{profile: client.ProfileFAPISecurity, senderMTLS: true, ciba: true, cibaPing: ping})
	if err != nil {
		return nil, client.BackchannelAuthenticationSession{}, err
	}
	session, err := cl.BeginBackchannelAuthentication(ctx, client.BeginBackchannelAuthenticationRequest{
		Scope:          r.leg.Scope,
		LoginHint:      r.cfg.CIBALoginHint,
		BindingMessage: cibaBindingMessage,
	})
	if err != nil {
		return nil, client.BackchannelAuthenticationSession{}, fmt.Errorf("begin backchannel authentication: %w", err)
	}
	return cl, session, nil
}

// approveCIBA approves the request through the server's test hook, in
// place of the user's authentication device.
func approveCIBA(r run, session client.BackchannelAuthenticationSession) error {
	return decideCIBA(r, session, "approve", r.cfg.CIBAApprovalURL)
}

// denyCIBA is approveCIBA with the user refusing.
func denyCIBA(r run, session client.BackchannelAuthenticationSession) error {
	if r.cfg.CIBADenialURL == "" {
		return errors.New("the run configures no ciba_denial_url")
	}
	return decideCIBA(r, session, "deny", r.cfg.CIBADenialURL)
}

func decideCIBA(r run, session client.BackchannelAuthenticationSession, decision, hook string) error {
	agent, err := newUserAgent(r.cfg)
	if err != nil {
		return err
	}
	if err := agent.post(hook, url.Values{"auth_req_id": {session.AuthReqID()}}); err != nil {
		return fmt.Errorf("%s: %w", decision, err)
	}
	return nil
}

// cibaPollDenied is the leg where the user denies a CIBA request on
// their device: the poll that follows reports the denial.
func cibaPollDenied(ctx context.Context, r run) error {
	cl, session, err := beginCIBA(ctx, r, false)
	if err != nil {
		return err
	}
	if err := denyCIBA(r, session); err != nil {
		return err
	}
	return pollDenied(ctx, cl, session)
}

// cibaPingDenied is cibaPollDenied in ping mode: the server pings the
// client about a denial as it does about an approval (CIBA Core §10.2),
// and the token request the ping prompts reports the denial.
func cibaPingDenied(ctx context.Context, r run) error {
	cl, session, err := beginCIBA(ctx, r, true)
	if err != nil {
		return err
	}
	if err := denyCIBA(r, session); err != nil {
		return err
	}
	if err := awaitPing(ctx, r, session); err != nil {
		return err
	}
	return pollDenied(ctx, cl, session)
}

// pollDenied polls a request the user denied, at the session's
// interval, and checks the client reports the denial.
func pollDenied(ctx context.Context, cl *client.Client, session client.BackchannelAuthenticationSession) error {
	select {
	case <-time.After(session.Interval()):
	case <-ctx.Done():
		return ctx.Err()
	}
	result, err := cl.PollBackchannelAuthentication(ctx, session)
	if err != nil {
		return fmt.Errorf("poll after the denial: %w", err)
	}
	denial, ok := result.(client.BackchannelAuthenticationDenied)
	if !ok {
		return fmt.Errorf("the denied request polled as %T, want client.BackchannelAuthenticationDenied", result)
	}
	if denial.Code != accessDenied {
		return fmt.Errorf("denial code %q, want %s", denial.Code, accessDenied)
	}
	return nil
}

// awaitPing waits for the server's ping about session's request and
// checks its auth_req_id and bearer token against the session.
func awaitPing(ctx context.Context, r run, session client.BackchannelAuthenticationSession) error {
	select {
	case n := <-r.notifications:
		if n.AuthReqID() != session.AuthReqID() {
			return fmt.Errorf("ping for auth_req_id %q, want %q", n.AuthReqID(), session.AuthReqID())
		}
		if !n.Authenticates(session) {
			return errors.New("ping's bearer token is not the session's client_notification_token")
		}
		return nil
	case <-time.After(pingTimeout):
		return fmt.Errorf("no ping within %s of the decision", pingTimeout)
	case <-ctx.Done():
		return ctx.Err()
	}
}

// redeemCIBA polls, at the session's interval, until the approved
// request's tokens are issued, then checks them and calls UserInfo.
func redeemCIBA(ctx context.Context, r run, cl *client.Client, session client.BackchannelAuthenticationSession) error {
	for range maxCIBAPolls {
		select {
		case <-time.After(session.Interval()):
		case <-ctx.Done():
			return ctx.Err()
		}
		result, err := cl.PollBackchannelAuthentication(ctx, session)
		if err != nil {
			return fmt.Errorf("poll: %w", err)
		}
		switch res := result.(type) {
		case client.BackchannelAuthenticationPending:
			session = res.Session
		case client.BackchannelAuthenticationApproved:
			if err := checkTokens(r, res.Tokens, "Bearer"); err != nil {
				return err
			}
			return checkUserInfo(ctx, r, cl, res.Tokens)
		default:
			return fmt.Errorf("approved request polled as %T", result)
		}
	}
	return fmt.Errorf("still pending after %d polls", maxCIBAPolls)
}

// notificationHandler is the CIBA ping leg's
// client_notification_endpoint: it parses each ping and hands it to the
// leg, which authenticates it against its session.
func notificationHandler(notifications chan<- client.BackchannelNotification) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		n, err := client.ParseBackchannelNotification(req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		select {
		case notifications <- n:
		default:
		}
		w.WriteHeader(http.StatusNoContent)
	})
}

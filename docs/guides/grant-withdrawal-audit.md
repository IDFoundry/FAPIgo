# Auditing grant withdrawals

The OAuth revocation endpoint sends an event to `Dependencies.Audit`.
For the three grant-withdrawal methods, the application authorizes the
command and writes its outcome to its own audit log. This applies even
when the server has a `FailClosedAuditSink`. Only the application knows
which user, administrator or service requested the withdrawal.

Record one event per authorized attempt. Take the actor from the
authenticated session or service identity, and identify the target
separately. Give each attempt a stable ID so the audit store can accept
a retry of the same record. Send identifiers to a restricted, durable
destination. Use a safe outcome code in the record and keep token
values, credentials and raw store errors out of it.

| Operation | Target | What to record |
| --- | --- | --- |
| `RevokeGrant` | Application grant reference | Record success when the call returns nil. The method can mark an unknown grant ID revoked. An error can also follow a durable state change. |
| `RevokeListedGrant` | Authorized subject and listed grant reference | Distinguish success, `errors.Is(err, server.ErrGrantNotListed)`, and an incomplete withdrawal. Retain the selected ID for a retry. An absent entry does not establish prior ownership. |
| `RevokeSubjectGrants` | Authorized subject | Record the returned count on every outcome. A positive count with an error is partial success. A zero count with an error leaves the outcome incomplete. |

## Account closure example

The handler has authenticated `actorID` and authorized it to close
`subject`'s account. It supplies a unique `attemptID` and an audit
writer that acknowledges durable delivery. This record covers the
grant-withdrawal step of account closure.

```go
type withdrawalRecord struct {
	AttemptID, Operation, ActorID, SubjectID, Outcome string
	Revoked int
}

func withdrawForClosure(ctx context.Context, srv *server.Server, actorID, attemptID string,
	subject server.SubjectID, record func(context.Context, withdrawalRecord) error,
) (event withdrawalRecord, withdrawalErr, auditErr error) {
	count, withdrawalErr := srv.RevokeSubjectGrants(ctx, subject)
	event = withdrawalRecord{
		AttemptID: attemptID, Operation: "RevokeSubjectGrants",
		ActorID: actorID, SubjectID: subject.String(), Revoked: count,
		Outcome: "complete",
	}
	switch {
	case withdrawalErr != nil && count > 0:
		event.Outcome = "partial"
	case withdrawalErr != nil:
		event.Outcome = "incomplete"
	}

	// Finish recording an outcome even if the original request was cancelled.
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return event, withdrawalErr, record(auditCtx, event)
}
```

For example, if `admin-7` closes `user-42`'s account and two grants
finish before a store error is returned, the record carries actor
`admin-7`, subject `user-42`, outcome `partial` and count `2`.
Cleanup of previously revoked grants does not increase the count. A
successful call with zero newly withdrawn grants is `complete`.

Check both errors before acknowledging the operation. On an audit
delivery failure, retain the returned event in the application's durable
workflow and retry delivery with the same attempt ID. Completed
revocations stay effective. If the withdrawal itself needs another
attempt, record that attempt separately so its count and outcome remain
attributable.

For crash recovery, persist the attempt ID, actor and target before
starting the withdrawal. Reconcile any attempt that has no recorded
outcome after a restart. A second withdrawal's count cannot recover
the first attempt's count.

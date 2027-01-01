# 6. Check authority again at commit time

**Status:** accepted

**Problem.** An MCP server checks a token when a call begins. The call may
change data seconds later. If the user revokes in between, the change still
happens, although the user was told that access has ended.

**Options.**

1. Introspect at the start only.
2. Introspect again before each write.
3. Lock at the start of a write, so that revocation waits for it.
4. Check a local fence as the last step of the transaction.

**Decision.** Option 4. The authorization server pushes a signed event to the
MCP server, which records it. Each write checks for it just before its commit,
under a shared advisory lock that recording an event takes exclusively. So for
each pair, one is first: either the write sees the revocation and rolls back, or
it commits before the confirmation is sent.

Option 2 leaves a gap between the answer and the commit. Option 3 lets slow work
finish, and makes the user wait for it.

**If the event is lost.** A call may act on one authorization decision for ten
seconds at most, counted from before the question was asked. PostgreSQL's
`transaction_timeout` ends the transaction then, so this holds even if the MCP
server's process stalls. That needs PostgreSQL 17.

**Delivery.** The event is queued in the transaction that revokes, sent at once,
and retried with backoff. The first attempt sends only what was just
revoked, to all MCP servers at the same time, so one that does not answer cannot
delay the others. The user's page says
"confirmed" only after the MCP server replied, and otherwise gives the time by
which running calls end.

**Revoking all agents** ends all of a user's grants in one transaction. It takes
turns with approvals by the same user: one that came first is revoked too, and one
that comes later counts as a new decision and is shown on the page.

**Not standard.** The event uses the format of RFC 8417 and the push style of RFC
8935. Its type and subject come from an individual draft
(draft-nandakumar-oauth-delegation-revocation-01). The meaning of the 202 reply
and the `revokebound_lineage` introspection member are our own.

**Not new either.** Checking authority at commit time is known; see for example
arXiv 2607.10487. This project's part is a small, tested implementation joined to
OAuth and MCP.

**Cost.** Two extra statements per write, and two connections reserved for
revocations, because the writes they stop can hold all the others. The MCP server
must keep its changes in one PostgreSQL transaction. Tools with outside effects are not covered.

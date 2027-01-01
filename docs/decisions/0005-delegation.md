# 5. Delegation in two exchanges, with grant lineage

**Status:** accepted

**Options.** Hand the sub-agent the parent's token; let the sub-agent exchange
the parent's token directly; let the agent attenuate tokens itself (macaroons,
Biscuit); two token exchanges with `may_act`.

**Decision.** The agent exchanges its token for a one-minute, single-use
hand-off token that names the sub-agent in `may_act`. The sub-agent redeems it
with its own identity and key, which creates a child grant. This follows RFC
8693 and draft-ietf-oauth-actor-profile-00, section 5.3.

**Custom part.** RFC 8693 gives a client no way to say who may act next. We add
a request parameter, `delegate_to`. Other servers will not understand it.

**Why.** The agent chooses the recipient and the limits, the server enforces
them, and no key is shared. Offline attenuation avoids the round trip, but every
MCP server would then need new verification code, and revocation still needs a
server.

**Limits on a child.** Its permissions must be within what the parent's token
holds *and* what the sub-agent may ever have. Asking for more is an error, not
silently trimmed. Its life ends with the parent's. At most four actors, no loops,
and only to agents on the parent's `delegates_to` list. The consent page names
every agent that can be reached this way, not only the first.

**Lineage.** Each grant stores the IDs of all its ancestors, and it is alive
only if all of them are. Revoking one row therefore ends the whole subtree in
one step, including a child that is being created at that moment. Marking each
descendant instead would miss that child.

**Cost.** Two round trips per delegation. The nested `act` chain is a record,
not proof: only the server's signature vouches for the earlier hops.

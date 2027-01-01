# 13. The user chooses how long access lasts

**Status:** accepted

Access used to last an hour. People who work with an agent all day had to approve it
again every hour, and approving often teaches people to approve without reading.

**Decision.** The consent page offers a few durations, from 15 minutes up to
`max_grant_minutes`. The limit is an hour unless the operator raises it, and 30 days
at most. An hour stays selected, so a longer time is always the user's own choice.
Access tokens still last 5 minutes, and every call is still checked.

**What longer access changes.**

- A stolen refresh token is useful for longer. Agents with a key are safe as long as
  the key is. For others, rotation notices the theft only when the agent refreshes.
- The operator may take a permission away from an agent in the meantime. So each
  refresh gives only what the configuration still allows.
- The user's page shows active access until it ends, and ended access for an hour.

**What remains.**

- Lowering the limit does not shorten what users already approved.
- With an external login, disabling a user there does not end their agents' access
  here. Keep the limit low if that matters.
- An agent that logs in again gets new access next to the old one. All copies of a
  client share one ID, so we cannot tell a second login from a second computer. The
  consent page therefore offers to end the old access, and leaves that to the user.

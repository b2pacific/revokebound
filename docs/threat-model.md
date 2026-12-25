# Threat model

Covers the code as it is now (milestone 2). "Planned" means **not defended
yet**.

## What we protect

The user's data behind MCP tools, and the user's authority to act on it.

## Who we trust

| Party | Trusted for | Not trusted for |
|---|---|---|
| Authorization server | Everything about identity and grants | |
| MCP server | Its own data and tools | Other servers' data |
| Agent | Keeping its private key | Staying within its authority |
| The model driving an agent | Nothing | |
| Database administrator | Not tampering | |

## Threats

| Threat | Defence today | What remains |
|---|---|---|
| Stolen access token | Bound to the agent's DPoP key, one audience, 5 minutes | Servers that set `AllowBearer` accept unbound tokens from anyone |
| Captured DPoP proof | Single use, one minute, tied to the token, method and URL | The body is not signed; TLS must protect it |
| Stolen refresh token | Needs the client's private key as well | Theft of both |
| Stolen authorization code | PKCE, client authentication, 1-minute life, single use; reuse revokes the grant | A tool call already running finishes |
| Replayed client assertion | Issuer-only audience, single use | Theft of the agent's private key |
| Forged token | Fixed algorithm, type, issuer and key checks | Theft of the signing key together with its encryption key |
| Confused deputy | Exact audience match; tools take the user from the token | Bugs inside a tool |
| Scope escalation | Limited by the client's ceiling, then by the user's choice; checked per tool | Scopes defined too broadly |
| Consent phishing | Registered agents, exact redirect addresses, wording that is ours, session-bound requests | A user who approves without reading |
| Clickjacking, cross-site requests | No framing, cross-origin posts refused | |
| Malicious MCP server | Its tokens work nowhere else, and it lacks the agent's key | It can misuse what it receives |
| Prompt injection | Permissions are enforced outside the model | **Anything harmful the granted scope allows** |
| Compromised sub-agent | No delegation yet | Planned (3) |
| Late revocation | Every call asks the authorization server; no answer means no access | A call that passed the check still finishes. Planned (4). Users have no revoke button yet |
| Audit tampering | None; events are plain rows | Planned (5) |
| Password guessing | bcrypt, 10 attempts per username in 15 minutes | A stranger can lock a user out for 15 minutes; one guess against many usernames is not limited |

## Known limits

- MCP calls stop when the authorization server is down. That is deliberate.
- The demo uses plain HTTP on loopback. Any real deployment needs TLS.
- On `localhost`, cookies are shared between ports, so other local services can
  receive the demo session cookie.
- Tool refusals at the MCP server are not in the audit log yet.
- A signing key cannot be rotated yet.

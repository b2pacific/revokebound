# Threat model

Covers the code as it is now (milestone 1). "Planned" means **not defended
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
| Stolen access token | Expires in 5 minutes, one audience | Works for anyone until then. DPoP is planned (2) |
| Stolen authorization code | PKCE, client authentication, 1-minute life, single use; reuse revokes the grant | Tokens already issued live until they expire |
| Replayed client assertion | Issuer-only audience, single use | Theft of the agent's private key |
| Forged token | Fixed algorithm, type, issuer and key checks | Theft of the signing key together with its encryption key |
| Confused deputy | Exact audience match; tools take the user from the token | Bugs inside a tool |
| Scope escalation | Limited by the client's ceiling, then by the user's choice; checked per tool | Scopes defined too broadly |
| Consent phishing | Registered agents, exact redirect addresses, wording that is ours, session-bound requests | A user who approves without reading |
| Clickjacking, cross-site requests | No framing, cross-origin posts refused | |
| Malicious MCP server | Its tokens work nowhere else | It can replay a token to itself and misuse what it receives |
| Prompt injection | Permissions are enforced outside the model | **Anything harmful the granted scope allows** |
| Compromised sub-agent | No delegation yet | Planned (3) |
| Late revocation | None | Planned (4). Today access ends only when tokens expire |
| Audit tampering | None; events are plain rows | Planned (5) |
| Password guessing | bcrypt | **No rate limit yet.** Do not expose the local login |

## Known limits

- The demo uses plain HTTP on loopback. Any real deployment needs TLS.
- On `localhost`, cookies are shared between ports, so other local services can
  receive the demo session cookie.
- Tool refusals at the MCP server are not in the audit log yet.
- A signing key cannot be rotated yet.

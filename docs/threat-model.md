# Threat model

Covers the code as it is now. The last column says what is **not** defended.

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
| Stolen refresh token | Needs the client's private key as well. For an agent without a key, it works once, and a second use revokes the grant | Theft of both. Without a key, the thief has access until the agent next refreshes or the grant ends, by default after an hour |
| Stolen authorization code | PKCE, client authentication, 1-minute life, single use; reuse revokes the grant | Running reads can finish |
| Replayed client assertion | Issuer-only audience, single use | Theft of the agent's private key |
| Forged token | Fixed algorithm, type, issuer and key checks; the authorization server must also know the token | Theft of the signing key allows false revocations |
| Confused deputy | Exact audience match; tools take the user from the token | Bugs inside a tool |
| Scope escalation | Limited by the client's ceiling, then by the user's choice; checked per tool | Scopes defined too broadly |
| Consent phishing | Registered agents, exact redirect addresses, wording that is ours, session-bound requests | A user who approves without reading |
| Self-published agent posing as another | Off by default; the host name and a warning are shown; redirects stay on its own host and subdomains | Look-alike domains |
| Program on the user's computer posing as an agent without a key | Off by default; the consent page warns | A user who approves without reading |
| Server tricked into calling internal addresses | Public addresses only, checked at connection time; no redirects | |
| Clickjacking, cross-site requests | No framing, cross-origin posts refused | |
| Malicious MCP server | Its tokens work nowhere else, and it lacks the agent's key | It can misuse what it receives |
| Prompt injection | Permissions are enforced outside the model, which never sees a token. Tested with an agent that obeys every injected instruction | **Anything harmful the grant allows**, and passing on what it read through other channels |
| Hostile keys and oversized input | Size limits on headers, bodies and proofs; a JWT library that limits key sizes | No rate limit on the token endpoint; put one in front |
| Compromised sub-agent | Holds only what it was handed, with its own identity and key; revocable on its own | Anything that narrower grant allows |
| Agent delegating too widely | Only to agents on its list; consent names everyone who can be reached; never more than it holds | The agent chooses among them without asking again |
| Late revocation | Every call asks the authorization server; no answer means no access | See "What revocation guarantees" |
| Audit tampering | Append-only triggers, hash chain, checkpoints in the server log | Whoever controls the database can rewrite everything after the last checkpoint kept elsewhere |
| Password guessing | bcrypt, 10 attempts per username in 15 minutes, counted apart for a browser the user logged in with in the last 90 days. Also 50 failures per address (IPv6: per /64), for other browsers | A stranger can lock a user out of any other browser for 15 minutes, and so can someone on the same network; guesses spread over many addresses. Behind a proxy, the limit by address needs `trusted_proxies` |

## What revocation guarantees

After a user revokes a grant, for it and everything delegated from it:

| What | Stops |
|---|---|
| New tokens and new calls | When the revocation commits |
| Changes by calls already running | When the MCP server confirms, normally within milliseconds; the page shows it |
| The same, if the message never arrives | 10 seconds after the call began, enforced by PostgreSQL |
| Data already read | Never. It cannot be taken back |
| Effects outside the MCP server's database, such as an email | Not covered. Such a tool needs its own check just before it acts |

This holds only for tools that make all their changes through `fence.Write`.

## Known limits

- MCP calls stop when the authorization server is down. That is deliberate.
- The demo uses plain HTTP on loopback. Any real deployment needs TLS.
- On `localhost`, cookies are shared between ports, so other local services can
  receive the demo session cookie.
- Requests refused before a valid token was seen are not in the audit log.
- Disabling a user at an external login provider does not end their agents' access
  here, which can last up to `max_grant_minutes`.
- The key-encryption key is not rotated automatically.

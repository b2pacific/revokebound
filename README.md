# revokebound

OAuth-based delegation for AI agents, focused on one question: **after a user
clicks "revoke", what stops, and when?**

A user grants an agent narrow, short-lived authority to call tools on an MCP
server. The agent can pass a smaller part of it to a sub-agent. Revoking
stops the whole tree, including writes that are already running.

> **Status: early development (milestone 6 of 7).** Not production-ready and not independently audited.

## What works today

- Login and a plain-language consent page where the user can untick permissions
- OAuth authorization code flow with PKCE, bound to one MCP server
- Agents that prove their identity with a signed, single-use assertion
- Five-minute access tokens bound to the agent's key (DPoP), naming the user, the agent, the server and the scope
- A live check with the authorization server on every MCP call
- Refresh tokens that last as long as the grant
- Delegation to sub-agents: always narrower or equal, with the full chain visible
- Revocation on the user's own page: it ends every descendant, aborts running
  writes, and shows when the MCP server has confirmed
- An audit log of consents, tokens, delegations and tool calls, in a hash chain,
  with a page where users see what was done in their name
- Signing key rotation
- Optional: login through an OpenID Connect provider, and agents that publish
  their own metadata instead of registering
- Per-tool enforcement on the MCP server; unclassified tools are refused

The [roadmap](docs/roadmap.md) lists what comes next.

## Quick start

You need Docker with Compose, and ports 9400 to 9402 free.

```sh
make demo          # a scripted agent and a scripted user
make demo-browser  # you are the user: log in and decide in your browser
make demo-audit    # check the audit log's hash chain
make demo-down     # stop, and delete the demo's data and secrets
```

No LLM API key is needed. Keys and passwords are generated on the first run.

## How it fits together

```mermaid
flowchart LR
    User((User)) -- login, consent --> AS[Authorization server]
    Agent -- code + PKCE + signed assertion --> AS
    AS -- access token --> Agent
    Agent -- tool call + token + proof --> MCP[Notes MCP server]
    MCP -- is this token active? --> AS
    AS -- signed revocation event --> MCP
    AS --- AuthDB[(auth database)]
    MCP --- NotesDB[(notes database)]
```

| Path | What it holds |
|---|---|
| `internal/authserver` | Login, consent, grants, tokens |
| `resource` | Middleware for protecting an MCP server |
| `fence` | Stops running writes after a revocation |
| `revocation` | The signed revocation event |
| `audit` | Sends tool calls to the audit log |
| `dpop` | DPoP proofs |
| `token` | Access token claims and verification |
| `internal/notes` | Demo MCP server with fake notes |
| `internal/agent` | OAuth and MCP client used by the demo agent |
| `internal/e2e` | Tests of the whole system |

## Security

Read the [threat model](docs/threat-model.md) for what is defended, what is not
yet, and what never will be. The [decision records](docs/decisions/) explain the
main trade-offs.

## Development

```sh
make test   # needs Docker for PostgreSQL; runs with the race detector
make lint
make vuln
```

## Licence

[Apache-2.0](LICENSE)

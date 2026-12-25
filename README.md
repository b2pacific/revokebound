# revokebound

OAuth-based delegation for AI agents, focused on one question: **after a user
clicks "revoke", what stops, and when?**

A user grants an agent narrow, short-lived authority to call tools on an MCP
server. Later milestones let the agent pass a smaller part of it to a
sub-agent, and make revocation stop the whole tree within a tested time bound.

> **Status: early development (milestone 2 of 7).** Users cannot revoke a grant
> yet. Not production-ready and not independently audited.

## What works today

- Login and a plain-language consent page where the user can untick permissions
- OAuth authorization code flow with PKCE, bound to one MCP server
- Agents that prove their identity with a signed, single-use assertion
- Five-minute access tokens bound to the agent's key (DPoP), naming the user, the agent, the server and the scope
- A live check with the authorization server on every MCP call
- Refresh tokens that last as long as the grant
- Per-tool enforcement on the MCP server; unclassified tools are refused

The [roadmap](docs/roadmap.md) lists what comes next.

## Quick start

You need Docker with Compose, and ports 9400 to 9402 free.

```sh
make demo          # a scripted agent and a scripted user
make demo-browser  # you are the user: log in and decide in your browser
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
    AS --- AuthDB[(auth database)]
    MCP --- NotesDB[(notes database)]
```

| Path | What it holds |
|---|---|
| `internal/authserver` | Login, consent, grants, tokens |
| `resource` | Middleware for protecting an MCP server |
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

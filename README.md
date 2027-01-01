# revokebound

OAuth-based delegation for AI agents, focused on one question: **after a user
clicks "revoke", what stops, and when?**

A user grants an agent narrow, short-lived authority to call tools on an MCP
server. The agent can pass a smaller part of it to a sub-agent. Revoking
stops the whole tree, including writes that are already running.

> **Not production-ready, and not independently audited.** This is a
> demonstration of a design, tested on one machine.

## The problem

Agents hold tokens, start slow work and pass authority on to other agents. In many
systems, "revoke" only stops new tokens from being issued. A copied token
works until it expires, a sub-agent keeps going, and a write that passed its check
a second ago still lands.

Here, the revocation page waits for the MCP server to confirm that **no call under
that permission can change anything any more**. From `make demo`:

```
8. The assistant starts a digest, which takes three seconds. The user revokes it halfway
  the user's page says: Revoked. Notes confirmed at 09:17:20 UTC that nothing can be changed under this permission any more.
  the digest tool said: access was revoked, so nothing was saved

9. Both agents try again: refused, although the user revoked only the assistant
```

On a laptop that confirmation took 3 ms at the median, and 7 ms with eight calls
writing non-stop ([method and caveats](docs/benchmarks.md)). If the message gets
lost, a running write is cut off 10 seconds after its call began.

## What it does

- **Consent:** a plain-language page where the user can untick permissions
  and choose how long access lasts
- **Tokens:** OAuth code flow with PKCE; five-minute access tokens that name the
  user, the agent, one MCP server and the scope, and are bound to the agent's key
  (DPoP)
- **Delegation:** a sub-agent gets the same authority or less, under its own
  identity, with the whole chain visible
- **Revocation:** ends every descendant and aborts running writes, for one agent or
  all at once
- **Enforcement:** permission checked per tool, with a live check on every call;
  unclassified tools are refused
- **Audit:** consents, tokens, delegations and tool calls in a hash chain, and a
  page where users see what was done in their name
- **Operations:** signing key rotation
- **Optional:** login through an OpenID Connect provider, and agents that publish
  their own metadata instead of registering, including clients without a key such
  as Claude Code and VS Code

## Quick start

You need Docker with Compose, and ports 9400 to 9402 free.

```sh
make demo            # a scripted agent and a scripted user
make demo-browser    # you are the user: log in and decide in your browser
make demo-injection  # an agent that obeys instructions planted in a note
make demo-connect    # let your own MCP client connect, such as Claude Code
make demo-audit      # check the audit log's hash chain
make demo-down       # stop, and delete the demo's data and secrets
```

No LLM API key is needed. Keys and passwords are generated on the first run.

Without `make`, for example on Windows, run the same with Docker directly. For the
other demos, replace the last word `demo` in the second line by `demo browser` or
`demo injection`; for `demo browser`, get alice's password with `demo password`.

```sh
docker compose up --build --detach --wait authserver notes
docker compose run --rm demo
docker compose --profile demo --profile llm down --volumes  # stop and delete
```

To let Claude read the planted note instead, run one of these. Both send the
demo's fake notes to Anthropic.

```sh
make demo-claude-code  # with your Claude Code login; counts towards its usage
make demo-llm          # with ANTHROPIC_API_KEY; costs a little money
```

By default alice allows reading only. To see the server refuse Claude, ask it to
write. With `LLM_ARGS=-write` alice allows that too.

```sh
make demo-claude-code CLAUDE_TASK='Create a note titled "Dentist" saying "Tuesday 10:00".'
```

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
| `internal/e2e` | Tests of the whole system, and benchmarks |
| `examples/llm-agent` | Optional agent driven by Claude, in its own module |

## Security model

The authorization server is trusted. Agents, and the models driving them, are not:
every limit is enforced by the authorization server or the MCP server.

What it does **not** do:

- **It does not prevent prompt injection.** A fooled agent can still do anything
  its grant allows. `make demo-injection` shows both sides.
- It cannot take back data that was already read.
- It stops writes to the MCP server's own database, and only those made through
  `fence.Write`. An email that was sent stays sent.
- MCP calls stop when the authorization server is down.
- Whoever controls the audit database can rewrite everything after the last
  checkpoint that was stored elsewhere.

The [threat model](docs/threat-model.md) has the full list, and the [decision
records](docs/decisions/) explain the trade-offs.

### Standard and custom parts

Standard: OAuth 2.1 (draft), PKCE, resource indicators, token exchange (RFC 8693),
DPoP (RFC 9449), introspection, protected resource metadata, MCP authorization
2026-07-28. Based on drafts that may change: Client ID Metadata Documents, and the
OAuth actor profile (`may_act` hand-off).

**Custom, so other software will not understand it:**

- the `delegate_to` parameter that starts a delegation
- the `revokebound_lineage` member in introspection responses
- the revocation event. Its format borrows from an individual draft,
  `draft-nandakumar-oauth-delegation-revocation`. The meaning of the reply, "no
  running call can still commit", is ours.

## Similar projects

Read on 2026-12-25, from their own documentation. We did not test them.

| Project | What it is | Compared with this one |
|---|---|---|
| [AuthPlane](https://github.com/authplane/authserver) | Authorization server for MCP, in Go, AGPL-3.0 | Closest overall and far more complete: SDKs in five languages, admin UI, DPoP, delegation. **Look here first if you need something to use** |
| [GrantFence](https://github.com/JJongyn/grantfence) | Broker in front of selected tools, experimental | Closest in aim: revokes a lineage and records whether effects were contained. Not an OAuth server |
| [agent-auth](https://github.com/vicgamelo/agent-auth) | Identity and delegation for agents, MIT | Cascading revocation and a hash-chained log. Servers poll a revocation list; bearer tokens |
| [theAuth](https://github.com/glincker/theauth) | Auth library that lives in your app, MIT | Delegation with cut-off, DPoP and MCP support among many other features |
| [Authorizer](https://github.com/authorizerdev/authorizer) | General authentication server in Go | Token exchange between agents as one feature of many |

Checking authority at the moment of commit is not a new idea either. See
[Temporary Authority, Permanent Effects](https://arxiv.org/abs/2607.10487),
[Root-Scoped Quiescence](https://arxiv.org/abs/2609.21284) and
[Execution-Bound Authorization](https://arxiv.org/abs/2612.00103). What this
project adds is a small, readable combination of standard OAuth delegation with a
revocation that reaches running writes, plus tests and measurements of it.

## Development

```sh
make test   # needs Docker for PostgreSQL; runs with the race detector
make lint
make vuln
make bench  # see docs/benchmarks.md
```

## Licence

[Apache-2.0](LICENSE)

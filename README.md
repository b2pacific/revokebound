# revokebound

OAuth-based delegation for AI agents, focused on one question: **after a user
clicks "revoke", what stops, and when?**

A user grants an agent narrow, short-lived authority to call tools on an MCP
server. The agent can pass a smaller part of it to a sub-agent. Revoking the
grant stops the whole tree within a documented, tested time bound.

**Status: early development.** Not production-ready and not independently
audited. See [docs/roadmap.md](docs/roadmap.md) for what works today.

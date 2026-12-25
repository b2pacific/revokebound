# 1. Focus on revocation that reaches the write

**Status:** accepted

**Context.** Several projects already offer OAuth for agents with token
exchange and `act` chains (AuthPlane, Authorizer, agent-auth). Introspection
lets a resource server refuse *new* calls after revocation. It does not stop a
write that passed the check just before the revocation and commits after it.

**Decision.** Build a small, standards-based OAuth/MCP implementation whose
distinguishing property is a tested bound on what can still happen after a
revocation, including writes already running.

**Consequences.** Breadth is secondary. The idea is not new: see "Commit-Time
Authorization for LLM Agents" (arXiv 2607.10487) and "Root-Scoped Quiescence"
(arXiv 2609.21284). The contribution is a readable implementation and
reproducible evidence.

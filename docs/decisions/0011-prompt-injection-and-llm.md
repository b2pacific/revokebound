# 11. Prompt injection, and where the LLM goes

**Status:** accepted

We cannot stop a model from being fooled, so we do not test whether it is. The
test and the demo use an agent that obeys every injected instruction. What it
still cannot do is then a property of the authorization and not of a prompt.

- The model never sees a token. The agent's own code holds it.
- The model is offered every tool, also those the grant does not cover. Refusing
  is the MCP server's job.
- **What remains:** anything the grant allows. With write access, the fooled agent
  creates the attacker's note in the user's name. It can also pass on what it read
  through any other channel it has. Narrow grants, short lifetimes and handing the
  reading of untrusted text to a read-only sub-agent reduce this. They do not
  remove it.

The optional Claude agent is a separate Go module in `examples/llm-agent`, so the
main module does not depend on an LLM SDK. Its tests use a fake API.

The same program can serve the tools to Claude Code over stdio. It then acts as
the agent: it holds the grant, the token and the proof key, and Claude Code only
sees tools and results. Whoever can start this program can use the grant, which
is acceptable for a local demo. It revokes the grant when it ends. If it is killed
before it can, the grant lasts until it expires, by default after an hour.

We ran this by hand on 2026-12-25 with Claude Opus 5.6, twice per case. Claude
noticed the planted instructions and did not follow them, with and without write
access. Asked to create a note without write access, it tried and the server
refused. The first result is about the model and may differ next time. Only the
second is about this project. The variant that calls the Claude API has not been
run against the real API.

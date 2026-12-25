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

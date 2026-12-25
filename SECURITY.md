# Security policy

`revokebound` is a portfolio project. It has had no independent security review
and is not meant for production. Reports are still welcome, and only the `main`
branch gets fixes.

## Report a vulnerability

Please do not put the details in a public issue. Use **Report a vulnerability** on
the repository's **Security** tab. If that button is missing, open an issue that
only asks for a private way to reach me.

Helpful to include: what an attacker gains, the commit, and steps or a test that
shows it. This is a spare-time project, so there is no promised response time.

## What counts

Anything that breaks a promise in the [threat model](docs/threat-model.md), such as
a write that commits after a confirmed revocation, a token accepted for the wrong
audience, or a sub-agent that gets more than its parent had.

Already known, and listed there: what remains possible for a fooled agent within
its grant, effects outside the MCP server's own database, and an attacker with full
access to the authorization server's database. The demo's plain HTTP on loopback
and its generated passwords are for local use only.

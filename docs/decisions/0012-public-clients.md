# 12. Agents without a key

**Status:** accepted, off by default

Most MCP clients, such as Claude Code and VS Code, are public clients: they run on
the user's computer and have no key to authenticate with. Their metadata document
says `token_endpoint_auth_method: none`. Until now we refused them.

**Decision.** `unregistered_public` accepts them, within the rules for agents
without registration. What takes the place of the key:

- PKCE, as for everyone. A stolen code is useless without the verifier.
- A refresh token works once and comes with a replacement. If one is used again,
  the whole grant is revoked. MCP requires rotation for public clients.
- With DPoP, the refresh token is bound to the proof key (RFC 9449, section 5).
- An agent whose document offers `private_key_jwt` must use it, even if it also
  lists `none`.

**Any port on loopback.** These clients listen on whatever port is free, so for
them the port of a registered loopback address may differ (RFC 8252, section 7.3).
Everything else must match exactly. For agents with a key, the port must match too.

**Fewer permissions instead of an error.** Clients ask for every permission that
the MCP server lists, because they cannot know the limit in `unregistered_scopes`.
Any agent without registration now gets the part it may have, and the token
response says which.

**What remains.**

- Any program on the user's computer can use such a client's name. Only the consent
  page stands in the way, so it says this.
- Claude Code did not use DPoP when we connected it, so the MCP server needs
  `AllowBearer`. A stolen token then works for up to 5 minutes, or until the grant
  is revoked. Each call is still checked, so revocation is as fast as before.
- If the response to a refresh is lost, the agent's next attempt looks like theft,
  and the user has to approve it again.
- Redirect addresses with a custom scheme, such as `cursor://`, are not accepted,
  because any program can claim a scheme. Cursor documents loopback addresses now.
- Dynamic Client Registration is not supported. MCP has deprecated it.

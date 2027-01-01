# 9. Agents without registration

**Status:** accepted, off by default

MCP prefers Client ID Metadata Documents for clients that a server does not know
in advance: the client ID is an HTTPS URL, and the client's metadata is served
there. We follow draft-ietf-oauth-client-id-metadata-document-03 and narrow it:

- Only agents that authenticate with a private key, published inline in `jwks`.
  `jwks_uri` is refused, so some valid agents will not work. Public clients need
  another setting, see [decision 12](0012-public-clients.md).
- Redirect addresses must be on the agent's own host, a subdomain of it, or
  loopback. Others in the document are ignored. Cursor, for example, also lists one
  on grok.com.
- They get at most the permissions in `unregistered_scopes`, and cannot delegate.
- The consent page says that the agent is not registered and shows its host name,
  because the name it gives itself proves nothing.

**Fetching a URL that a stranger supplied** is the main risk. The server connects
only to public addresses, checked on the actual connection, after DNS. It
follows no redirects, uses no proxy, reads 5 KB at most, and only port 443. It
fetches only for a user who is logged in, or for an agent that a user already
approved.

**What remains.** Whoever controls the domain controls the agent's identity,
also after the domain changes hands. A look-alike domain can still fool a user.

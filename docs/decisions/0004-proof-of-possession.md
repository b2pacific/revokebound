# 4. DPoP by default, bearer tokens by exception

**Status:** accepted

**Options.** Bearer tokens only; mutual TLS; DPoP (RFC 9449); DPoP with a
server nonce.

**Decision.** Tokens are bound to the agent's DPoP key. A server that must serve
clients without DPoP sets `AllowBearer`, on both the authorization server and
the MCP server. A bound token is never accepted as a bearer token.

**Why.** A copied token is then useless without the key. Mutual TLS gives the
same property but is hard to run behind ordinary proxies.

**Cost.**

- Every call writes a row, so that a captured proof cannot be replayed.
- DPoP does not sign the request body. Whoever can alter the request in transit
  can still change the arguments, so TLS remains necessary.
- No server nonce: whoever controls the agent can make proofs in advance, and
  use them while the token lives.
- DPoP for MCP is an experimental extension, and the Go SDK cannot read the
  scheme yet. `resource/authenticate.go` checks it and translates for the SDK.

**Refresh tokens** are bound to the client's own key instead, as RFC 9449,
section 5, describes for confidential clients. They are not rotated: rotation
detects theft, but the stolen token cannot be used without the client's key, and
one lost response would cost the agent its grant. Clients without a key are
different, see [decision 12](0012-public-clients.md).

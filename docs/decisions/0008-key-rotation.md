# 8. Signing key rotation

**Status:** accepted

A key signs for 30 days. Its successor is published 10 minutes before it starts
signing, because MCP servers may cache the key set for 5 minutes. The old key
stays published for 10 minutes after that, longer than its last token lives.
Every instance reloads the keys from PostgreSQL every 10 seconds.

If a key may have leaked, `authserver replace-keys` discards all keys at once.
Every access token stops working within seconds, because MCP servers ask the
authorization server on each call. Agents recover with their refresh tokens.
Until an MCP server refreshes its cache, for up to 5 minutes, it would still
accept a *revocation event* forged with the leaked key. That can only take
authority away.

Keys are stored encrypted. The key-encryption key is not rotated automatically.

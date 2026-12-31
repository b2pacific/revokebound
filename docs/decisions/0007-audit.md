# 7. Audit log: hash chain, sealed shortly after

**Status:** accepted

**Options.** Plain rows; a hash chain written in every transaction; a chain
written by a background job; an external transparency log.

**Decision.** Events are written in the transaction they describe. A job links
them into a SHA-256 chain every second. The current checkpoint (position and
hash) goes to the server's own log each minute, and `authserver verify-audit`
checks the chain, optionally against an earlier checkpoint. The job looks at the
newest events only. Once an hour it looks at all of them, for events that a very
slow transaction left behind.

**Why.** Chaining inside each transaction would make every token request wait for
one lock. The job avoids that, at the price of about one second in which a new
event is not protected yet.

**What it proves.** Without a checkpoint kept elsewhere, only clumsy changes show:
whoever controls the database can rewrite the whole chain. With one, any change
to the part it covers shows. It never proves that an event was recorded in the
first place.

**MCP servers** store events in the same transaction as the change, and forward
them. The authorization server takes the user and agent from its own grant
record, so a malicious MCP server can invent calls about its own tools, but
cannot blame another user or write about another server. Events carry tool names,
never arguments or results.

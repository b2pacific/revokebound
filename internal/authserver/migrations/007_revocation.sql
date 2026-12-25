-- Revocations to deliver to MCP servers. Rows are written in the transaction
-- that revokes, so a crash cannot lose one.
CREATE TABLE revocation_events (
    grant_id        uuid PRIMARY KEY REFERENCES grants (id),
    resource        text NOT NULL,
    revoked_at      timestamptz NOT NULL,
    attempts        integer NOT NULL DEFAULT 0,
    next_attempt    timestamptz NOT NULL,
    acknowledged_at timestamptz                 -- no running call can write any more
);
CREATE INDEX revocation_events_due ON revocation_events (next_attempt) WHERE acknowledged_at IS NULL;

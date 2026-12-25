-- Where an event came from. MCP servers report theirs, possibly twice.
ALTER TABLE audit_events
    ADD COLUMN source text NOT NULL DEFAULT 'authserver',
    ADD COLUMN source_id text;
CREATE UNIQUE INDEX audit_events_source ON audit_events (source, source_id);
CREATE INDEX audit_events_user ON audit_events (user_id, id DESC);

-- Each hash covers one event and the hash before it, so changing, removing or
-- reordering events breaks every later hash.
CREATE TABLE audit_chain (
    seq      bigint PRIMARY KEY,
    event_id bigint NOT NULL UNIQUE REFERENCES audit_events (id),
    hash     bytea NOT NULL
);

-- This stops mistakes and injected statements. It does not stop the owner of
-- the database; the chain and checkpoints kept elsewhere are for that.
CREATE FUNCTION audit_is_append_only() RETURNS trigger LANGUAGE plpgsql AS
    $$ BEGIN RAISE EXCEPTION 'the audit log is append-only'; END $$;
CREATE TRIGGER append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_events
    FOR EACH STATEMENT EXECUTE FUNCTION audit_is_append_only();
CREATE TRIGGER append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_chain
    FOR EACH STATEMENT EXECUTE FUNCTION audit_is_append_only();

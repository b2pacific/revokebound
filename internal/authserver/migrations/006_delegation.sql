-- A grant can come from another grant instead of from the user directly.
--
-- lineage lists every grant from the user's down to this one. A grant is alive
-- only if all of them are, so revoking one row ends everything below it, even a
-- child that is being created at that moment.
ALTER TABLE grants ADD COLUMN lineage uuid[];
ALTER TABLE grants ADD COLUMN actors text[]; -- client IDs, the current actor first
UPDATE grants SET lineage = ARRAY[id], actors = ARRAY[client_id];
ALTER TABLE grants
    ALTER COLUMN lineage SET NOT NULL,
    ALTER COLUMN actors SET NOT NULL,
    ADD CHECK (lineage[cardinality(lineage)] = id),
    ADD CHECK (actors[1] = client_id),
    ADD CHECK (cardinality(lineage) = cardinality(actors));
CREATE INDEX grants_lineage ON grants USING gin (lineage);

-- Set when a hand-off token is redeemed, which can happen once.
ALTER TABLE access_tokens ADD COLUMN redeemed_at timestamptz;

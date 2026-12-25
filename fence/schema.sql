-- Grants that were revoked. A running call checks this just before it commits.
-- New calls are refused by introspection and never get this far.
CREATE TABLE revoked_grants (
    grant_id    text PRIMARY KEY,
    revoked_at  timestamptz NOT NULL,                -- says the authorization server
    received_at timestamptz NOT NULL DEFAULT now()
);

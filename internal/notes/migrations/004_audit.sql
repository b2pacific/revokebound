-- Audit events waiting to be sent to the authorization server.
CREATE TABLE audit_outbox (
    id    bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event jsonb NOT NULL
);

-- Refresh tokens live as long as their grant. Only their hash is stored.
CREATE TABLE refresh_tokens (
    token_hash bytea PRIMARY KEY,
    grant_id   uuid NOT NULL REFERENCES grants (id)
);
CREATE INDEX refresh_tokens_grant ON refresh_tokens (grant_id);

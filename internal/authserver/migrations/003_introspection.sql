-- Issued access tokens, so that a token can be traced to its grant. The token
-- itself is never stored.
CREATE TABLE access_tokens (
    jti        text PRIMARY KEY,
    grant_id   uuid NOT NULL REFERENCES grants (id),
    expires_at timestamptz NOT NULL
);
CREATE INDEX access_tokens_expiry ON access_tokens (expires_at);

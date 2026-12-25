CREATE TABLE users (
    id            text PRIMARY KEY,          -- opaque; becomes the token's "sub"
    username      text NOT NULL UNIQUE,
    password_hash text NOT NULL
);

CREATE TABLE sessions (
    token_hash bytea PRIMARY KEY,
    user_id    text NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL
);

-- A validated authorization request waiting for the user's decision. It belongs
-- to one browser session, so nobody else can approve it.
CREATE TABLE authorization_requests (
    id_hash        bytea PRIMARY KEY,
    session_hash   bytea NOT NULL REFERENCES sessions (token_hash) ON DELETE CASCADE,
    client_id      text NOT NULL,
    redirect_uri   text NOT NULL,
    resource       text NOT NULL,
    scopes         text[] NOT NULL,
    state          text NOT NULL,
    code_challenge text NOT NULL,
    expires_at     timestamptz NOT NULL
);

-- What a user allowed one agent to do at one resource. Every token descends
-- from a grant.
CREATE TABLE grants (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id    text NOT NULL REFERENCES users (id),
    client_id  text NOT NULL,
    resource   text NOT NULL,
    scopes     text[] NOT NULL CHECK (cardinality(scopes) > 0),
    created_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz
);

CREATE TABLE authorization_codes (
    code_hash      bytea PRIMARY KEY,
    grant_id       uuid NOT NULL REFERENCES grants (id),
    client_id      text NOT NULL,
    redirect_uri   text NOT NULL,
    code_challenge text NOT NULL,
    expires_at     timestamptz NOT NULL,
    consumed_at    timestamptz
);

-- Client assertions already used, kept until they would have expired.
CREATE TABLE client_assertions (
    client_id  text NOT NULL,
    jti_hash   bytea NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (client_id, jti_hash)
);

CREATE TABLE signing_keys (
    kid         text PRIMARY KEY,
    public_jwk  jsonb NOT NULL,
    private_jwe text NOT NULL,               -- encrypted with the key-encryption key
    created_at  timestamptz NOT NULL
);

CREATE TABLE audit_events (
    id        bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at        timestamptz NOT NULL,
    event     text NOT NULL,
    user_id   text,
    client_id text,
    grant_id  uuid,
    detail    jsonb NOT NULL DEFAULT '{}'
);

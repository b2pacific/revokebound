-- Browsers in which a user has logged in. Their login attempts are counted apart,
-- so that a stranger who guesses passwords cannot lock the user out of them.
CREATE TABLE known_browsers (
    token_hash bytea PRIMARY KEY,
    user_id    text NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    expires_at timestamptz NOT NULL
);

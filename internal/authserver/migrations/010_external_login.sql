-- Users who log in elsewhere. The pair (issuer, subject) is what identifies
-- them; names and email addresses can change hands.
ALTER TABLE users ADD COLUMN display_name text;
CREATE TABLE external_identities (
    issuer  text NOT NULL,
    subject text NOT NULL,
    user_id text NOT NULL REFERENCES users (id),
    PRIMARY KEY (issuer, subject)
);

-- A login that is under way at the external provider, tied to one browser.
CREATE TABLE external_logins (
    state_hash   bytea PRIMARY KEY,
    browser_hash bytea NOT NULL,
    nonce        text NOT NULL,
    verifier     text NOT NULL,
    next         text NOT NULL,
    expires_at   timestamptz NOT NULL
);
CREATE INDEX grants_client ON grants (client_id);

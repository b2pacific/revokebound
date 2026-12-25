-- Used DPoP proofs, kept until they would be refused as too old.
CREATE TABLE dpop_proofs (
    proof_hash bytea PRIMARY KEY,
    expires_at timestamptz NOT NULL
);
CREATE INDEX dpop_proofs_expiry ON dpop_proofs (expires_at);

-- The key the client said it will use, if it said so (RFC 9449, section 10).
ALTER TABLE authorization_requests ADD COLUMN dpop_jkt text NOT NULL DEFAULT '';
ALTER TABLE authorization_codes ADD COLUMN dpop_jkt text NOT NULL DEFAULT '';

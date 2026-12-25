-- Used DPoP proofs, kept until they would be refused as too old.
CREATE TABLE dpop_proofs (
    proof_hash bytea PRIMARY KEY,
    expires_at timestamptz NOT NULL
);
CREATE INDEX dpop_proofs_expiry ON dpop_proofs (expires_at);

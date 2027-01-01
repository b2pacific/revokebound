-- Agents without a key of their own get a new refresh token at each use. A used
-- one is kept while its grant lives, so that a second use is recognised as theft.
ALTER TABLE refresh_tokens ADD COLUMN used_at timestamptz;
-- The DPoP key such a token is bound to, if the agent uses DPoP.
ALTER TABLE refresh_tokens ADD COLUMN dpop_jkt text NOT NULL DEFAULT '';

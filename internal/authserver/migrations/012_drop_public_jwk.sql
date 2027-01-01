-- Nothing reads it: the public key is part of the private one.
ALTER TABLE signing_keys DROP COLUMN public_jwk;

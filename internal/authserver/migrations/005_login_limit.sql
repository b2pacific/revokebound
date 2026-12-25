-- Recent login attempts per username. The username is hashed, because people
-- sometimes type their password into that field.
CREATE TABLE login_attempts (
    username_hash bytea PRIMARY KEY,
    attempts      integer NOT NULL,
    window_ends   timestamptz NOT NULL
);

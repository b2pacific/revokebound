CREATE TABLE notes (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    owner      text NOT NULL,                -- the user: the token's "sub"
    created_by text NOT NULL,                -- the agent: the token's "act.sub"
    title      text NOT NULL,
    body       text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX notes_owner ON notes (owner, id DESC);

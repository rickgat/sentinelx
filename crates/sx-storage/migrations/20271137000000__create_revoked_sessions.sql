-- Durable logout: ids that must no longer be accepted.
--
-- Holds revoked session ids (`sid`), revoked token ids (`jti`) and redeemed
-- refresh tokens (`refresh:<jti>`). Rows are useless once the longest-lived
-- token that could carry the id has expired, so each carries `expires_at` and
-- is purged after it.
--
-- No tenant column and no RLS: the lookup happens while a token is being
-- authenticated, before any tenant context exists. Ids are random UUIDs and
-- the table holds nothing else.

CREATE TABLE revoked_sessions (
    id          TEXT        PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 256),
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL
);

CREATE INDEX revoked_sessions_expiry_idx ON revoked_sessions (expires_at);

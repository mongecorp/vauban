-- VFR-21 (V-S), SAD §4.6.7: a session pending its second factor, kept apart from sessions so
-- nothing that reads a session ever finds one; and TOTP factors, their secrets sealed under the
-- keyring key each names.
CREATE TABLE pending_session (
    identifier_hash bytea       PRIMARY KEY,
    principal_id    uuid        NOT NULL REFERENCES principal (id) ON DELETE CASCADE,
    created_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE totp_factor (
    id             uuid        PRIMARY KEY,
    principal_id   uuid        NOT NULL REFERENCES principal (id) ON DELETE CASCADE,
    key_id         text        NOT NULL,
    sealed_secret  bytea       NOT NULL,
    last_used_step bigint,
    enrolled_at    timestamptz
);

CREATE INDEX totp_factor_principal ON totp_factor (principal_id);
CREATE UNIQUE INDEX totp_factor_awaiting ON totp_factor (principal_id) WHERE enrolled_at IS NULL;
CREATE INDEX totp_factor_key ON totp_factor (key_id);

GRANT SELECT, INSERT, DELETE ON pending_session TO vauban_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON totp_factor TO vauban_app;

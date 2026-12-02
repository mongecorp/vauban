-- SAD §4.6.6: a principal first seen through an identity provider is keyed by (issuer, subject),
-- and a sign-in through it is bound to its browser by a single-use state until it returns.
CREATE TABLE provider_identity (
    principal_id uuid PRIMARY KEY REFERENCES principal (id) ON DELETE CASCADE,
    issuer       text NOT NULL,
    subject      text NOT NULL,
    UNIQUE (issuer, subject)
);

CREATE TABLE provider_sign_in (
    state_hash    bytea       PRIMARY KEY,
    nonce         text        NOT NULL,
    pkce_verifier text        NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now()
);

GRANT SELECT, INSERT ON provider_identity TO vauban_app;
GRANT SELECT, INSERT, DELETE ON provider_sign_in TO vauban_app;

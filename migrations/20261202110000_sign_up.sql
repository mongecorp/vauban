-- VADR-025, VADR-030: sign-up is open while this one row exists, naming the administrator who
-- opened it; each request is a pre-activated principal with its chosen password, until reviewed.
CREATE TABLE sign_up (
    id        smallint PRIMARY KEY CHECK (id = 1),
    opened_by uuid     NOT NULL REFERENCES principal (id)
);

CREATE TABLE sign_up_request (
    principal_id uuid        PRIMARY KEY REFERENCES principal (id) ON DELETE CASCADE,
    requested_at timestamptz NOT NULL DEFAULT now()
);

GRANT SELECT, INSERT, UPDATE, DELETE ON sign_up TO vauban_app;
GRANT SELECT, INSERT, DELETE ON sign_up_request TO vauban_app;

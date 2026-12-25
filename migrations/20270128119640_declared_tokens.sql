-- A token a service account takes from the Secret its declaration names. One no longer declared ends
-- within a day: `expires_at` is brought forward, so that every version refuses it from then on, and
-- `first_expires_at` keeps the end it had, for when it is declared again before that.
ALTER TABLE token ADD COLUMN is_declared boolean NOT NULL DEFAULT false;
ALTER TABLE token ADD COLUMN first_expires_at timestamptz NULL;
GRANT UPDATE (is_declared, expires_at, first_expires_at) ON token TO vauban_app;

-- When each upload in progress last received bytes: one left idle past a day is cancelled.
ALTER TABLE upload_session ADD COLUMN touched_at timestamptz NOT NULL DEFAULT now();

GRANT UPDATE (touched_at) ON upload_session TO vauban_app;

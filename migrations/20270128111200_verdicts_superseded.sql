-- Since when a verdict is kept: one superseded long enough can no longer be current, and goes.
ALTER TABLE verdict ADD COLUMN kept_at timestamptz NOT NULL DEFAULT now();
GRANT DELETE ON verdict TO vauban_app;

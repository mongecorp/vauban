ALTER TABLE principal ADD COLUMN is_declared boolean NOT NULL DEFAULT false;
GRANT UPDATE (is_declared) ON principal TO vauban_app;

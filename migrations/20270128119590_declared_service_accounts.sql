-- #1573: the service accounts the access declaration lists, which it alone takes out of use.
ALTER TABLE principal ADD COLUMN is_declared boolean NOT NULL DEFAULT false;
GRANT UPDATE (is_declared) ON principal TO vauban_app;

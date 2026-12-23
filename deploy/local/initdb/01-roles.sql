-- Development passwords only.

CREATE ROLE vauban_migration    LOGIN PASSWORD 'migration_pw';  -- DDL
CREATE ROLE vauban_app          LOGIN PASSWORD 'app_pw';        -- domain R/W, no DDL
CREATE ROLE vauban_audit_writer LOGIN PASSWORD 'audit_pw';      -- INSERT + SELECT only

CREATE SCHEMA vauban AUTHORIZATION vauban_migration;

ALTER ROLE vauban_migration    SET search_path = vauban;
ALTER ROLE vauban_app          SET search_path = vauban;
ALTER ROLE vauban_audit_writer SET search_path = vauban;

GRANT USAGE ON SCHEMA vauban TO vauban_app;

-- The budget specs write out what they load before they measure.
GRANT pg_checkpoint TO vauban_migration;

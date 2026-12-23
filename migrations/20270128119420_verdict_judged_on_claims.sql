-- A verdict judged on a signed SBOM's claims is found only while the advisory set it was judged
-- in is the one in force: no matching moves its key when the advisories change.
ALTER TABLE verdict ADD COLUMN is_judged_on_claims boolean NOT NULL DEFAULT false;
GRANT UPDATE (is_judged_on_claims) ON verdict TO vauban_app;

-- The signed SBOM standing in for a composition Vauban could not read, as a refusal names it.
ALTER TABLE denial ADD COLUMN supplied jsonb;

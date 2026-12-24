-- The provenance revision of a supplied SBOM last announced for its subjects, so a signature
-- delivered again announces nothing.
ALTER TABLE supplied_sbom ADD COLUMN announced_revision bigint;

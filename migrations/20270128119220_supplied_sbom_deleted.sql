-- When a supplied SBOM was found held by no repository any more; NULL while it is held. Kept rather
-- than removed, so a delivery replayed finds it already marked and announces nothing.
ALTER TABLE supplied_sbom ADD COLUMN deleted_at timestamptz;

-- Every change of holdings asks which subjects an SBOM is supplied for.
CREATE INDEX supplied_sbom_by_sbom ON supplied_sbom (sbom_digest);

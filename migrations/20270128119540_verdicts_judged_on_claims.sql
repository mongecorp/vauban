-- no-transaction
-- The verdicts judged on a supplied SBOM, found by where and what they judge. Built while pulls go on.
CREATE INDEX CONCURRENTLY IF NOT EXISTS verdict_judged_on_claims
    ON verdict (repository, artefact_digest) WHERE is_judged_on_claims;

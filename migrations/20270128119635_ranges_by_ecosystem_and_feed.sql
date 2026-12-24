-- no-transaction
-- The ecosystems each feed files advisories under, for what is compared. Built while pulls go on.
CREATE INDEX CONCURRENTLY IF NOT EXISTS advisory_range_ecosystem_feed
    ON advisory_range (ecosystem, feed);

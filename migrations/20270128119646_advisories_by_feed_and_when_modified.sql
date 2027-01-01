-- no-transaction
-- The same, within one feed.
CREATE INDEX CONCURRENTLY IF NOT EXISTS advisory_by_feed_and_modified ON advisory (feed, modified, id);

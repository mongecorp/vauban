-- An advisory withdrawn before a withdrawal cleared its ranges keeps them, and its findings with
-- them. Its ranges go, and it is marked changed in an advisory set, so that the next match takes
-- its findings away as it does for any withdrawal.
LOCK TABLE advisory_set IN SHARE ROW EXCLUSIVE MODE;
-- A sync batch holds its open set FOR SHARE until it commits, and locks an advisory before its
-- ranges: waiting for it here keeps the two from taking those locks in opposite orders.
SELECT version FROM advisory_set WHERE committed_at IS NULL FOR UPDATE;

CREATE TEMPORARY TABLE withdrawn_with_ranges ON COMMIT DROP AS
SELECT DISTINCT advisory.feed, advisory.id
  FROM advisory
  JOIN advisory_range
    ON advisory_range.feed = advisory.feed AND advisory_range.advisory_id = advisory.id
 WHERE advisory.document ? 'withdrawn';

-- The set a sync would record into: the one left open, else a new one, committed below.
CREATE TEMPORARY TABLE clearing_set ON COMMIT DROP AS
SELECT coalesce(open.version, next.version) AS version, open.version IS NULL AS is_opened_here
  FROM (SELECT (SELECT version FROM advisory_set WHERE committed_at IS NULL
                 ORDER BY version LIMIT 1) AS version) AS open,
       (SELECT coalesce(max(version), 0) + 1 AS version FROM advisory_set) AS next
 WHERE EXISTS (SELECT 1 FROM withdrawn_with_ranges);

INSERT INTO advisory_set (version)
SELECT version FROM clearing_set WHERE is_opened_here;

DELETE FROM advisory_range
 USING withdrawn_with_ranges
 WHERE advisory_range.feed = withdrawn_with_ranges.feed
   AND advisory_range.advisory_id = withdrawn_with_ranges.id;

UPDATE advisory
   SET changed_in_set = (SELECT version FROM clearing_set), changed_at = clock_timestamp()
  FROM withdrawn_with_ranges
 WHERE advisory.feed = withdrawn_with_ranges.feed AND advisory.id = withdrawn_with_ranges.id;

-- A set a sync left open is committed by that sync; one opened here is committed here.
UPDATE advisory_set
   SET committed_at = now()
  FROM clearing_set
 WHERE advisory_set.version = clearing_set.version AND clearing_set.is_opened_here;

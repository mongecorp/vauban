-- When a remote's upstream was last reached, and when it last failed, each written only
-- when that changes; a remote failing since it was last reached serves what it already holds.
ALTER TABLE repository ADD COLUMN upstream_reached_at timestamptz;
ALTER TABLE repository ADD COLUMN upstream_failed_at timestamptz;

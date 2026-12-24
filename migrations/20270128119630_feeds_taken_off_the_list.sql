-- Whether a feed is on the list `maintain` syncs. One taken off it keeps its advisories, and what was
-- found by them, but no longer counts in how old the advisories are nor in what is compared.
ALTER TABLE feed ADD COLUMN is_synced boolean NOT NULL DEFAULT true;

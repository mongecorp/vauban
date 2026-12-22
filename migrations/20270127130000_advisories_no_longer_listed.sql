-- The advisory set in which a complete sync of its feed no longer listed an advisory: null while
-- the feed lists it.
ALTER TABLE advisory ADD COLUMN unlisted_in_set bigint NULL;

-- VFR-6: a repository designated as released keeps every tag where it was first set.
ALTER TABLE repository ADD COLUMN is_immutable boolean NOT NULL DEFAULT false;

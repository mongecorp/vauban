-- The signature algorithms a repository accepts, where its trust narrowed them; NULL accepts every one
-- Vauban verifies. The release before this one accepts them all.
ALTER TABLE trust_policy ADD COLUMN algorithms text[];

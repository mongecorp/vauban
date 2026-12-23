-- The workflows a repository trusts on any version tag, apart from the signers it trusts by exact
-- identity: the release before this one reads the latter alone, and trusts no workflow.
ALTER TABLE trust_policy ADD COLUMN workflows jsonb NOT NULL DEFAULT '[]';

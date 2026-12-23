-- The kind of rule a refusal comes from. A denial kept before this, or by an earlier release during
-- the rollout, is NULL, and is told from what it holds.
ALTER TABLE denial ADD COLUMN rule_kind text NULL;

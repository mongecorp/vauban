-- Why a licence rule refused a component: a licence not allowed, as read, or one undetermined.
-- A denial kept before this, or by an earlier release during the rollout, is NULL.
ALTER TABLE denial ADD COLUMN licence jsonb NULL;

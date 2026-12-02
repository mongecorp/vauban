-- When a session completed its second step, for a fresh proof.
ALTER TABLE session ADD COLUMN second_step_at timestamptz;

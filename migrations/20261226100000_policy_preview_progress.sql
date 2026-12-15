-- When a preview still being judged last advanced, so one whose pages keep failing reads as
-- stalled. The default keeps an insert from the previous release valid.
ALTER TABLE policy_preview ADD COLUMN progressed_at timestamptz NOT NULL DEFAULT now();

UPDATE policy_preview SET progressed_at = started_at;

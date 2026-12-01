-- VFR-6: retention by age and by count, and a storage quota, per repository.
ALTER TABLE repository ADD COLUMN keep_days integer CHECK (keep_days >= 0);
ALTER TABLE repository ADD COLUMN keep_last integer CHECK (keep_last >= 0);
ALTER TABLE repository ADD COLUMN quota_bytes bigint CHECK (quota_bytes >= 0);

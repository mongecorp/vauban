-- The audit view filters by actor, by repository and by event, newest first; each index
-- is created on every monthly partition, present and future.
CREATE INDEX audit_record_actor ON audit_record (actor, recorded_at);
CREATE INDEX audit_record_repository ON audit_record (repository, recorded_at);
CREATE INDEX audit_record_code ON audit_record (code, recorded_at);

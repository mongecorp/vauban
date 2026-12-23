-- The algorithms a verified signature rests on: its key's, and, where an entry of a transparency log
-- vouched for it, the log's. A row kept before this has neither until it is read again.
ALTER TABLE signature_fact
    ADD COLUMN key_algorithm text,
    ADD COLUMN log_algorithm text;
ALTER TABLE provenance_claim
    ADD COLUMN key_algorithm text,
    ADD COLUMN log_algorithm text;
ALTER TABLE key_signature_fact
    ADD COLUMN key_algorithm text;

GRANT UPDATE (key_algorithm, log_algorithm) ON signature_fact TO vauban_app;
GRANT UPDATE (key_algorithm, log_algorithm) ON provenance_claim TO vauban_app;
GRANT UPDATE (key_algorithm) ON key_signature_fact TO vauban_app;

-- `maintain` reads again what is attached to images, so the signatures kept before take theirs.
DELETE FROM attached_reading;

-- 4.8: who moved a tag, by reference (VFR-23). Moves recorded before principals existed have none.
ALTER TABLE tag_move ADD COLUMN moved_by uuid;

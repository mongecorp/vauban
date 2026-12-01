-- A blob's size, recorded by custody as it stores the bytes, so a quota can be counted.
ALTER TABLE blob ADD COLUMN size bigint CHECK (size >= 0);

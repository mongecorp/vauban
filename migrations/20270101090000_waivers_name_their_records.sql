-- A waiver keeps the records its advisory named when it was granted, which the findings it covers
-- carry. A waiver kept before named only the id it was asked for, as its records.
ALTER TABLE waiver ADD COLUMN records text[];
UPDATE waiver SET records = ARRAY[advisory];

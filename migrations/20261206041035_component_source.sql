-- D-19: the source package a component was built from, where distribution advisories are keyed.
ALTER TABLE component ADD COLUMN source text;

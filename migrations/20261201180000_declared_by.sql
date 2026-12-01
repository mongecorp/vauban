-- VADR-028: a repository reached below a declared remote answers to the declared one's grants.
ALTER TABLE repository ADD COLUMN declared_by uuid REFERENCES repository (id);

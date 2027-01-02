-- crates.io advisories imported before Vauban compared Rust crates were matched with nothing: the
-- rebuild requested here, answered by `vauban maintain`, finds them in the artefacts already held.
INSERT INTO findings_rebuild DEFAULT VALUES;

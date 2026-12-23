-- What a verdict was judged on of the indexes listing its artefact: the SHA-256 of their digests
-- and provenance revisions, '' where none lists it. A verdict is found only under the same.
ALTER TABLE verdict ADD COLUMN signing_indexes text NOT NULL DEFAULT '';
GRANT UPDATE (signing_indexes) ON verdict TO vauban_app;

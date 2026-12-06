-- VFR-10: a reverse lookup reads the index alone and in order, never the table laid out by
-- artefact (SAD §10.3, ladder step 1).
CREATE INDEX artefact_component_reverse ON artefact_component (component_id, artefact_digest, path);

-- A component without its qualifiers, and a package without its version.
CREATE INDEX component_identity ON component (split_part(purl, '?', 1));
CREATE INDEX component_package ON component (split_part(purl, '@', 1));

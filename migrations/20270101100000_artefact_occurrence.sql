-- Where each component occurs, as composition publishes it to the contexts that fan findings out
-- over every artefact: read through this view only, never through the tables behind it.
CREATE VIEW artefact_occurrence AS
SELECT occurrence.component_id, occurrence.artefact_digest, occurrence.path, component.purl
  FROM artefact_component AS occurrence
  JOIN component ON component.id = occurrence.component_id;

GRANT SELECT ON artefact_occurrence TO vauban_app;

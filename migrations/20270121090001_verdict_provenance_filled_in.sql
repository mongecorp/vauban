-- A verdict kept before stands: no rule could judge by provenance until now.
UPDATE verdict v SET provenance_revision = r.revision
  FROM provenance_recorded r WHERE r.artefact_digest = v.artefact_digest;

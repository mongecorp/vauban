-- The signature, provenance and age rules judge every type of artefact: an artefact nothing
-- composes is judged again on its next pull, as a verdict lost is.
DELETE FROM verdict WHERE state = 'unevaluable' AND reason = 'composition_unknown';

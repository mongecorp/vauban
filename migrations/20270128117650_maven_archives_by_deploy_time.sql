-- The artefacts list reads releases' main archives newest deployment first, a page at a time.
CREATE INDEX maven_file_held_deployed_at ON maven_file (deployed_at DESC)
    WHERE held_artefact_id IS NOT NULL;

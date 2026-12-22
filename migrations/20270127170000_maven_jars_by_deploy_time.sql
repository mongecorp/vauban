-- The artefacts list reads releases' main jars newest deployment first, a page at a time.
CREATE INDEX maven_file_main_jar_deployed_at ON maven_file (deployed_at DESC)
    WHERE classifier = '' AND extension = 'jar';

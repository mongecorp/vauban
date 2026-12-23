-- The plugins a remote Maven repository read last from its upstream's group metadata, by prefix.
ALTER TABLE remote_maven_versions ADD COLUMN plugins jsonb NOT NULL DEFAULT '[]';

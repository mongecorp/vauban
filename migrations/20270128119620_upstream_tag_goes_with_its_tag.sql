-- What a remote learnt of a tag's upstream goes with the tag: one deleted and fetched again starts
-- with nothing known.
DELETE FROM upstream_tag
 WHERE NOT EXISTS (SELECT 1 FROM tag
                    WHERE tag.repository_id = upstream_tag.repository_id
                      AND tag.name = upstream_tag.tag);

ALTER TABLE upstream_tag
    ADD FOREIGN KEY (repository_id, tag) REFERENCES tag (repository_id, name) ON DELETE CASCADE;

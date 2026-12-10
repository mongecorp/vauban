-- Waivers now cover findings only under the authority that granted them. Where a live waiver
-- reached beyond it, a new waiver-set version, so no verdict judged under the earlier rule is
-- served again.
INSERT INTO waiver_set (version)
SELECT next.version FROM (SELECT coalesce(max(version), 0) + 1 AS version FROM waiver_set) AS next
WHERE EXISTS (
    SELECT 1 FROM waiver w
    WHERE w.revoked_at IS NULL AND w.lapsed_at IS NULL AND w.expires_at > now()
      AND (w.scope IN ('component', 'artefact', 'finding')
           OR NOT EXISTS (SELECT 1 FROM repository r
                          WHERE r.name = w.repository
                            AND coalesce(r.declared_by, r.id) = w.authority))
);

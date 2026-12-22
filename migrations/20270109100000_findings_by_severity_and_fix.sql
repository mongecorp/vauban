-- #624: the advisories of a severity, and those a fix is published for, without reading every
-- finding.
CREATE INDEX finding_stated_severity ON finding (severity, feed, advisory_id)
    WHERE severity IS NOT NULL;
CREATE INDEX finding_fixed ON finding (feed, advisory_id) WHERE fixed_version IS NOT NULL;

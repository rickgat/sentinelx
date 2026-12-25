-- `findings` dropped the CVSS score, CVE link and structured metadata a
-- finding was raised with, so risk scoring and reports lost them whenever
-- the database backed the platform. `assets.criticality` already exists.
ALTER TABLE findings
    ADD COLUMN IF NOT EXISTS cvss     DOUBLE PRECISION CHECK (cvss BETWEEN 0 AND 10),
    ADD COLUMN IF NOT EXISTS cve_id   TEXT CHECK (length(cve_id) <= 64),
    ADD COLUMN IF NOT EXISTS metadata JSONB;

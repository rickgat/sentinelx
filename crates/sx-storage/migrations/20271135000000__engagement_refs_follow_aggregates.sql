-- Point engagement foreign keys at the table engagements are written to.
--
-- Engagements live in `engagement_aggregates`, but `assets`, `findings` and
-- `bas_approvals` still referenced the original `engagements` table, which
-- nothing writes any more. Every insert failed its foreign key, so assets and
-- findings produced by a pentest were silently dropped.
--
-- NOT VALID: new rows are checked; rows that predate this migration and point
-- at the old table are kept as they are.

ALTER TABLE assets DROP CONSTRAINT IF EXISTS assets_engagement_id_fkey;
ALTER TABLE assets
    ADD CONSTRAINT assets_engagement_aggregate_fkey
    FOREIGN KEY (tenant_id, engagement_id)
    REFERENCES engagement_aggregates (tenant_id, engagement_id)
    ON DELETE CASCADE NOT VALID;

ALTER TABLE findings DROP CONSTRAINT IF EXISTS findings_engagement_id_fkey;
ALTER TABLE findings
    ADD CONSTRAINT findings_engagement_aggregate_fkey
    FOREIGN KEY (tenant_id, engagement_id)
    REFERENCES engagement_aggregates (tenant_id, engagement_id)
    ON DELETE CASCADE NOT VALID;

ALTER TABLE bas_approvals DROP CONSTRAINT IF EXISTS bas_approvals_engagement_id_fkey;
ALTER TABLE bas_approvals
    ADD CONSTRAINT bas_approvals_engagement_aggregate_fkey
    FOREIGN KEY (tenant_id, engagement_id)
    REFERENCES engagement_aggregates (tenant_id, engagement_id)
    ON DELETE CASCADE NOT VALID;

-- The engagement -> tenant resolver read the same abandoned table.
CREATE OR REPLACE FUNCTION sx_resolve_engagement_tenant(engagement UUID)
RETURNS UUID
LANGUAGE sql
SECURITY DEFINER
SET search_path = public
AS $$
    SELECT tenant_id FROM engagement_aggregates WHERE engagement_id = engagement LIMIT 1;
$$;

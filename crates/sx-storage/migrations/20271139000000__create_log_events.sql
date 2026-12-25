-- Ingested, OCSF-normalised log events. They lived in a per-process ring
-- buffer, so a restart emptied the log view and threat hunting had nothing
-- to query. The writer keeps the newest events per tenant.
CREATE TABLE log_events (
    seq         BIGINT      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id   UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    event       JSONB       NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX log_events_recent_idx ON log_events (tenant_id, seq DESC);

ALTER TABLE log_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE log_events FORCE  ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation_log_events
    ON log_events
    USING       (tenant_id = app_current_tenant())
    WITH CHECK  (tenant_id = app_current_tenant());

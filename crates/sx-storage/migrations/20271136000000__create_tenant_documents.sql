-- Durable home for small per-tenant records that were kept in process memory
-- (scan history, BAS run history, report schedules, compliance evidence,
-- integration settings, ...) and therefore vanished on restart.
--
-- One row per record: `kind` names the record type, `id` is unique within
-- (tenant, kind), `body` is the record serialised losslessly as JSON.

CREATE TABLE tenant_documents (
    tenant_id   UUID        NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    kind        TEXT        NOT NULL CHECK (length(kind) BETWEEN 1 AND 64),
    id          TEXT        NOT NULL CHECK (length(id) BETWEEN 1 AND 512),
    body        JSONB       NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, kind, id)
);

CREATE INDEX tenant_documents_recent_idx
    ON tenant_documents (tenant_id, kind, created_at DESC);

ALTER TABLE tenant_documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_documents FORCE  ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation_tenant_documents
    ON tenant_documents
    USING       (tenant_id = app_current_tenant())
    WITH CHECK  (tenant_id = app_current_tenant());

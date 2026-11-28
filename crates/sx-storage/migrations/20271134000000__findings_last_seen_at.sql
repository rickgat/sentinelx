-- Re-observation timestamp for findings.
--
-- Scanners that re-derive an already-persisted finding (e.g. a re-run
-- pentest, whose finding ids are deterministic) advance this column instead
-- of inserting a duplicate. It is deliberately separate from
-- `triaged_at` / `resolved_at` so marking a finding as seen again never
-- touches the operator's triage state. NULL means "never re-observed"; the
-- read path then falls back to the lifecycle-derived last-seen value.
--
-- `IF NOT EXISTS` keeps the migration idempotent against databases where the
-- column was added out-of-band.

ALTER TABLE findings ADD COLUMN IF NOT EXISTS last_seen_at TIMESTAMPTZ;

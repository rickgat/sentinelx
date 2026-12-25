-- Unblock fresh installs: move the superseded WebAuthn / SCIM tables aside.
--
-- `webauthn_credentials` and `scim_tokens` were each created twice: first in a
-- column-per-field shape (20270101001202, 20270101000200) and again in the
-- JSONB-aggregate shape the adapters use (20271123000000, 20271124000000). The
-- second CREATE TABLE failed on every empty database, so the service could not
-- boot against a new Postgres.
--
-- The legacy tables are renamed, never dropped, so no row can be lost. A table
-- that already has the `aggregate` column is the current shape and is left
-- alone, which makes this a no-op on databases that are past the collision.

DO $$
DECLARE
    legacy TEXT;
BEGIN
    FOREACH legacy IN ARRAY ARRAY['webauthn_credentials', 'scim_tokens'] LOOP
        IF to_regclass('public.' || legacy) IS NOT NULL
           AND NOT EXISTS (
               SELECT 1 FROM information_schema.columns
               WHERE table_schema = 'public'
                 AND table_name = legacy
                 AND column_name = 'aggregate')
        THEN
            EXECUTE format('ALTER TABLE public.%I RENAME TO %I', legacy, legacy || '_legacy');
        END IF;
    END LOOP;
END
$$;

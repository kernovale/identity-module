-- Run by the migration role after every identity migration. Idempotent.
-- psql variable: runtime. DML only, no DDL, no migration history access.
BEGIN;
-- Concurrent pipelines would otherwise fail with "tuple concurrently updated".
SELECT pg_advisory_xact_lock(hashtext('kernovale.identity.grants'));
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA identity TO :"runtime";
-- Security events are append-only for the application; purge is a separate job.
REVOKE UPDATE, DELETE ON identity.security_events FROM :"runtime";
REVOKE ALL ON identity._prisma_migrations FROM :"runtime";
COMMIT;

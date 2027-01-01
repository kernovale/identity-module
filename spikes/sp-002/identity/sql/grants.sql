-- Run by the migration role after every identity migration. Idempotent.
-- psql variable: runtime. Each right is listed, so a new table starts read-only.
-- Deleting accounts, sessions and history belongs to a separate maintenance role.
BEGIN;
-- Concurrent pipelines would otherwise fail with "tuple concurrently updated".
SELECT pg_advisory_xact_lock(hashtext('kernovale.identity.grants'));
REVOKE ALL ON ALL TABLES IN SCHEMA identity FROM :"runtime";
GRANT SELECT ON ALL TABLES IN SCHEMA identity TO :"runtime";
REVOKE ALL ON identity._prisma_migrations FROM :"runtime";
GRANT INSERT, UPDATE ON
  identity.accounts, identity.email_change_requests, identity.sessions, identity.refresh_tokens,
  identity.authentication_challenges, identity.oidc_transactions, identity.security_action_tokens,
  identity.reauthentication_grants, identity.recovery_code_batches, identity.recovery_codes,
  identity.rate_limit_buckets, identity.outbox_messages TO :"runtime";
GRANT INSERT, UPDATE, DELETE ON
  identity.account_email_claims, identity.password_credentials, identity.external_identities,
  identity.mfa_authenticators, identity.authentication_lockouts TO :"runtime";
GRANT INSERT, DELETE ON identity.account_roles, identity.role_permissions TO :"runtime";
-- Runtime creates custom roles only: type and protected keep their defaults, code never changes.
GRANT INSERT (role_id, code, status, name, description, created_at, updated_at),
      UPDATE (status, name, description, updated_at) ON identity.roles TO :"runtime";
-- SELECT ... FOR UPDATE needs UPDATE. The check allows one value only, so nothing can change.
GRANT UPDATE ON identity.authorization_gate TO :"runtime";
-- Append-only. The permission catalog is deployed, so runtime can only read it.
GRANT INSERT ON identity.security_events TO :"runtime";
COMMIT;

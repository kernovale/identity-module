-- Run by `identity-migrate` after every migration, as the migration role. Idempotent.
-- psql variables: runtime, maintenance. Each right is listed, so a new table starts without access.
BEGIN;
-- Concurrent pipelines would otherwise fail with "tuple concurrently updated".
SELECT pg_advisory_xact_lock(hashtext('kernovale.identity.grants'));
REVOKE ALL ON ALL TABLES IN SCHEMA identity FROM PUBLIC, :"runtime", :"maintenance";

-- API and worker. Not the migration history and not the authorization gate.
GRANT SELECT ON
  identity.accounts, identity.account_email_claims, identity.password_credentials, identity.security_action_tokens,
  identity.roles, identity.permissions, identity.account_roles, identity.role_permissions,
  identity.rate_limit_buckets, identity.rate_limit_attempts, identity.security_events, identity.outbox_messages,
  identity.sessions, identity.refresh_tokens, identity.familiar_devices, identity.authentication_lockouts, identity.rejection_counts TO :"runtime";
GRANT INSERT, UPDATE ON
  identity.accounts, identity.security_action_tokens, identity.rate_limit_buckets, identity.rate_limit_attempts,
  identity.outbox_messages, identity.sessions, identity.refresh_tokens, identity.authentication_lockouts, identity.rejection_counts TO :"runtime";
GRANT INSERT, UPDATE, DELETE ON identity.account_email_claims, identity.password_credentials, identity.familiar_devices TO :"runtime";
GRANT INSERT ON identity.account_roles, identity.security_events TO :"runtime";

-- The scheduled cleanup job. It sees only the columns it needs to choose rows.
GRANT DELETE ON
  identity.accounts, identity.security_action_tokens, identity.rate_limit_buckets, identity.rate_limit_attempts,
  identity.security_events, identity.outbox_messages, identity.sessions, identity.familiar_devices, identity.rejection_counts TO :"maintenance";
GRANT SELECT (account_id, created_at, activated_at) ON identity.accounts TO :"maintenance";
GRANT SELECT (token_id, expires_at) ON identity.security_action_tokens TO :"maintenance";
GRANT SELECT (ctid, window_end) ON identity.rate_limit_buckets TO :"maintenance";
GRANT SELECT (ctid, expires_at) ON identity.rate_limit_attempts TO :"maintenance";
GRANT SELECT (event_id, occurred_at) ON identity.security_events TO :"maintenance";
GRANT SELECT (message_id, status, completed_at) ON identity.outbox_messages TO :"maintenance";
GRANT SELECT (session_id, idle_expires_at) ON identity.sessions TO :"maintenance";
GRANT SELECT (device_id, expires_at) ON identity.familiar_devices TO :"maintenance";
GRANT SELECT (event_type, scope, minute) ON identity.rejection_counts TO :"maintenance";
COMMIT;

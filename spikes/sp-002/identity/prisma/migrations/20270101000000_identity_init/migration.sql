-- CANDIDATE physical schema for docs/DATA_MODEL.md, validated by SP-002 and SP-003.
-- Not a released migration. Every object is schema-qualified so the result never
-- depends on search_path. The Host creates the schema and roles beforehand.
-- Prisma does not wrap migrations in a transaction, so each file does it itself.
BEGIN;

-- 1. accounts
CREATE TABLE identity.accounts (
  account_id       uuid        NOT NULL CONSTRAINT accounts_pkey PRIMARY KEY,
  status           text        NOT NULL,
  display_name     text,
  avatar_url       text,
  security_version integer     NOT NULL DEFAULT 1,
  created_at       timestamptz NOT NULL,
  updated_at       timestamptz NOT NULL,
  deleted_at       timestamptz,
  CONSTRAINT accounts_status_check CHECK (status IN ('PENDING_VERIFICATION', 'ACTIVE', 'SUSPENDED', 'DELETED')),
  CONSTRAINT accounts_security_version_check CHECK (security_version > 0),
  CONSTRAINT accounts_deleted_check CHECK ((status = 'DELETED') = (deleted_at IS NOT NULL))
);
CREATE INDEX accounts_status_created_idx ON identity.accounts (status, created_at);

-- 3. email_change_requests (before claims, which reference it)
CREATE TABLE identity.email_change_requests (
  request_id              uuid        NOT NULL CONSTRAINT email_change_requests_pkey PRIMARY KEY,
  account_id              uuid        NOT NULL CONSTRAINT email_change_requests_account_fkey REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
  target_normalized_email text        COLLATE "C" NOT NULL,
  target_original_email   text        NOT NULL,
  status                  text        NOT NULL,
  security_version        integer     NOT NULL,
  requested_at            timestamptz NOT NULL,
  verified_at             timestamptz,
  eligible_at             timestamptz,
  expires_at              timestamptz NOT NULL,
  finished_at             timestamptz,
  CONSTRAINT email_change_requests_account_key UNIQUE (request_id, account_id),
  CONSTRAINT email_change_requests_target_check CHECK (target_normalized_email = upper(target_normalized_email) AND target_normalized_email ~ '^[!-~]+$' AND octet_length(target_normalized_email) <= 254),
  CONSTRAINT email_change_requests_status_check CHECK (status IN ('PENDING', 'VERIFIED', 'COMPLETED', 'CANCELLED', 'EXPIRED')),
  CONSTRAINT email_change_requests_verified_check CHECK (status NOT IN ('VERIFIED', 'COMPLETED') OR (verified_at IS NOT NULL AND eligible_at IS NOT NULL)),
  CONSTRAINT email_change_requests_finished_check CHECK ((status IN ('COMPLETED', 'CANCELLED', 'EXPIRED')) = (finished_at IS NOT NULL))
);
CREATE UNIQUE INDEX email_change_requests_one_active_key ON identity.email_change_requests (account_id) WHERE status IN ('PENDING', 'VERIFIED');
CREATE INDEX email_change_requests_expiry_idx ON identity.email_change_requests (expires_at);
CREATE INDEX email_change_requests_due_idx ON identity.email_change_requests (status, eligible_at);

-- 2. account_email_claims
CREATE TABLE identity.account_email_claims (
  normalized_email        text        COLLATE "C" NOT NULL CONSTRAINT account_email_claims_pkey PRIMARY KEY,
  original_email          text        NOT NULL,
  account_id              uuid        NOT NULL CONSTRAINT account_email_claims_account_fkey REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
  claim_type              text        NOT NULL,
  email_change_request_id uuid,
  verified_at             timestamptz,
  expires_at              timestamptz,
  created_at              timestamptz NOT NULL,
  CONSTRAINT account_email_claims_request_fkey FOREIGN KEY (email_change_request_id, account_id) REFERENCES identity.email_change_requests (request_id, account_id),
  CONSTRAINT account_email_claims_type_check CHECK (claim_type IN ('CURRENT', 'RESERVED')),
  CONSTRAINT account_email_claims_normalized_check CHECK (normalized_email = upper(normalized_email) AND normalized_email ~ '^[!-~]+$' AND octet_length(normalized_email) BETWEEN 3 AND 254),
  CONSTRAINT account_email_claims_request_check CHECK ((claim_type = 'RESERVED') = (email_change_request_id IS NOT NULL)),
  CONSTRAINT account_email_claims_expiry_check CHECK (claim_type = 'CURRENT' OR expires_at IS NOT NULL)
);
CREATE UNIQUE INDEX account_email_claims_one_per_type_key ON identity.account_email_claims (account_id, claim_type);
CREATE INDEX account_email_claims_request_idx ON identity.account_email_claims (email_change_request_id);
CREATE INDEX account_email_claims_expiry_idx ON identity.account_email_claims (expires_at) WHERE expires_at IS NOT NULL;

-- 4. password_credentials
CREATE TABLE identity.password_credentials (
  account_id    uuid        NOT NULL CONSTRAINT password_credentials_pkey PRIMARY KEY CONSTRAINT password_credentials_account_fkey REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
  password_hash text        NOT NULL,
  revision      integer     NOT NULL DEFAULT 1,
  updated_at    timestamptz NOT NULL,
  CONSTRAINT password_credentials_phc_check CHECK (password_hash LIKE '$argon2id$%'),
  CONSTRAINT password_credentials_revision_check CHECK (revision > 0)
);

-- 5. external_identities
CREATE TABLE identity.external_identities (
  external_identity_id uuid        NOT NULL CONSTRAINT external_identities_pkey PRIMARY KEY,
  account_id           uuid        NOT NULL CONSTRAINT external_identities_account_fkey REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
  provider             text        NOT NULL,
  issuer               text        COLLATE "C" NOT NULL,
  subject              text        COLLATE "C" NOT NULL,
  linked_at            timestamptz NOT NULL,
  CONSTRAINT external_identities_issuer_subject_key UNIQUE (issuer, subject),
  CONSTRAINT external_identities_account_provider_key UNIQUE (account_id, provider),
  CONSTRAINT external_identities_provider_check CHECK (provider IN ('GOOGLE'))
);

-- 6. mfa_authenticators
CREATE TABLE identity.mfa_authenticators (
  authenticator_id    uuid        NOT NULL CONSTRAINT mfa_authenticators_pkey PRIMARY KEY,
  account_id          uuid        NOT NULL CONSTRAINT mfa_authenticators_account_fkey REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
  type                text        NOT NULL,
  status              text        NOT NULL,
  secret_ciphertext   bytea       NOT NULL,
  secret_key_id       text        NOT NULL,
  secret_nonce        bytea       NOT NULL,
  secret_tag          bytea       NOT NULL,
  last_used_time_step bigint,
  created_at          timestamptz NOT NULL,
  activated_at        timestamptz,
  expires_at          timestamptz,
  CONSTRAINT mfa_authenticators_type_check CHECK (type IN ('TOTP')),
  CONSTRAINT mfa_authenticators_status_check CHECK (status IN ('PENDING', 'ACTIVE')),
  CONSTRAINT mfa_authenticators_state_check CHECK (
    (status = 'ACTIVE' AND activated_at IS NOT NULL AND expires_at IS NULL)
    OR (status = 'PENDING' AND activated_at IS NULL AND expires_at IS NOT NULL)),
  CONSTRAINT mfa_authenticators_cipher_check CHECK (octet_length(secret_nonce) = 12 AND octet_length(secret_tag) = 16)
);
CREATE UNIQUE INDEX mfa_authenticators_one_per_status_key ON identity.mfa_authenticators (account_id, status);

-- 7. recovery_code_batches
CREATE TABLE identity.recovery_code_batches (
  batch_id   uuid        NOT NULL CONSTRAINT recovery_code_batches_pkey PRIMARY KEY,
  account_id uuid        NOT NULL CONSTRAINT recovery_code_batches_account_fkey REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
  status     text        NOT NULL,
  created_at timestamptz NOT NULL,
  revoked_at timestamptz,
  CONSTRAINT recovery_code_batches_status_check CHECK (status IN ('ACTIVE', 'REVOKED')),
  CONSTRAINT recovery_code_batches_revoked_check CHECK ((status = 'REVOKED') = (revoked_at IS NOT NULL))
);
CREATE UNIQUE INDEX recovery_code_batches_one_active_key ON identity.recovery_code_batches (account_id) WHERE status = 'ACTIVE';

-- 8. recovery_codes
CREATE TABLE identity.recovery_codes (
  code_id     uuid  NOT NULL CONSTRAINT recovery_codes_pkey PRIMARY KEY,
  batch_id    uuid  NOT NULL CONSTRAINT recovery_codes_batch_fkey REFERENCES identity.recovery_code_batches (batch_id) ON DELETE CASCADE,
  code_digest bytea NOT NULL,
  key_id      text  NOT NULL,
  consumed_at timestamptz,
  CONSTRAINT recovery_codes_batch_digest_key UNIQUE (batch_id, code_digest),
  CONSTRAINT recovery_codes_digest_check CHECK (octet_length(code_digest) = 32)
);

-- 13. sessions (before the records bound to a session)
CREATE TABLE identity.sessions (
  session_id           uuid        NOT NULL CONSTRAINT sessions_pkey PRIMARY KEY,
  account_id           uuid        NOT NULL CONSTRAINT sessions_account_fkey REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
  security_version     integer     NOT NULL,
  primary_method       text        NOT NULL,
  mfa_method           text,
  mfa_verified_at      timestamptz,
  created_at           timestamptz NOT NULL,
  last_activity_at     timestamptz NOT NULL,
  idle_timeout_seconds integer     NOT NULL,
  idle_expires_at      timestamptz NOT NULL,
  absolute_expires_at  timestamptz NOT NULL,
  revoked_at           timestamptz,
  revoked_reason       text,
  device_label         text,
  CONSTRAINT sessions_account_key UNIQUE (session_id, account_id),
  CONSTRAINT sessions_primary_method_check CHECK (primary_method IN ('PASSWORD', 'GOOGLE')),
  CONSTRAINT sessions_mfa_check CHECK ((mfa_method IS NULL) = (mfa_verified_at IS NULL) AND (mfa_method IS NULL OR mfa_method IN ('TOTP', 'RECOVERY_CODE'))),
  CONSTRAINT sessions_deadline_check CHECK (idle_timeout_seconds > 0 AND idle_expires_at <= absolute_expires_at AND created_at < absolute_expires_at),
  CONSTRAINT sessions_revoked_check CHECK ((revoked_at IS NULL) = (revoked_reason IS NULL))
);
CREATE INDEX sessions_active_account_idx ON identity.sessions (account_id, absolute_expires_at) WHERE revoked_at IS NULL;
CREATE INDEX sessions_absolute_expiry_idx ON identity.sessions (absolute_expires_at);

-- 14. refresh_tokens
CREATE TABLE identity.refresh_tokens (
  refresh_token_id  uuid        NOT NULL CONSTRAINT refresh_tokens_pkey PRIMARY KEY,
  session_id        uuid        NOT NULL CONSTRAINT refresh_tokens_session_fkey REFERENCES identity.sessions (session_id) ON DELETE CASCADE,
  token_digest      bytea       NOT NULL CONSTRAINT refresh_tokens_digest_key UNIQUE,
  previous_token_id uuid        CONSTRAINT refresh_tokens_previous_key UNIQUE,
  issued_at         timestamptz NOT NULL,
  consumed_at       timestamptz,
  revoked_at        timestamptz,
  CONSTRAINT refresh_tokens_session_token_key UNIQUE (session_id, refresh_token_id),
  CONSTRAINT refresh_tokens_same_family_fkey FOREIGN KEY (session_id, previous_token_id) REFERENCES identity.refresh_tokens (session_id, refresh_token_id),
  CONSTRAINT refresh_tokens_not_self_check CHECK (previous_token_id <> refresh_token_id),
  CONSTRAINT refresh_tokens_digest_check CHECK (octet_length(token_digest) = 32)
);
CREATE UNIQUE INDEX refresh_tokens_one_current_key ON identity.refresh_tokens (session_id) WHERE consumed_at IS NULL AND revoked_at IS NULL;
-- One family per session: only the first token has no predecessor.
CREATE UNIQUE INDEX refresh_tokens_one_root_key ON identity.refresh_tokens (session_id) WHERE previous_token_id IS NULL;

-- 9. authentication_challenges
CREATE TABLE identity.authentication_challenges (
  challenge_id     uuid        NOT NULL CONSTRAINT authentication_challenges_pkey PRIMARY KEY,
  account_id       uuid        NOT NULL CONSTRAINT authentication_challenges_account_fkey REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
  session_id       uuid,
  purpose          text        NOT NULL,
  stage            text        NOT NULL,
  token_digest     bytea       NOT NULL CONSTRAINT authentication_challenges_digest_key UNIQUE,
  security_version integer     NOT NULL,
  attempt_count    integer     NOT NULL DEFAULT 0,
  max_attempts     integer     NOT NULL,
  created_at       timestamptz NOT NULL,
  expires_at       timestamptz NOT NULL,
  consumed_at      timestamptz,
  CONSTRAINT authentication_challenges_session_fkey FOREIGN KEY (session_id, account_id) REFERENCES identity.sessions (session_id, account_id) ON DELETE CASCADE,
  CONSTRAINT authentication_challenges_digest_check CHECK (octet_length(token_digest) = 32),
  CONSTRAINT authentication_challenges_attempts_check CHECK (max_attempts > 0 AND attempt_count BETWEEN 0 AND max_attempts)
);
CREATE INDEX authentication_challenges_account_idx ON identity.authentication_challenges (account_id);
CREATE INDEX authentication_challenges_session_idx ON identity.authentication_challenges (session_id);
CREATE INDEX authentication_challenges_expiry_idx ON identity.authentication_challenges (expires_at);

-- 10. oidc_transactions
CREATE TABLE identity.oidc_transactions (
  transaction_id         uuid        NOT NULL CONSTRAINT oidc_transactions_pkey PRIMARY KEY,
  intent                 text        NOT NULL,
  account_id             uuid        CONSTRAINT oidc_transactions_account_fkey REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
  session_id             uuid,
  security_version       integer,
  state_digest           bytea       NOT NULL CONSTRAINT oidc_transactions_state_key UNIQUE,
  nonce_digest           bytea       NOT NULL,
  browser_binding_digest bytea       NOT NULL,
  verifier_ciphertext    bytea       NOT NULL,
  verifier_key_id        text        NOT NULL,
  verifier_nonce         bytea       NOT NULL,
  verifier_tag           bytea       NOT NULL,
  redirect_key           text        NOT NULL,
  created_at             timestamptz NOT NULL,
  expires_at             timestamptz NOT NULL,
  consumed_at            timestamptz,
  CONSTRAINT oidc_transactions_session_fkey FOREIGN KEY (session_id, account_id) REFERENCES identity.sessions (session_id, account_id) ON DELETE CASCADE,
  CONSTRAINT oidc_transactions_intent_check CHECK (intent IN ('LOGIN', 'LINK', 'REAUTH')),
  CONSTRAINT oidc_transactions_binding_check CHECK (
    (intent = 'LOGIN' AND account_id IS NULL AND session_id IS NULL AND security_version IS NULL)
    OR (intent <> 'LOGIN' AND account_id IS NOT NULL AND session_id IS NOT NULL AND security_version IS NOT NULL)),
  CONSTRAINT oidc_transactions_digest_check CHECK (octet_length(state_digest) = 32 AND octet_length(nonce_digest) = 32 AND octet_length(browser_binding_digest) = 32),
  CONSTRAINT oidc_transactions_cipher_check CHECK (octet_length(verifier_nonce) = 12 AND octet_length(verifier_tag) = 16)
);
CREATE INDEX oidc_transactions_account_idx ON identity.oidc_transactions (account_id);
CREATE INDEX oidc_transactions_session_idx ON identity.oidc_transactions (session_id);
CREATE INDEX oidc_transactions_expiry_idx ON identity.oidc_transactions (expires_at);

-- 11. security_action_tokens
CREATE TABLE identity.security_action_tokens (
  token_id                uuid        NOT NULL CONSTRAINT security_action_tokens_pkey PRIMARY KEY,
  account_id              uuid        NOT NULL CONSTRAINT security_action_tokens_account_fkey REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
  purpose                 text        NOT NULL,
  format                  text        NOT NULL,
  token_digest            bytea       NOT NULL,
  key_id                  text,
  target_normalized_email text        COLLATE "C",
  email_change_request_id uuid,
  security_version        integer     NOT NULL,
  attempt_count           integer     NOT NULL DEFAULT 0,
  max_attempts            integer     NOT NULL,
  created_at              timestamptz NOT NULL,
  expires_at              timestamptz NOT NULL,
  consumed_at             timestamptz,
  invalidated_at          timestamptz,
  CONSTRAINT security_action_tokens_request_fkey FOREIGN KEY (email_change_request_id, account_id) REFERENCES identity.email_change_requests (request_id, account_id) ON DELETE CASCADE,
  CONSTRAINT security_action_tokens_purpose_check CHECK (purpose IN ('EMAIL_VERIFICATION', 'PASSWORD_RESET', 'EMAIL_CHANGE_VERIFICATION', 'EMAIL_CHANGE_CANCELLATION')),
  CONSTRAINT security_action_tokens_target_check CHECK (
    CASE WHEN purpose IN ('EMAIL_CHANGE_VERIFICATION', 'EMAIL_CHANGE_CANCELLATION') THEN email_change_request_id IS NOT NULL AND target_normalized_email IS NULL
    ELSE email_change_request_id IS NULL AND target_normalized_email IS NOT NULL END),
  CONSTRAINT security_action_tokens_format_check CHECK ((format = 'LINK' AND key_id IS NULL) OR (format = 'OTP' AND key_id IS NOT NULL)),
  CONSTRAINT security_action_tokens_digest_check CHECK (octet_length(token_digest) = 32),
  CONSTRAINT security_action_tokens_attempts_check CHECK (max_attempts > 0 AND attempt_count BETWEEN 0 AND max_attempts)
);
-- OTP digests may legitimately collide across accounts; link digests may not.
CREATE UNIQUE INDEX security_action_tokens_link_digest_key ON identity.security_action_tokens (token_digest) WHERE format = 'LINK';
CREATE UNIQUE INDEX security_action_tokens_one_live_key ON identity.security_action_tokens (account_id, purpose) WHERE consumed_at IS NULL AND invalidated_at IS NULL;
CREATE INDEX security_action_tokens_request_idx ON identity.security_action_tokens (email_change_request_id);
CREATE INDEX security_action_tokens_expiry_idx ON identity.security_action_tokens (expires_at);

-- 12. reauthentication_grants
CREATE TABLE identity.reauthentication_grants (
  grant_id           uuid        NOT NULL CONSTRAINT reauthentication_grants_pkey PRIMARY KEY,
  account_id         uuid        NOT NULL,
  session_id         uuid        NOT NULL,
  token_digest       bytea       NOT NULL CONSTRAINT reauthentication_grants_digest_key UNIQUE,
  purpose            text        NOT NULL,
  target_fingerprint bytea       NOT NULL,
  target_key_id      text        NOT NULL,
  security_version   integer     NOT NULL,
  created_at         timestamptz NOT NULL,
  expires_at         timestamptz NOT NULL,
  consumed_at        timestamptz,
  CONSTRAINT reauthentication_grants_session_fkey FOREIGN KEY (session_id, account_id) REFERENCES identity.sessions (session_id, account_id) ON DELETE CASCADE,
  CONSTRAINT reauthentication_grants_digest_check CHECK (octet_length(token_digest) = 32 AND octet_length(target_fingerprint) = 32)
);
CREATE INDEX reauthentication_grants_session_idx ON identity.reauthentication_grants (session_id);
CREATE INDEX reauthentication_grants_expiry_idx ON identity.reauthentication_grants (expires_at);

-- 15. roles
CREATE TABLE identity.roles (
  role_id     uuid        NOT NULL CONSTRAINT roles_pkey PRIMARY KEY,
  code        text        COLLATE "C" NOT NULL CONSTRAINT roles_code_key UNIQUE,
  type        text        NOT NULL DEFAULT 'CUSTOM',
  protected   boolean     NOT NULL DEFAULT false,
  status      text        NOT NULL,
  name        text        NOT NULL,
  description text,
  created_at  timestamptz NOT NULL,
  updated_at  timestamptz NOT NULL,
  CONSTRAINT roles_code_check CHECK (code ~ '^[A-Z][A-Z0-9_]*$'),
  CONSTRAINT roles_type_check CHECK (type IN ('SYSTEM', 'CUSTOM') AND (NOT protected OR type = 'SYSTEM')),
  CONSTRAINT roles_status_check CHECK (status IN ('ACTIVE', 'RETIRED'))
);

-- 16. permissions
CREATE TABLE identity.permissions (
  permission_id uuid        NOT NULL CONSTRAINT permissions_pkey PRIMARY KEY,
  code          text        COLLATE "C" NOT NULL CONSTRAINT permissions_code_key UNIQUE,
  status        text        NOT NULL,
  description   text,
  created_at    timestamptz NOT NULL,
  updated_at    timestamptz NOT NULL,
  CONSTRAINT permissions_code_check CHECK (code ~ '^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*){2,}$'),
  CONSTRAINT permissions_status_check CHECK (status IN ('ACTIVE', 'RETIRED'))
);

-- 17. account_roles
CREATE TABLE identity.account_roles (
  account_id             uuid        NOT NULL CONSTRAINT account_roles_account_fkey REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
  role_id                uuid        NOT NULL CONSTRAINT account_roles_role_fkey REFERENCES identity.roles (role_id),
  assigned_at            timestamptz NOT NULL,
  assigned_by_account_id uuid,
  CONSTRAINT account_roles_pkey PRIMARY KEY (account_id, role_id)
);
CREATE INDEX account_roles_role_idx ON identity.account_roles (role_id);

-- 18. role_permissions
CREATE TABLE identity.role_permissions (
  role_id       uuid        NOT NULL CONSTRAINT role_permissions_role_fkey REFERENCES identity.roles (role_id),
  permission_id uuid        NOT NULL CONSTRAINT role_permissions_permission_fkey REFERENCES identity.permissions (permission_id),
  granted_at    timestamptz NOT NULL,
  CONSTRAINT role_permissions_pkey PRIMARY KEY (role_id, permission_id)
);
CREATE INDEX role_permissions_permission_idx ON identity.role_permissions (permission_id);

-- Authorization gate: role and permission changes lock this one row first. It holds
-- no data. Unlike an advisory lock, a role without rights on the schema cannot take it.
CREATE TABLE identity.authorization_gate (
  singleton boolean NOT NULL CONSTRAINT authorization_gate_pkey PRIMARY KEY,
  CONSTRAINT authorization_gate_singleton_check CHECK (singleton)
);
INSERT INTO identity.authorization_gate VALUES (true);

-- 19. authentication_lockouts
CREATE TABLE identity.authentication_lockouts (
  account_id        uuid        NOT NULL CONSTRAINT authentication_lockouts_account_fkey REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
  category          text        NOT NULL,
  failure_count     integer     NOT NULL,
  window_started_at timestamptz NOT NULL,
  lock_level        integer     NOT NULL DEFAULT 0,
  locked_until      timestamptz,
  last_failure_at   timestamptz NOT NULL,
  updated_at        timestamptz NOT NULL,
  CONSTRAINT authentication_lockouts_pkey PRIMARY KEY (account_id, category),
  CONSTRAINT authentication_lockouts_category_check CHECK (category IN ('PASSWORD', 'MFA')),
  CONSTRAINT authentication_lockouts_count_check CHECK (failure_count >= 0 AND lock_level >= 0)
);

-- 20. rate_limit_buckets
CREATE TABLE identity.rate_limit_buckets (
  scope             text        NOT NULL,
  identifier_digest bytea       NOT NULL,
  window_start      timestamptz NOT NULL,
  window_end        timestamptz NOT NULL,
  count             integer     NOT NULL,
  CONSTRAINT rate_limit_buckets_pkey PRIMARY KEY (scope, identifier_digest, window_start),
  CONSTRAINT rate_limit_buckets_digest_check CHECK (octet_length(identifier_digest) = 32),
  CONSTRAINT rate_limit_buckets_window_check CHECK (window_end > window_start AND count > 0)
);
CREATE INDEX rate_limit_buckets_expiry_idx ON identity.rate_limit_buckets (window_end);

-- 21. security_events: account and session references are logical, never cascading.
CREATE TABLE identity.security_events (
  event_id           uuid        NOT NULL CONSTRAINT security_events_pkey PRIMARY KEY,
  event_type         text        NOT NULL,
  outcome            text        NOT NULL,
  occurred_at        timestamptz NOT NULL,
  actor_account_id   uuid,
  subject_account_id uuid,
  session_id         uuid,
  trace_id           text,
  metadata           jsonb       NOT NULL DEFAULT '{}',
  CONSTRAINT security_events_outcome_check CHECK (outcome IN ('SUCCESS', 'FAILURE')),
  CONSTRAINT security_events_metadata_check CHECK (jsonb_typeof(metadata) = 'object')
);
CREATE INDEX security_events_time_idx ON identity.security_events (occurred_at, event_id);
CREATE INDEX security_events_subject_idx ON identity.security_events (subject_account_id, occurred_at);
CREATE INDEX security_events_type_idx ON identity.security_events (event_type, occurred_at);

-- 22. outbox_messages. The payload is removed when it is no longer needed.
CREATE TABLE identity.outbox_messages (
  message_id         uuid        NOT NULL CONSTRAINT outbox_messages_pkey PRIMARY KEY,
  type               text        NOT NULL,
  correlation_id     uuid,
  payload_ciphertext bytea,
  payload_key_id     text,
  payload_nonce      bytea,
  payload_tag        bytea,
  status             text        NOT NULL,
  attempt_count      integer     NOT NULL DEFAULT 0,
  next_attempt_at    timestamptz NOT NULL,
  lease_until        timestamptz,
  claim_token        uuid,
  created_at         timestamptz NOT NULL,
  expires_at         timestamptz NOT NULL,
  completed_at       timestamptz,
  last_error         text,
  CONSTRAINT outbox_messages_status_check CHECK (status IN ('PENDING', 'LEASED', 'DELIVERED', 'FAILED', 'EXPIRED')),
  CONSTRAINT outbox_messages_payload_check CHECK (
    (payload_ciphertext IS NULL AND payload_key_id IS NULL AND payload_nonce IS NULL AND payload_tag IS NULL AND status NOT IN ('PENDING', 'LEASED'))
    OR (payload_ciphertext IS NOT NULL AND payload_key_id IS NOT NULL
        AND payload_nonce IS NOT NULL AND octet_length(payload_nonce) = 12 AND payload_tag IS NOT NULL AND octet_length(payload_tag) = 16)),
  CONSTRAINT outbox_messages_lease_check CHECK ((status = 'LEASED') = (lease_until IS NOT NULL) AND (status = 'LEASED') = (claim_token IS NOT NULL)),
  CONSTRAINT outbox_messages_completed_check CHECK ((status IN ('DELIVERED', 'FAILED', 'EXPIRED')) = (completed_at IS NOT NULL))
);
CREATE INDEX outbox_messages_completed_idx ON identity.outbox_messages (completed_at);
CREATE INDEX outbox_messages_due_idx ON identity.outbox_messages (next_attempt_at) WHERE status = 'PENDING';
CREATE INDEX outbox_messages_lease_idx ON identity.outbox_messages (lease_until) WHERE status = 'LEASED';

COMMIT;

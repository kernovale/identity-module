-- Registration and activation (docs/DATA_MODEL.md, M2 decision A5).
-- Every object is schema-qualified, so the result never depends on search_path.
-- Prisma does not wrap migrations in a transaction, so each file does it itself.
BEGIN;

CREATE TABLE identity.accounts (
  account_id       uuid        NOT NULL CONSTRAINT accounts_pkey PRIMARY KEY,
  status           text        NOT NULL,
  display_name     text,
  avatar_url       text,
  security_version integer     NOT NULL DEFAULT 1,
  created_at       timestamptz NOT NULL,
  updated_at       timestamptz NOT NULL,
  activated_at     timestamptz,
  deleted_at       timestamptz,
  CONSTRAINT accounts_status_check CHECK (status IN ('PENDING_VERIFICATION', 'ACTIVE', 'SUSPENDED', 'DELETED')),
  CONSTRAINT accounts_security_version_check CHECK (security_version > 0),
  -- A deleted account without activated_at is a registration that was never completed.
  CONSTRAINT accounts_activated_check CHECK (
    CASE status WHEN 'PENDING_VERIFICATION' THEN activated_at IS NULL WHEN 'DELETED' THEN true ELSE activated_at IS NOT NULL END),
  CONSTRAINT accounts_deleted_check CHECK ((status = 'DELETED') = (deleted_at IS NOT NULL))
);
CREATE INDEX accounts_status_created_idx ON identity.accounts (status, created_at);
CREATE INDEX accounts_never_activated_idx ON identity.accounts (created_at) WHERE activated_at IS NULL;

CREATE TABLE identity.account_email_claims (
  normalized_email text        COLLATE "C" NOT NULL CONSTRAINT account_email_claims_pkey PRIMARY KEY,
  original_email   text        NOT NULL,
  account_id       uuid        NOT NULL CONSTRAINT account_email_claims_account_fkey REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
  claim_type       text        NOT NULL,
  verified_at      timestamptz,
  expires_at       timestamptz,
  created_at       timestamptz NOT NULL,
  CONSTRAINT account_email_claims_type_check CHECK (claim_type = 'CURRENT'),
  CONSTRAINT account_email_claims_normalized_check CHECK (normalized_email = upper(normalized_email) AND normalized_email ~ '^[!-~]+$' AND octet_length(normalized_email) BETWEEN 3 AND 254),
  -- Otherwise an address could stay blocked for ever by somebody who never proved to own it.
  CONSTRAINT account_email_claims_verified_check CHECK ((verified_at IS NULL) = (expires_at IS NOT NULL))
);
CREATE UNIQUE INDEX account_email_claims_one_per_type_key ON identity.account_email_claims (account_id, claim_type);

CREATE TABLE identity.password_credentials (
  account_id    uuid        NOT NULL CONSTRAINT password_credentials_pkey PRIMARY KEY CONSTRAINT password_credentials_account_fkey REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
  password_hash text        NOT NULL,
  revision      integer     NOT NULL DEFAULT 1,
  updated_at    timestamptz NOT NULL,
  CONSTRAINT password_credentials_phc_check CHECK (password_hash LIKE '$argon2id$%'),
  CONSTRAINT password_credentials_revision_check CHECK (revision > 0)
);

CREATE TABLE identity.security_action_tokens (
  token_id                uuid        NOT NULL CONSTRAINT security_action_tokens_pkey PRIMARY KEY,
  account_id              uuid        NOT NULL CONSTRAINT security_action_tokens_account_fkey REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
  purpose                 text        NOT NULL,
  format                  text        NOT NULL,
  token_digest            bytea       NOT NULL,
  key_id                  text,
  target_normalized_email text        COLLATE "C" NOT NULL,
  security_version        integer     NOT NULL,
  attempt_count           integer     NOT NULL DEFAULT 0,
  max_attempts            integer     NOT NULL,
  created_at              timestamptz NOT NULL,
  expires_at              timestamptz NOT NULL,
  consumed_at             timestamptz,
  invalidated_at          timestamptz,
  CONSTRAINT security_action_tokens_purpose_check CHECK (purpose = 'EMAIL_VERIFICATION'),
  CONSTRAINT security_action_tokens_format_check CHECK ((format = 'LINK' AND key_id IS NULL) OR (format = 'OTP' AND key_id IS NOT NULL)),
  CONSTRAINT security_action_tokens_digest_check CHECK (octet_length(token_digest) = 32),
  CONSTRAINT security_action_tokens_attempts_check CHECK (max_attempts > 0 AND attempt_count BETWEEN 0 AND max_attempts),
  CONSTRAINT security_action_tokens_expiry_check CHECK (expires_at > created_at),
  CONSTRAINT security_action_tokens_end_check CHECK (consumed_at IS NULL OR invalidated_at IS NULL)
);
-- Digests of codes may legitimately collide across accounts; those of links may not.
CREATE UNIQUE INDEX security_action_tokens_link_digest_key ON identity.security_action_tokens (token_digest) WHERE format = 'LINK';
CREATE UNIQUE INDEX security_action_tokens_one_live_key ON identity.security_action_tokens (account_id, purpose) WHERE consumed_at IS NULL AND invalidated_at IS NULL;
CREATE INDEX security_action_tokens_account_idx ON identity.security_action_tokens (account_id);
CREATE INDEX security_action_tokens_expiry_idx ON identity.security_action_tokens (expires_at);

CREATE TABLE identity.roles (
  role_id     uuid        NOT NULL CONSTRAINT roles_pkey PRIMARY KEY,
  code        text        COLLATE "C" NOT NULL CONSTRAINT roles_code_key UNIQUE,
  type        text        NOT NULL DEFAULT 'CUSTOM',
  protected   boolean     NOT NULL DEFAULT false,
  -- Given to accounts at activation. Only deployment writes it, and such a role never gets identity.* permissions.
  is_default  boolean     NOT NULL DEFAULT false,
  status      text        NOT NULL,
  name        text        NOT NULL,
  description text,
  created_at  timestamptz NOT NULL,
  updated_at  timestamptz NOT NULL,
  CONSTRAINT roles_code_check CHECK (code ~ '^[A-Z][A-Z0-9_]*$'),
  CONSTRAINT roles_type_check CHECK (type IN ('SYSTEM', 'CUSTOM') AND (NOT protected OR type = 'SYSTEM')),
  CONSTRAINT roles_default_check CHECK (NOT (is_default AND protected)),
  CONSTRAINT roles_status_check CHECK (status IN ('ACTIVE', 'RETIRED'))
);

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

CREATE TABLE identity.account_roles (
  account_id             uuid        NOT NULL CONSTRAINT account_roles_account_fkey REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
  role_id                uuid        NOT NULL CONSTRAINT account_roles_role_fkey REFERENCES identity.roles (role_id),
  assigned_at            timestamptz NOT NULL,
  assigned_by_account_id uuid,
  CONSTRAINT account_roles_pkey PRIMARY KEY (account_id, role_id)
);
CREATE INDEX account_roles_role_idx ON identity.account_roles (role_id);

CREATE TABLE identity.role_permissions (
  role_id       uuid        NOT NULL CONSTRAINT role_permissions_role_fkey REFERENCES identity.roles (role_id),
  permission_id uuid        NOT NULL CONSTRAINT role_permissions_permission_fkey REFERENCES identity.permissions (permission_id),
  granted_at    timestamptz NOT NULL,
  CONSTRAINT role_permissions_pkey PRIMARY KEY (role_id, permission_id)
);
CREATE INDEX role_permissions_permission_idx ON identity.role_permissions (permission_id);

-- Role and permission changes lock this one row first. It holds no data.
-- Unlike an advisory lock, a role without rights on the table cannot take it.
CREATE TABLE identity.authorization_gate (
  singleton boolean NOT NULL CONSTRAINT authorization_gate_pkey PRIMARY KEY,
  CONSTRAINT authorization_gate_singleton_check CHECK (singleton)
);
INSERT INTO identity.authorization_gate VALUES (true);

-- Fixed windows, for limits per IP address.
CREATE TABLE identity.rate_limit_buckets (
  scope             text        NOT NULL,
  identifier_digest bytea       NOT NULL,
  window_start      timestamptz NOT NULL,
  window_end        timestamptz NOT NULL,
  count             integer     NOT NULL,
  CONSTRAINT rate_limit_buckets_pkey PRIMARY KEY (scope, identifier_digest, window_start),
  CONSTRAINT rate_limit_buckets_scope_check CHECK (scope ~ '^[A-Z_]{1,40}$'),
  CONSTRAINT rate_limit_buckets_digest_check CHECK (octet_length(identifier_digest) = 32),
  CONSTRAINT rate_limit_buckets_window_check CHECK (window_end > window_start AND count > 0)
);
CREATE INDEX rate_limit_buckets_expiry_idx ON identity.rate_limit_buckets (window_end);

-- Sliding windows, for limits per email address.
CREATE TABLE identity.rate_limit_attempts (
  scope             text          NOT NULL,
  identifier_digest bytea         NOT NULL,
  attempted_at      timestamptz[] NOT NULL,
  expires_at        timestamptz   NOT NULL,
  CONSTRAINT rate_limit_attempts_pkey PRIMARY KEY (scope, identifier_digest),
  CONSTRAINT rate_limit_attempts_scope_check CHECK (scope ~ '^[A-Z_]{1,40}$'),
  CONSTRAINT rate_limit_attempts_digest_check CHECK (octet_length(identifier_digest) = 32),
  CONSTRAINT rate_limit_attempts_times_check CHECK (cardinality(attempted_at) <= 100 AND array_position(attempted_at, NULL) IS NULL)
);
CREATE INDEX rate_limit_attempts_expiry_idx ON identity.rate_limit_attempts (expires_at);

-- Account and session references are logical, never cascading. They are empty for events without an account.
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
  CONSTRAINT security_events_type_check CHECK (event_type ~ '^[A-Z_]{1,64}$'),
  CONSTRAINT security_events_outcome_check CHECK (outcome IN ('SUCCESS', 'FAILURE')),
  CONSTRAINT security_events_metadata_check CHECK (jsonb_typeof(metadata) = 'object')
);
CREATE INDEX security_events_time_idx ON identity.security_events (occurred_at, event_id);
CREATE INDEX security_events_subject_idx ON identity.security_events (subject_account_id, occurred_at);
CREATE INDEX security_events_type_idx ON identity.security_events (event_type, occurred_at);

-- SP-008. The encrypted payload exists only while a message can still be sent.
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
  -- DISCARDED messages are never sent. They make requests that send nothing do the same work.
  CONSTRAINT outbox_messages_type_check CHECK (type IN ('EMAIL_VERIFICATION', 'ACCOUNT_EXISTS_NOTICE', 'DISCARDED')),
  CONSTRAINT outbox_messages_status_check CHECK (status IN ('PENDING', 'LEASED', 'DELIVERED', 'FAILED', 'EXPIRED', 'CANCELLED')),
  CONSTRAINT outbox_messages_payload_check CHECK (
    CASE WHEN status IN ('PENDING', 'LEASED')
      THEN payload_ciphertext IS NOT NULL AND payload_key_id IS NOT NULL
        AND payload_nonce IS NOT NULL AND octet_length(payload_nonce) = 12 AND payload_tag IS NOT NULL AND octet_length(payload_tag) = 16
      ELSE payload_ciphertext IS NULL AND payload_key_id IS NULL AND payload_nonce IS NULL AND payload_tag IS NULL END),
  CONSTRAINT outbox_messages_lease_check CHECK ((status = 'LEASED') = (lease_until IS NOT NULL) AND (status = 'LEASED') = (claim_token IS NOT NULL)),
  CONSTRAINT outbox_messages_completed_check CHECK ((status IN ('DELIVERED', 'FAILED', 'EXPIRED', 'CANCELLED')) = (completed_at IS NOT NULL)),
  CONSTRAINT outbox_messages_attempts_check CHECK (attempt_count >= 0),
  -- Only fixed codes, so that a provider reply with an address in it cannot be stored.
  CONSTRAINT outbox_messages_error_check CHECK (last_error ~ '^[A-Z_]{1,40}$')
);
CREATE INDEX outbox_messages_completed_idx ON identity.outbox_messages (completed_at);
CREATE INDEX outbox_messages_due_idx ON identity.outbox_messages (next_attempt_at) WHERE status = 'PENDING';
CREATE INDEX outbox_messages_lease_idx ON identity.outbox_messages (lease_until) WHERE status = 'LEASED';
CREATE INDEX outbox_messages_correlation_idx ON identity.outbox_messages (correlation_id) WHERE status IN ('PENDING', 'LEASED');
-- Lets the worker find expired messages without reading finished ones.
CREATE INDEX outbox_messages_open_expiry_idx ON identity.outbox_messages (expires_at) WHERE status IN ('PENDING', 'LEASED');

COMMIT;

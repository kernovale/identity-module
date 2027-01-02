-- Login, sessions and familiar devices (docs/DATA_MODEL.md, M3 decisions A1, A3, A4 and A9).
-- Adds five tables and one message type. Changes no row, and processes of the version before keep working.
BEGIN;
-- The foreign keys need a short lock on accounts. Waiting for it would also stop every registration behind it.
SET LOCAL lock_timeout = '5s';

-- A session decides alone whether its refresh family is alive.
CREATE TABLE identity.sessions (
  session_id           uuid        NOT NULL CONSTRAINT sessions_pkey PRIMARY KEY,
  account_id           uuid        NOT NULL CONSTRAINT sessions_account_fkey REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
  security_version     integer     NOT NULL,
  primary_method       text        NOT NULL,
  device_name          text,
  created_at           timestamptz NOT NULL,
  last_activity_at     timestamptz NOT NULL,
  idle_timeout_seconds integer     NOT NULL,
  idle_expires_at      timestamptz NOT NULL,
  absolute_expires_at  timestamptz NOT NULL,
  revoked_at           timestamptz,
  revoked_reason       text,
  CONSTRAINT sessions_version_check CHECK (security_version > 0),
  CONSTRAINT sessions_method_check CHECK (primary_method = 'PASSWORD'),
  CONSTRAINT sessions_device_name_check CHECK (char_length(device_name) BETWEEN 1 AND 64),
  CONSTRAINT sessions_deadline_check CHECK (idle_timeout_seconds > 0 AND created_at <= last_activity_at
    AND last_activity_at < idle_expires_at AND idle_expires_at <= absolute_expires_at),
  CONSTRAINT sessions_revoked_check CHECK ((revoked_at IS NULL) = (revoked_reason IS NULL)),
  CONSTRAINT sessions_reason_check CHECK (revoked_reason IN ('LOGOUT', 'REPLACED', 'NOT_DELIVERED', 'REFRESH_REUSE', 'REVOKED_BY_OWNER', 'LOGOUT_ALL', 'SECURITY_CHANGE'))
);
-- Not partial: deleting an account must find all its sessions, otherwise the registration cleanup scans this table for each account.
CREATE INDEX sessions_account_idx ON identity.sessions (account_id, created_at, session_id);
CREATE INDEX sessions_expiry_idx ON identity.sessions (idle_expires_at);

CREATE TABLE identity.refresh_tokens (
  refresh_token_id  uuid        NOT NULL CONSTRAINT refresh_tokens_pkey PRIMARY KEY,
  session_id        uuid        NOT NULL CONSTRAINT refresh_tokens_session_fkey REFERENCES identity.sessions (session_id) ON DELETE CASCADE,
  token_digest      bytea       NOT NULL CONSTRAINT refresh_tokens_digest_key UNIQUE,
  previous_token_id uuid        CONSTRAINT refresh_tokens_previous_key UNIQUE,
  issued_at         timestamptz NOT NULL,
  consumed_at       timestamptz,
  CONSTRAINT refresh_tokens_session_token_key UNIQUE (session_id, refresh_token_id),
  CONSTRAINT refresh_tokens_same_family_fkey FOREIGN KEY (session_id, previous_token_id) REFERENCES identity.refresh_tokens (session_id, refresh_token_id),
  CONSTRAINT refresh_tokens_not_self_check CHECK (previous_token_id <> refresh_token_id),
  CONSTRAINT refresh_tokens_digest_check CHECK (octet_length(token_digest) = 32),
  CONSTRAINT refresh_tokens_consumed_check CHECK (consumed_at >= issued_at)
);
CREATE UNIQUE INDEX refresh_tokens_one_current_key ON identity.refresh_tokens (session_id) WHERE consumed_at IS NULL;
CREATE UNIQUE INDEX refresh_tokens_one_root_key ON identity.refresh_tokens (session_id) WHERE previous_token_id IS NULL;

-- Selects a failure counter. Never logs in.
CREATE TABLE identity.familiar_devices (
  device_id        uuid        NOT NULL CONSTRAINT familiar_devices_pkey PRIMARY KEY,
  account_id       uuid        NOT NULL CONSTRAINT familiar_devices_account_fkey REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
  token_digest     bytea       NOT NULL CONSTRAINT familiar_devices_digest_key UNIQUE,
  security_version integer     NOT NULL,
  created_at       timestamptz NOT NULL,
  -- Orders the devices of an account. The expiry cannot, because a Host may change its length.
  last_used_at     timestamptz NOT NULL,
  expires_at       timestamptz NOT NULL,
  CONSTRAINT familiar_devices_account_key UNIQUE (account_id, device_id),
  CONSTRAINT familiar_devices_digest_check CHECK (octet_length(token_digest) = 32),
  CONSTRAINT familiar_devices_expiry_check CHECK (security_version > 0 AND expires_at > created_at)
);
CREATE INDEX familiar_devices_expiry_idx ON identity.familiar_devices (expires_at);

-- Without device_id: the general counter. The fifth failure locks and empties the list, so it holds four at most.
CREATE TABLE identity.authentication_lockouts (
  lockout_id      uuid          NOT NULL CONSTRAINT authentication_lockouts_pkey PRIMARY KEY,
  account_id      uuid          NOT NULL CONSTRAINT authentication_lockouts_account_fkey REFERENCES identity.accounts (account_id) ON DELETE CASCADE,
  category        text          NOT NULL,
  device_id       uuid,
  recent_failures timestamptz[] NOT NULL DEFAULT '{}',
  lock_level      integer       NOT NULL DEFAULT 0,
  locked_until    timestamptz,
  updated_at      timestamptz   NOT NULL,
  CONSTRAINT authentication_lockouts_counter_key UNIQUE NULLS NOT DISTINCT (account_id, category, device_id),
  CONSTRAINT authentication_lockouts_device_fkey FOREIGN KEY (account_id, device_id) REFERENCES identity.familiar_devices (account_id, device_id) ON DELETE CASCADE,
  CONSTRAINT authentication_lockouts_category_check CHECK (category = 'PASSWORD'),
  CONSTRAINT authentication_lockouts_failures_check CHECK (cardinality(recent_failures) <= 4 AND array_position(recent_failures, NULL) IS NULL),
  CONSTRAINT authentication_lockouts_level_check CHECK (lock_level BETWEEN 0 AND 5 AND (locked_until IS NULL OR lock_level > 0))
);

-- No addresses, accounts or pseudonyms.
CREATE TABLE identity.rejection_counts (
  event_type   text        NOT NULL,
  scope        text        NOT NULL,
  minute       timestamptz NOT NULL,
  count        bigint      NOT NULL,
  CONSTRAINT rejection_counts_pkey PRIMARY KEY (event_type, scope, minute),
  CONSTRAINT rejection_counts_name_check CHECK (event_type ~ '^[A-Z_]{1,64}$' AND scope ~ '^[A-Z_]{1,40}$'),
  CONSTRAINT rejection_counts_count_check CHECK (count > 0)
);
CREATE INDEX rejection_counts_time_idx ON identity.rejection_counts (minute);

ALTER TABLE identity.outbox_messages DROP CONSTRAINT outbox_messages_type_check,
  ADD CONSTRAINT outbox_messages_type_check CHECK (type IN ('EMAIL_VERIFICATION', 'ACCOUNT_EXISTS_NOTICE', 'REFRESH_TOKEN_REUSE_NOTICE', 'DISCARDED'));
COMMIT;

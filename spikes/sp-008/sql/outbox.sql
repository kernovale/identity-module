-- EXPERIMENTAL. What SP-008 changes in the candidate schema of SP-002, run by the migration role.
-- psql variables: runtime, maintenance (existing roles).
BEGIN;
-- A newer proof cancels the undelivered message of the older one.
ALTER TABLE identity.outbox_messages
  DROP CONSTRAINT outbox_messages_status_check,
  DROP CONSTRAINT outbox_messages_completed_check,
  ADD CONSTRAINT outbox_messages_status_check CHECK (status IN ('PENDING', 'LEASED', 'DELIVERED', 'FAILED', 'EXPIRED', 'CANCELLED')),
  ADD CONSTRAINT outbox_messages_completed_check CHECK ((status IN ('DELIVERED', 'FAILED', 'EXPIRED', 'CANCELLED')) = (completed_at IS NOT NULL)),
  -- The candidate allowed a finished message to keep its secret.
  ADD CONSTRAINT outbox_messages_purged_check CHECK (status IN ('PENDING', 'LEASED') OR payload_ciphertext IS NULL),
  ADD CONSTRAINT outbox_messages_attempts_check CHECK (attempt_count >= 0),
  -- Only fixed codes, so a provider reply with an address in it cannot be stored.
  ADD CONSTRAINT outbox_messages_error_check CHECK (last_error ~ '^[A-Z_]{1,40}$');
CREATE INDEX outbox_messages_correlation_idx ON identity.outbox_messages (correlation_id) WHERE status IN ('PENDING', 'LEASED');
-- Lets the sweep skip finished messages.
CREATE INDEX outbox_messages_open_expiry_idx ON identity.outbox_messages (expires_at) WHERE status IN ('PENDING', 'LEASED');

-- The retention job sees no payload columns and cannot insert or update.
GRANT USAGE ON SCHEMA identity TO :"maintenance";
GRANT SELECT (message_id, status, completed_at), DELETE ON identity.outbox_messages TO :"maintenance";
COMMIT;

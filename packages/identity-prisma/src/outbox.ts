import { randomUUID } from "node:crypto";
import type { ClaimedMessage, ClaimRule, EndedMessage, OutboxQueue } from "@kernovale/identity-core";
import { Prisma, type PrismaClient } from "./generated/client.js";
import { inTransaction } from "./transaction.js";

const SWEEP_LIMIT = 100;

interface ClaimedRow {
  readonly message_id: string;
  readonly type: ClaimedMessage["type"];
  readonly correlation_id: string | null;
  readonly expires_at: Date;
  readonly attempt_count: number;
  readonly payload_ciphertext: Uint8Array;
  readonly payload_key_id: string;
  readonly payload_nonce: Uint8Array;
  readonly payload_tag: Uint8Array;
}

/** Leases with fencing. The worker locks only messages, so it cannot deadlock with the API (SP-008). */
export function createOutboxQueue(db: PrismaClient): OutboxQueue {
  // The attempt is counted here and not on failure, so that a message that kills its worker comes to an end.
  const take = async ({ limit, leaseMs, maxAttempts }: ClaimRule, keys: Prisma.Sql, order: Prisma.Sql): Promise<readonly ClaimedMessage[]> => {
    const claimToken = randomUUID();
    const rows = await inTransaction(db, (tx) => tx.$queryRaw<ClaimedRow[]>`
      WITH due AS MATERIALIZED (
        SELECT message_id FROM identity.outbox_messages
         WHERE ((status = 'PENDING' AND next_attempt_at <= statement_timestamp()) OR (status = 'LEASED' AND lease_until <= statement_timestamp()))
           AND expires_at > statement_timestamp() AND attempt_count < ${maxAttempts}::integer AND ${keys}
         ORDER BY ${order}, message_id LIMIT ${limit}::integer FOR UPDATE SKIP LOCKED)
      UPDATE identity.outbox_messages m
         SET status = 'LEASED', claim_token = ${claimToken}::uuid, attempt_count = m.attempt_count + 1,
             lease_until = statement_timestamp() + ${leaseMs}::integer * interval '1 millisecond'
        FROM due WHERE m.message_id = due.message_id
      RETURNING m.message_id, m.type, m.correlation_id, m.expires_at, m.attempt_count,
                m.payload_ciphertext, m.payload_key_id, m.payload_nonce, m.payload_tag`);
    return rows.map((row) => ({
      messageId: row.message_id, type: row.type, correlationId: row.correlation_id, expiresAt: row.expires_at, claimToken, attempt: row.attempt_count,
      ciphertext: row.payload_ciphertext, keyId: row.payload_key_id, nonce: row.payload_nonce, tag: row.payload_tag,
    }));
  };
  const held = ({ messageId, claimToken }: ClaimedMessage) => Prisma.sql`message_id = ${messageId}::uuid AND status = 'LEASED' AND claim_token = ${claimToken}::uuid`;

  return {
    async sweep(maxAttempts) {
      const rows = await inTransaction(db, (tx) => tx.$queryRaw<{ message_id: string; status: EndedMessage["status"] }[]>`
        WITH dead AS MATERIALIZED (
          SELECT message_id FROM identity.outbox_messages
           WHERE (status = 'PENDING' OR (status = 'LEASED' AND lease_until <= statement_timestamp()))
             AND (expires_at <= statement_timestamp() OR attempt_count >= ${maxAttempts}::integer)
           ORDER BY expires_at, message_id LIMIT ${SWEEP_LIMIT}::integer FOR UPDATE SKIP LOCKED)
        UPDATE identity.outbox_messages m
           SET status = CASE WHEN m.expires_at <= statement_timestamp() THEN 'EXPIRED' ELSE 'FAILED' END,
               last_error = CASE WHEN m.expires_at <= statement_timestamp() THEN m.last_error ELSE 'ATTEMPTS_EXHAUSTED' END,
               completed_at = statement_timestamp(), lease_until = NULL, claim_token = NULL,
               payload_ciphertext = NULL, payload_key_id = NULL, payload_nonce = NULL, payload_tag = NULL
          FROM dead WHERE m.message_id = dead.message_id
        RETURNING m.message_id, m.status`);
      return rows.map(({ message_id: messageId, status }) => ({ messageId, status }));
    },
    claim: (rule, skippedKeys) => take(rule, Prisma.sql`payload_key_id <> ALL (${[...skippedKeys]}::text[])`, Prisma.sql`next_attempt_at`),
    claimInDoubt: (rule, keys) => take(rule, Prisma.sql`payload_key_id = ANY (${[...keys]}::text[])`, Prisma.sql`
      last_error IS NOT DISTINCT FROM 'PAYLOAD_UNREADABLE',
      CASE WHEN last_error IS NOT DISTINCT FROM 'PAYLOAD_UNREADABLE' THEN next_attempt_at END,
      created_at DESC`),
    async maySend(message, deliveryTimeoutMs) {
      const rows = await inTransaction(db, (tx) => tx.$queryRaw<unknown[]>`
        SELECT 1 FROM identity.outbox_messages WHERE ${held(message)} AND expires_at > statement_timestamp()
           AND lease_until > statement_timestamp() + ${deliveryTimeoutMs}::integer * interval '1 millisecond'`);
      return rows.length === 1;
    },
    // An expired lease does not matter while nobody else has the message. That avoids a duplicate.
    async finish(message, status, error) {
      return await inTransaction(db, (tx) => tx.$executeRaw`
        UPDATE identity.outbox_messages
           SET status = ${status}, last_error = ${error}, completed_at = statement_timestamp(), lease_until = NULL, claim_token = NULL,
               payload_ciphertext = NULL, payload_key_id = NULL, payload_nonce = NULL, payload_tag = NULL
         WHERE ${held(message)}`) === 1;
    },
    async release(message, delayMs, error, refund) {
      return await inTransaction(db, (tx) => tx.$executeRaw`
        UPDATE identity.outbox_messages
           SET status = 'PENDING', last_error = ${error}, lease_until = NULL, claim_token = NULL,
               attempt_count = attempt_count - ${refund ? 1 : 0}::integer,
               next_attempt_at = statement_timestamp() + ${delayMs}::integer * interval '1 millisecond'
         WHERE ${held(message)}`) === 1;
    },
    async countWaiting(keys) {
      const rows = await inTransaction(db, (tx) => tx.$queryRaw<{ count: number }[]>`
        SELECT count(*)::integer AS count FROM identity.outbox_messages
         WHERE status IN ('PENDING', 'LEASED') AND expires_at > statement_timestamp() AND payload_key_id = ANY (${[...keys]}::text[])`);
      return rows[0]?.count ?? 0;
    },
  };
}

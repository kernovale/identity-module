// EXPERIMENTAL candidate for SP-008. PostgreSQL outbox with leases and fencing.
//
// - A message is written in the transaction that creates its reason.
// - A claim is a short transaction. Delivery happens outside any transaction.
// - Every claim has a new random token. Only the holder of the current token can finish a message.
// - Times come from PostgreSQL, so replicas need no synchronized clocks.
// - Delivery is at least once. A crash after sending and before finishing sends again.
import { randomInt, randomUUID } from "node:crypto";
import type { Prisma, PrismaClient } from "../../sp-002/identity/generated/client.ts";
import { inTransaction } from "../../sp-003/src/operations.ts";
import { KeyUnavailableError } from "../../sp-005/src/keyring.ts";
import { DecryptionError, type SecretCipher } from "../../sp-005/src/secrets.ts";

type Tx = Prisma.TransactionClient;
const bytes = (value: Uint8Array): Uint8Array<ArrayBuffer> => new Uint8Array(value);

export interface Mail { readonly to: string; readonly proof: string }
export interface SealedMessage {
  readonly messageId: string;
  readonly type: string;
  readonly correlationId: string;
  readonly expiresAt: Date;
  readonly sealed: ReturnType<SecretCipher["seal"]>;
}

/** Runs before the transaction, so a missing key stops the operation before anything is written. */
export function sealMessage(cipher: SecretCipher, type: string, correlationId: string, mail: Mail, expiresAt: Date): SealedMessage {
  const messageId = randomUUID();
  // Type and expiry are repeated inside, so changing the row cannot revive or relabel a message.
  const envelope = JSON.stringify({ v: 1, type, expiresAt: expiresAt.toISOString(), mail });
  return { messageId, type, correlationId, expiresAt, sealed: cipher.seal(Buffer.from(envelope, "utf8"), messageId) };
}

/** Takes the caller's transaction: state, audit and message commit together or not at all. */
export async function enqueue(tx: Tx, message: SealedMessage): Promise<void> {
  const { sealed } = message;
  await tx.$executeRaw`
    INSERT INTO identity.outbox_messages
      (message_id, type, correlation_id, payload_ciphertext, payload_key_id, payload_nonce, payload_tag, status, next_attempt_at, created_at, expires_at)
    VALUES (${message.messageId}::uuid, ${message.type}, ${message.correlationId}::uuid, ${bytes(sealed.ciphertext)}, ${sealed.keyId},
            ${bytes(sealed.nonce)}, ${bytes(sealed.tag)}, 'PENDING', statement_timestamp(), statement_timestamp(), ${message.expiresAt})`;
}

/** Called under the account lock when a proof is replaced or used. Also takes the message away from a worker that holds it. */
export async function cancelMessages(tx: Tx, correlationId: string): Promise<number> {
  return tx.$executeRaw`
    UPDATE identity.outbox_messages
       SET status = 'CANCELLED', completed_at = statement_timestamp(), lease_until = NULL, claim_token = NULL,
           payload_ciphertext = NULL, payload_key_id = NULL, payload_nonce = NULL, payload_tag = NULL
     WHERE correlation_id = ${correlationId}::uuid AND status IN ('PENDING', 'LEASED')`;
}

export interface WorkerPolicy {
  readonly concurrency: number;
  readonly leaseMs: number;
  /** Hard limit for one delivery. Must leave room inside the lease. */
  readonly deliveryTimeoutMs: number;
  readonly maxAttempts: number;
  readonly backoffBaseMs: number;
  readonly backoffCapMs: number;
  readonly pollMs: number;
}
export function assertPolicy(p: WorkerPolicy): void {
  const values = [p.concurrency, p.leaseMs, p.deliveryTimeoutMs, p.maxAttempts, p.backoffBaseMs, p.backoffCapMs, p.pollMs];
  if (values.some((v) => !Number.isSafeInteger(v) || v < 1)) throw new RangeError("policy values must be positive integers");
  if (p.concurrency > 50 || p.maxAttempts > 100) throw new RangeError("policy is unbounded");
  if (p.leaseMs < 2 * p.deliveryTimeoutMs) throw new RangeError("the lease must be at least twice the delivery timeout");
  if (p.backoffCapMs < p.backoffBaseMs || p.backoffCapMs > 86_400_000) throw new RangeError("invalid backoff");
}
/** Half fixed, half random: bounded, never zero, and replicas do not retry in step. */
export function backoffMs(policy: WorkerPolicy, attempt: number, random: (max: number) => number = (max) => randomInt(max)): number {
  const full = Math.min(policy.backoffCapMs, policy.backoffBaseMs * 2 ** Math.min(attempt - 1, 30));
  const half = Math.ceil(full / 2);
  return half + random(full - half + 1);
}

export interface Claimed {
  readonly message_id: string; readonly claim_token: string; readonly type: string; readonly attempt_count: number;
  readonly expires_at: Date; readonly payload_ciphertext: Uint8Array; readonly payload_key_id: string;
  readonly payload_nonce: Uint8Array; readonly payload_tag: Uint8Array;
}

/** Ends messages nobody may send any more: expired ones, and ones whose last allowed attempt crashed. */
export async function sweep(db: PrismaClient, policy: WorkerPolicy, limit = 100): Promise<number> {
  return inTransaction(db, (tx) => tx.$executeRaw`
    WITH dead AS MATERIALIZED (
      SELECT message_id FROM identity.outbox_messages
       WHERE (status = 'PENDING' OR (status = 'LEASED' AND lease_until <= statement_timestamp()))
         AND (expires_at <= statement_timestamp() OR attempt_count >= ${policy.maxAttempts})
       ORDER BY message_id LIMIT ${limit} FOR UPDATE SKIP LOCKED)
    UPDATE identity.outbox_messages m
       SET status = CASE WHEN m.expires_at <= statement_timestamp() THEN 'EXPIRED' ELSE 'FAILED' END,
           last_error = CASE WHEN m.expires_at <= statement_timestamp() THEN m.last_error ELSE 'ATTEMPTS_EXHAUSTED' END,
           completed_at = statement_timestamp(), lease_until = NULL, claim_token = NULL,
           payload_ciphertext = NULL, payload_key_id = NULL, payload_nonce = NULL, payload_tag = NULL
      FROM dead WHERE m.message_id = dead.message_id`);
}

/** The attempt is counted here, not on failure, so a message that kills its worker cannot loop for ever. */
export async function claim(db: PrismaClient, policy: WorkerPolicy, limit = policy.concurrency): Promise<Claimed[]> {
  const token = randomUUID();
  return inTransaction(db, (tx) => tx.$queryRaw<Claimed[]>`
    WITH due AS MATERIALIZED (
      SELECT message_id FROM identity.outbox_messages
       WHERE ((status = 'PENDING' AND next_attempt_at <= statement_timestamp()) OR (status = 'LEASED' AND lease_until <= statement_timestamp()))
         AND expires_at > statement_timestamp() AND attempt_count < ${policy.maxAttempts}
       ORDER BY next_attempt_at, message_id LIMIT ${limit} FOR UPDATE SKIP LOCKED)
    UPDATE identity.outbox_messages m
       SET status = 'LEASED', claim_token = ${token}::uuid, attempt_count = m.attempt_count + 1,
           lease_until = statement_timestamp() + ${policy.leaseMs}::integer * interval '1 millisecond'
      FROM due WHERE m.message_id = due.message_id
    RETURNING m.message_id, m.claim_token, m.type, m.attempt_count, m.expires_at,
              m.payload_ciphertext, m.payload_key_id, m.payload_nonce, m.payload_tag`);
}

/** Last check before the network: still ours, still valid, and enough lease left for a full timeout. */
export async function maySend(db: PrismaClient, policy: WorkerPolicy, message: Claimed): Promise<boolean> {
  const rows = await inTransaction(db, (tx) => tx.$queryRaw<unknown[]>`
    SELECT 1 FROM identity.outbox_messages
     WHERE message_id = ${message.message_id}::uuid AND status = 'LEASED' AND claim_token = ${message.claim_token}::uuid
       AND expires_at > statement_timestamp()
       AND lease_until > statement_timestamp() + ${policy.deliveryTimeoutMs}::integer * interval '1 millisecond'`);
  return rows.length === 1;
}

/** Ends a message and removes its payload. False when another claim or a cancellation took it. */
export async function finish(db: PrismaClient, message: Pick<Claimed, "message_id" | "claim_token">, status: "DELIVERED" | "FAILED", error: string | null = null): Promise<boolean> {
  return (await inTransaction(db, (tx) => tx.$executeRaw`
    UPDATE identity.outbox_messages
       SET status = ${status}, last_error = ${error}, completed_at = statement_timestamp(), lease_until = NULL, claim_token = NULL,
           payload_ciphertext = NULL, payload_key_id = NULL, payload_nonce = NULL, payload_tag = NULL
     WHERE message_id = ${message.message_id}::uuid AND status = 'LEASED' AND claim_token = ${message.claim_token}::uuid`)) === 1;
}

/** Gives a message back for a later attempt. The sweep ends it if it expires or has no attempts left. */
export async function release(db: PrismaClient, message: Pick<Claimed, "message_id" | "claim_token">, delayMs: number, error: string, refundAttempt = false): Promise<boolean> {
  return (await inTransaction(db, (tx) => tx.$executeRaw`
    UPDATE identity.outbox_messages
       SET status = 'PENDING', last_error = ${error}, lease_until = NULL, claim_token = NULL,
           attempt_count = attempt_count - ${refundAttempt ? 1 : 0}::integer,
           next_attempt_at = statement_timestamp() + ${delayMs}::integer * interval '1 millisecond'
     WHERE message_id = ${message.message_id}::uuid AND status = 'LEASED' AND claim_token = ${message.claim_token}::uuid`)) === 1;
}

/** The provider refused for good, for example an address that does not exist. Anything else is retried. */
export class PermanentDeliveryError extends Error { override readonly name = "PermanentDeliveryError"; }
export interface DeliveryRequest extends Mail {
  /** Stable over retries, so a provider or mailbox can recognize a duplicate. */
  readonly messageId: string;
  readonly type: string;
}
export type Deliver = (request: DeliveryRequest, signal: AbortSignal) => Promise<void>;
export type Outcome = "DELIVERED" | "RETRY" | "FAILED" | "LOST" | "NOT_SENT" | "KEY_UNAVAILABLE" | "UNRECORDED";

export class OutboxWorker {
  #running: { readonly stop: AbortController; readonly done: Promise<void> } | undefined;

  constructor(readonly db: PrismaClient, readonly cipher: SecretCipher, readonly deliver: Deliver, readonly policy: WorkerPolicy,
    readonly onError: (code: "OUTBOX_UNAVAILABLE") => void = () => undefined) {
    assertPolicy(policy);
  }

  /** One sweep and one batch. Rejects when the database is down. */
  async runOnce(): Promise<Outcome[]> {
    await sweep(this.db, this.policy);
    const batch = await claim(this.db, this.policy);
    return Promise.all(batch.map((message) => this.#process(message)));
  }

  async #process(message: Claimed): Promise<Outcome> {
    try {
      return await this.#attempt(message);
    } catch {
      // The database failed after the claim. The lease ends by itself and the message is claimed again.
      return "UNRECORDED";
    }
  }

  async #attempt(message: Claimed): Promise<Outcome> {
    let mail: Mail;
    try {
      mail = this.#open(message);
    } catch (error) {
      if (error instanceof KeyUnavailableError) {
        // An outage of ours, not a failed delivery: it costs no attempt and is bounded by the expiry.
        return (await release(this.db, message, this.policy.backoffCapMs, "KEY_UNAVAILABLE", true)) ? "KEY_UNAVAILABLE" : "LOST";
      }
      return (await finish(this.db, message, "FAILED", "PAYLOAD_INVALID")) ? "FAILED" : "LOST";
    }
    if (!(await maySend(this.db, this.policy, message))) return "NOT_SENT";
    try {
      await this.#send({ ...mail, messageId: message.message_id, type: message.type });
    } catch (error) {
      if (error instanceof PermanentDeliveryError) return (await finish(this.db, message, "FAILED", "REJECTED")) ? "FAILED" : "LOST";
      return (await release(this.db, message, backoffMs(this.policy, message.attempt_count), "DELIVERY_FAILED")) ? "RETRY" : "LOST";
    }
    return (await finish(this.db, message, "DELIVERED")) ? "DELIVERED" : "LOST";
  }

  #open(message: Claimed): Mail {
    const plain = this.cipher.open({ keyId: message.payload_key_id, nonce: message.payload_nonce,
      ciphertext: message.payload_ciphertext, tag: message.payload_tag }, message.message_id, new Date());
    const envelope = JSON.parse(plain.toString("utf8")) as { v: number; type: string; expiresAt: string; mail: Mail };
    if (envelope.v !== 1 || envelope.type !== message.type || Date.parse(envelope.expiresAt) !== message.expires_at.getTime()) throw new DecryptionError("envelope mismatch");
    return envelope.mail;
  }

  /** The timeout holds even when the adapter ignores the signal. */
  async #send(request: DeliveryRequest): Promise<void> {
    const signal = AbortSignal.timeout(this.policy.deliveryTimeoutMs);
    await Promise.race([this.deliver(request, signal), new Promise<never>((_, reject) => {
      signal.addEventListener("abort", () => { reject(new Error("delivery timeout")); }, { once: true });
    })]);
  }

  start(): void {
    if (this.#running) throw new Error("already started");
    const stop = new AbortController();
    this.#running = { stop, done: this.#loop(stop.signal) };
  }

  /** Claims nothing more, then waits for deliveries in progress, each bounded by its timeout. */
  async stop(): Promise<void> {
    const running = this.#running;
    if (!running) return;
    running.stop.abort();
    await running.done;
    this.#running = undefined;
  }

  async #loop(stop: AbortSignal): Promise<void> {
    while (!stop.aborted) {
      let busy = false;
      try {
        busy = (await this.runOnce()).length > 0;
      } catch {
        this.onError("OUTBOX_UNAVAILABLE");
      }
      if (!busy && !stop.aborted) {
        await new Promise<void>((resume) => {
          const end = () => { clearTimeout(timer); stop.removeEventListener("abort", end); resume(); };
          const timer = setTimeout(end, this.policy.pollMs);
          stop.addEventListener("abort", end, { once: true });
        });
      }
    }
  }
}

/** The scheduled Host job. Deletes finished messages in batches after the retention period. */
export async function purge(db: PrismaClient, retentionDays = 7, batch = 500): Promise<number> {
  if (!Number.isSafeInteger(retentionDays) || retentionDays < 1) throw new RangeError("invalid retention");
  let total = 0;
  for (;;) {
    const count = await inTransaction(db, (tx) => tx.$executeRaw`
      WITH old AS MATERIALIZED (
        SELECT message_id FROM identity.outbox_messages
         WHERE status IN ('DELIVERED', 'FAILED', 'EXPIRED', 'CANCELLED')
           AND completed_at < statement_timestamp() - ${retentionDays}::integer * interval '1 day'
         ORDER BY message_id LIMIT ${batch})
      DELETE FROM identity.outbox_messages m USING old WHERE m.message_id = old.message_id`);
    total += count;
    if (count < batch) return total;
  }
}

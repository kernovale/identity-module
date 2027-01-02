// EXPERIMENTAL. Login and the part of registration that follows the hash, for timing and load. The decision is the SP-003 candidate.
import { randomUUID } from "node:crypto";
import { setTimeout as sleep } from "node:timers/promises";
import { decideLogin, type Pool } from "../../sp-003/src/m3.ts";
import type { KdfGate } from "./kdf-gate.ts";
import { hashPassword, verifyPassword, type NormalizedPassword } from "./password.ts";

export interface Replica { readonly pool: Pool; readonly gate: KdfGate; readonly minimumMs: number; /** Least time of the database work before and after the hash. 0 is the M2 design. */ readonly phaseMs: number; readonly dummyHash: string }
/** How long the database work took before and after the hash, with its pause. */
export interface Phases { before: number; after: number }

/** Takes at least `ms`, also when the work fails. Used around whole transactions, so nothing is held during the pause. */
async function atLeast<T>(ms: number, work: () => Promise<T>): Promise<T> {
  const pause = ms > 0 ? sleep(ms) : undefined;
  try { return await work(); } finally { await pause; }
}
async function timed<T>(phases: Phases, which: keyof Phases, ms: number, work: () => Promise<T>): Promise<T> {
  const started = performance.now();
  try { return await atLeast(ms, work); } finally { phases[which] = performance.now() - started; }
}

interface Known { readonly account_id: string; readonly password_hash: string; readonly revision: number; readonly version: number }
export const login = (r: Replica, email: string, password: NormalizedPassword, phases: Phases = { before: 0, after: 0 }): Promise<boolean> => atLeast(r.minimumMs, async () => {
  const known = await timed(phases, "before", r.phaseMs, async () => (await r.pool.query<Known>(
    `SELECT account_id, password_hash, revision, security_version AS version FROM identity.account_email_claims JOIN identity.accounts USING (account_id)
       JOIN identity.password_credentials USING (account_id) WHERE normalized_email = $1`, [email])).rows[0]);
  const right = await r.gate.run(() => verifyPassword(known?.password_hash ?? r.dummyHash, password));
  return timed(phases, "after", r.phaseMs, async () => known !== undefined
    && (await decideLogin({ pool: r.pool }, { accountId: known.account_id, revision: known.revision, version: known.version, passwordIsRight: right })).kind === "AUTHENTICATED");
});

/** Roughly what M2 does after the hash: a new account with its rows, or one notice to the owner. */
export const register = (r: Replica, email: string, password: NormalizedPassword, phases: Phases = { before: 0, after: 0 }): Promise<void> => atLeast(r.minimumMs, async () => {
  const hash = await r.gate.run(() => hashPassword(password));
  await timed(phases, "after", r.phaseMs, async () => {
    const tx = await r.pool.connect();
    try {
      await tx.query("BEGIN ISOLATION LEVEL READ COMMITTED");
      const taken = (await tx.query("SELECT account_id FROM identity.account_email_claims JOIN identity.accounts a USING (account_id) WHERE normalized_email = $1 FOR UPDATE OF a", [email])).rowCount;
      const id = randomUUID();
      if (!taken) {
        await tx.query("INSERT INTO identity.accounts (account_id, status, created_at, updated_at) VALUES ($1, 'PENDING_VERIFICATION', now(), now())", [id]);
        await tx.query("INSERT INTO identity.account_email_claims (normalized_email, original_email, account_id, claim_type, created_at, expires_at) VALUES ($1, $1, $2, 'CURRENT', now(), now() + interval '1 day')", [email, id]);
        await tx.query("INSERT INTO identity.password_credentials (account_id, password_hash, updated_at) VALUES ($1, $2, now())", [id, hash]);
        await tx.query("INSERT INTO identity.security_events (event_id, event_type, outcome, occurred_at, subject_account_id) VALUES ($1, 'ACCOUNT_REGISTERED', 'SUCCESS', now(), $2)", [randomUUID(), id]);
      }
      await tx.query(`INSERT INTO identity.outbox_messages (message_id, type, payload_ciphertext, payload_key_id, payload_nonce, payload_tag, status, next_attempt_at, created_at, expires_at)
        VALUES ($1, $2, $3, 'k1', $4, $5, 'PENDING', now(), now(), now() + interval '1 hour')`, [randomUUID(), taken ? "ACCOUNT_EXISTS_NOTICE" : "EMAIL_VERIFICATION", Buffer.alloc(400), Buffer.alloc(12), Buffer.alloc(16)]);
      await tx.query("COMMIT");
    } catch (error) { await tx.query("ROLLBACK"); throw error; } finally { tx.release(); }
  });
});

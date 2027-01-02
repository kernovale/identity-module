// EXPERIMENTAL candidates for M3 (Checkpoint A: A1, A3, A4, A6, A9). Not the Identity use cases.
//
// Lock order: account, devices and counters, credential, session, refresh token. Time and state are read after the account lock.
// Activity is the one exception: it locks only its session row.
import { createHash, randomBytes, randomUUID } from "node:crypto";
import type pg from "pg";
export type { Pool } from "pg";

export const digest = (secret: string): Buffer => createHash("sha256").update(secret, "utf8").digest();
const newSecret = (): string => randomBytes(32).toString("base64url");
const MINUTE = 60_000;
const DAY = 86_400_000;
const LOCK_MINUTES = [1, 2, 4, 8, 15] as const;
const plus = (time: Date, ms: number): Date => new Date(+time + ms);
const latest = (...times: Date[]): Date => new Date(Math.max(...times.map(Number)));

export class Unavailable extends Error { override readonly name = "Unavailable"; }

export interface Deps {
  readonly pool: pg.Pool;
  /** Tests of exact boundaries pass a fixed time. Otherwise the clock of the database. */
  readonly clock?: () => Date;
  /** Encrypts the notice. Throws when the key is missing. */
  readonly seal?: () => Buffer;
  /** Signs the access token, with a local key. */
  readonly sign?: () => string;
  /** Between the unlocked lookup and the lock. */
  readonly beforeLock?: () => Promise<void>;
}
type Tx = pg.PoolClient;

async function inTransaction<T>(deps: Deps, work: (tx: Tx) => Promise<T>): Promise<T> {
  const tx = await deps.pool.connect();
  let broken: Error | undefined;
  try {
    await tx.query("BEGIN ISOLATION LEVEL READ COMMITTED"); // never the default of the Host
    const result = await work(tx);
    await tx.query("COMMIT");
    return result;
  } catch (error) {
    await tx.query("ROLLBACK").catch((e: Error) => { broken = e; });
    throw error;
  } finally {
    tx.release(broken);
  }
}

const readClock = async (deps: Deps, tx: Tx): Promise<Date> =>
  deps.clock?.() ?? (await tx.query<{ now: Date }>("SELECT clock_timestamp() AS now")).rows[0]!.now;

interface Account { readonly status: string; readonly version: number; readonly now: Date }
async function lockAccount(deps: Deps, tx: Tx, accountId: string): Promise<Account | undefined> {
  const { rows } = await tx.query<{ status: string; version: number }>(
    "SELECT status, security_version AS version FROM identity.accounts WHERE account_id = $1 FOR UPDATE", [accountId]);
  const now = await readClock(deps, tx);
  return rows[0] && { ...rows[0], now };
}

const event = (tx: Tx, type: string, outcome: "SUCCESS" | "FAILURE", accountId: string, now: Date, sessionId: string | null = null, reason?: string) => tx.query(
  `INSERT INTO identity.security_events (event_id, event_type, outcome, occurred_at, subject_account_id, session_id, metadata)
   VALUES ($1, $2, $3, $4, $5, $6, $7)`, [randomUUID(), type, outcome, now, accountId, sessionId, reason === undefined ? {} : { reason }]);

// --- Login (A1, A3) ----------------------------------------------------------

/** What was read before the hash, without a lock, and what the hash said. */
export interface Evidence { readonly accountId: string; readonly revision: number; readonly version: number; readonly passwordIsRight: boolean; readonly deviceSecret?: string }
export type LoginOutcome =
  | { readonly kind: "AUTHENTICATED"; readonly sessionId: string; readonly refreshToken: string; readonly deviceSecret: string; readonly accessToken: string }
  /** The caller sees one generic failure. The reason is only for these tests. */
  | { readonly kind: "REFUSED"; readonly reason: "STALE" | "LOCKED" | "COUNTED" | "LOCKS" | "MFA_UNAVAILABLE"; readonly until?: Date };

interface Counter { readonly recent_failures: Date[]; readonly lock_level: number; readonly locked_until: Date | null }

export async function readEvidence(pool: pg.Pool, accountId: string, passwordIsRight: boolean, deviceSecret?: string): Promise<Evidence> {
  const { rows } = await pool.query<{ revision: number; version: number }>(
    "SELECT c.revision, a.security_version AS version FROM identity.accounts a JOIN identity.password_credentials c USING (account_id) WHERE account_id = $1", [accountId]);
  return { accountId, ...rows[0]!, passwordIsRight, ...(deviceSecret === undefined ? {} : { deviceSecret }) };
}

export async function decideLogin(deps: Deps, evidence: Evidence): Promise<LoginOutcome> {
  const { accountId } = evidence;
  return inTransaction(deps, async (tx): Promise<LoginOutcome> => {
    const account = await lockAccount(deps, tx, accountId);
    const credential = (await tx.query<{ revision: number }>("SELECT revision FROM identity.password_credentials WHERE account_id = $1", [accountId])).rows[0];
    if (account?.status !== "ACTIVE" || credential?.revision !== evidence.revision || account.version !== evidence.version) return { kind: "REFUSED", reason: "STALE" };
    const { now } = account;
    const device = evidence.deviceSecret === undefined ? undefined : (await tx.query<{ device_id: string; created_at: Date }>(
      // Locked, so that the cleanup cannot delete it before the counter or the new expiry is written.
      "SELECT device_id, created_at FROM identity.familiar_devices WHERE token_digest = $1 AND account_id = $2 AND security_version = $3 AND expires_at > $4 FOR UPDATE",
      [digest(evidence.deviceSecret), accountId, account.version, now])).rows[0];
    const deviceId = device?.device_id ?? null;
    const counter = (await tx.query<Counter>(
      "SELECT recent_failures, lock_level, locked_until FROM identity.authentication_lockouts WHERE account_id = $1 AND category = 'PASSWORD' AND device_id IS NOT DISTINCT FROM $2", [accountId, deviceId])).rows[0];
    if (counter?.locked_until && counter.locked_until > now) return { kind: "REFUSED", reason: "LOCKED", until: counter.locked_until };

    if (!evidence.passwordIsRight) {
      const recent = [...(counter?.recent_failures ?? []).filter((time) => +time > +now - 15 * MINUTE), now];
      const locks = recent.length >= 5;
      const level = Math.min((counter?.lock_level ?? 0) + (locks ? 1 : 0), 5);
      const until = locks ? plus(now, LOCK_MINUTES[level - 1]! * MINUTE) : null;
      await tx.query(`INSERT INTO identity.authentication_lockouts AS l (lockout_id, account_id, category, device_id, recent_failures, lock_level, locked_until, updated_at)
        VALUES ($1, $2, 'PASSWORD', $3, $4, $5, $6, $7) ON CONFLICT (account_id, category, device_id)
        DO UPDATE SET recent_failures = excluded.recent_failures, lock_level = excluded.lock_level, locked_until = excluded.locked_until, updated_at = excluded.updated_at`,
      [randomUUID(), accountId, deviceId, locks ? [] : recent, level, until, now]);
      await event(tx, "AUTHENTICATION_ATTEMPT", "FAILURE", accountId, now);
      if (until) await event(tx, "AUTHENTICATION_LOCKED", "SUCCESS", accountId, now);
      return until ? { kind: "REFUSED", reason: "LOCKS", until } : { kind: "REFUSED", reason: "COUNTED" };
    }

    // ADMIN-001. Checked inside the transaction, so a role given a moment ago counts.
    const admin = (await tx.query(`SELECT 1 FROM identity.account_roles ar JOIN identity.roles r USING (role_id) JOIN identity.role_permissions rp USING (role_id)
      JOIN identity.permissions p USING (permission_id) WHERE ar.account_id = $1 AND r.status = 'ACTIVE' AND p.status = 'ACTIVE' AND p.code LIKE 'identity.%' LIMIT 1`, [accountId])).rowCount;
    if (admin) return { kind: "REFUSED", reason: "MFA_UNAVAILABLE" };

    await tx.query("UPDATE identity.authentication_lockouts SET recent_failures = '{}', lock_level = 0, locked_until = NULL, updated_at = $3 WHERE account_id = $1 AND category = 'PASSWORD' AND device_id IS NOT DISTINCT FROM $2", [accountId, deviceId, now]);
    const deviceSecret = device && +device.created_at > +now - 180 * DAY ? evidence.deviceSecret! : newSecret();
    if (device) {
      await tx.query("UPDATE identity.familiar_devices SET token_digest = $2, created_at = $3, expires_at = $4 WHERE device_id = $1",
        [device.device_id, digest(deviceSecret), deviceSecret === evidence.deviceSecret ? device.created_at : now, plus(now, 90 * DAY)]);
    } else {
      await tx.query("INSERT INTO identity.familiar_devices (device_id, account_id, token_digest, security_version, created_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6)",
        [randomUUID(), accountId, digest(deviceSecret), account.version, now, plus(now, 90 * DAY)]);
      // By last login, which the expiry shows, so that a device in use is not the one that goes.
      await tx.query(`DELETE FROM identity.familiar_devices WHERE device_id IN (SELECT device_id FROM identity.familiar_devices WHERE account_id = $1
        ORDER BY expires_at DESC, created_at DESC, device_id OFFSET 20)`, [accountId]);
    }
    const sessionId = randomUUID();
    const refreshToken = newSecret();
    await tx.query(`INSERT INTO identity.sessions (session_id, account_id, security_version, primary_method, created_at, last_activity_at, idle_timeout_seconds, idle_expires_at, absolute_expires_at)
      VALUES ($1, $2, $3, 'PASSWORD', $4, $4, 1800, $5, $6)`, [sessionId, accountId, account.version, now, plus(now, 30 * MINUTE), plus(now, DAY)]);
    await tx.query("INSERT INTO identity.refresh_tokens (refresh_token_id, session_id, token_digest, issued_at) VALUES ($1, $2, $3, $4)", [randomUUID(), sessionId, digest(refreshToken), now]);
    await event(tx, "AUTHENTICATION_ATTEMPT", "SUCCESS", accountId, now, sessionId);
    await event(tx, "SESSION_CREATED", "SUCCESS", accountId, now, sessionId);
    const accessToken = deps.sign?.() ?? "signed"; // last, so that a failure commits nothing
    return { kind: "AUTHENTICATED", sessionId, refreshToken, deviceSecret, accessToken };
  });
}

/** Runs after the login committed. No lock on the account: the condition on the old hash is enough. */
export const rehash = async (pool: pg.Pool, accountId: string, oldHash: string, newHash: string): Promise<boolean> => inTransaction({ pool }, async (tx) =>
  (await tx.query("UPDATE identity.password_credentials SET password_hash = $3, updated_at = clock_timestamp() WHERE account_id = $1 AND password_hash = $2", [accountId, oldHash, newHash])).rowCount === 1);

// --- Limits (SEC-001) --------------------------------------------------------

/** As in M2: fixed window, one statement, own transaction. */
async function take(deps: Deps, scope: string, identifier: string, limit: number): Promise<boolean> {
  return inTransaction(deps, async (tx) => (await tx.query(`INSERT INTO identity.rate_limit_buckets AS b (scope, identifier_digest, window_start, window_end, count)
    SELECT $1, $2, start, start + interval '1 minute', 1 FROM (SELECT date_trunc('minute', statement_timestamp()) AS start) AS w
    ON CONFLICT (scope, identifier_digest, window_start) DO UPDATE SET count = b.count + 1 WHERE b.count < $3 RETURNING 1`, [scope, digest(identifier), limit])).rowCount === 1);
}
const failedReuseIsLimited = async (pool: pg.Pool, sessionId: string): Promise<boolean> =>
  (await pool.query("SELECT 1 FROM identity.rate_limit_buckets WHERE scope = 'REUSE_FAILED_SESSION' AND identifier_digest = $1 AND window_end > statement_timestamp() AND count >= 10", [digest(sessionId)])).rowCount === 1;

// --- Refresh and revocation (A4) ---------------------------------------------

interface TokenRow { readonly refresh_token_id: string; readonly session_id: string; readonly account_id: string; readonly issued_at: Date; readonly consumed_at: Date | null; readonly live: boolean; readonly absolute_expires_at: Date }
const LIVE = "(a.status = 'ACTIVE' AND a.security_version = s.security_version AND s.revoked_at IS NULL AND s.idle_expires_at > $2 AND s.absolute_expires_at > $2)";
const findToken = async (on: pg.Pool | Tx, token: string, now: Date): Promise<TokenRow | undefined> => (await on.query<TokenRow>(
  `SELECT t.refresh_token_id, t.session_id, t.issued_at, t.consumed_at, s.account_id, s.absolute_expires_at, ${LIVE} AS live
     FROM identity.refresh_tokens t JOIN identity.sessions s USING (session_id) JOIN identity.accounts a USING (account_id) WHERE t.token_digest = $1`, [digest(token), now])).rows[0];
const lookUp = async (deps: Deps, token: string): Promise<TokenRow | undefined> => {
  const now = deps.clock?.() ?? (await deps.pool.query<{ now: Date }>("SELECT clock_timestamp() AS now")).rows[0]!.now;
  return findToken(deps.pool, token, now);
};

async function revoke(tx: Tx, accountId: string, sessionId: string, reason: string, now: Date): Promise<void> {
  await tx.query("UPDATE identity.sessions SET revoked_at = greatest($2, last_activity_at), revoked_reason = $3 WHERE session_id = $1 AND revoked_at IS NULL", [sessionId, now, reason]);
  await event(tx, "SESSION_REVOKED", "SUCCESS", accountId, now, sessionId, reason);
}

async function endByReuse(deps: Deps, tx: Tx, row: TokenRow, now: Date): Promise<void> {
  await revoke(tx, row.account_id, row.session_id, "REFRESH_REUSE", now);
  await event(tx, "REFRESH_TOKEN_REUSE_DETECTED", "FAILURE", row.account_id, now, row.session_id);
  let sealed: Buffer;
  try { sealed = deps.seal?.() ?? Buffer.from("x"); } catch (error) { throw new Unavailable("NOTICE", { cause: error }); }
  await tx.query(`INSERT INTO identity.outbox_messages (message_id, type, payload_ciphertext, payload_key_id, payload_nonce, payload_tag, status, next_attempt_at, created_at, expires_at)
    VALUES ($1, 'REFRESH_TOKEN_REUSE_NOTICE', $2, 'k1', $3, $4, 'PENDING', $5, $5, $6)`, [randomUUID(), sealed, Buffer.alloc(12), Buffer.alloc(16), now, plus(now, DAY)]);
}
/** Counts only reuse that could not be committed. */
async function countFailedReuse(deps: Deps, sessionId: string, error: unknown): Promise<never> {
  if (error instanceof Unavailable && error.message === "NOTICE") await take(deps, "REUSE_FAILED_SESSION", sessionId, 10);
  throw error;
}

export type RefreshOutcome = { readonly kind: "ROTATED"; readonly refreshToken: string; readonly accessToken: string } | { readonly kind: "REUSE" | "INVALID" | "LIMITED" };
export async function refresh(deps: Deps, token: string, ip = "192.0.2.1"): Promise<RefreshOutcome> {
  const seen = await lookUp(deps, token);
  if (seen?.live && seen.consumed_at) {
    if (await failedReuseIsLimited(deps.pool, seen.session_id)) return { kind: "LIMITED" };
  } else {
    if (!(await take(deps, "REFRESH_IP", ip, 300))) return { kind: "LIMITED" };
    if (!seen?.live) return { kind: "INVALID" };
    if (!(await take(deps, "REFRESH_SESSION", seen.session_id, 10))) return { kind: "LIMITED" };
  }
  await deps.beforeLock?.();
  return inTransaction(deps, async (tx): Promise<RefreshOutcome> => {
    const account = await lockAccount(deps, tx, seen.account_id);
    const row = account && await findToken(tx, token, account.now);
    if (!row?.live) return { kind: "INVALID" };
    const { now } = account!;
    if (row.consumed_at) {
      await endByReuse(deps, tx, row, now);
      return { kind: "REUSE" };
    }
    // The clock can step back after a failover. A stored time never precedes the one it follows.
    const at = latest(now, row.issued_at);
    const refreshToken = newSecret();
    await tx.query("UPDATE identity.refresh_tokens SET consumed_at = $2 WHERE refresh_token_id = $1", [row.refresh_token_id, at]);
    await tx.query("INSERT INTO identity.refresh_tokens (refresh_token_id, session_id, token_digest, previous_token_id, issued_at) VALUES ($1, $2, $3, $4, $5)",
      [randomUUID(), row.session_id, digest(refreshToken), row.refresh_token_id, at]);
    return { kind: "ROTATED", refreshToken, accessToken: deps.sign?.() ?? "signed" };
  }).catch((error: unknown) => countFailedReuse(deps, seen.session_id, error));
}

/** Logout, and the end of a session that a login replaces. Each session in its own transaction. */
export async function endSession(deps: Deps, by: { readonly refreshToken: string } | { readonly accountId: string; readonly sessionId: string }, reason: "LOGOUT" | "REPLACED"): Promise<"ENDED" | "REUSE" | "NOTHING"> {
  const seen = "refreshToken" in by ? await lookUp(deps, by.refreshToken) : undefined;
  if ("refreshToken" in by && !seen?.live) return "NOTHING"; // no lock for an ended session or an unknown token
  const target = "refreshToken" in by ? { accountId: seen!.account_id, sessionId: seen!.session_id } : by;
  if (seen?.consumed_at && await failedReuseIsLimited(deps.pool, seen.session_id)) throw new Unavailable("LIMITED");
  await deps.beforeLock?.();
  return inTransaction(deps, async (tx): Promise<"ENDED" | "REUSE" | "NOTHING"> => {
    const account = await lockAccount(deps, tx, target.accountId);
    if (!account) return "NOTHING";
    if ("refreshToken" in by) {
      const row = await findToken(tx, by.refreshToken, account.now);
      if (!row?.live) return "NOTHING";
      if (row.consumed_at) { await endByReuse(deps, tx, row, account.now); return "REUSE"; }
    }
    const open = (await tx.query("SELECT 1 FROM identity.sessions WHERE session_id = $1 AND account_id = $2 AND revoked_at IS NULL", [target.sessionId, target.accountId])).rowCount;
    if (!open) return "NOTHING";
    await revoke(tx, target.accountId, target.sessionId, reason, account.now);
    return "ENDED";
  }).catch((error: unknown) => countFailedReuse(deps, target.sessionId, error));
}

/** The shared function of password change, suspension and the like. */
export async function raiseVersion(deps: Deps, accountId: string, reason: "SECURITY_CHANGE" | "LOGOUT_ALL", change?: (tx: Tx) => Promise<unknown>): Promise<void> {
  await inTransaction(deps, async (tx) => {
    const account = await lockAccount(deps, tx, accountId);
    if (!account) return;
    await change?.(tx);
    await tx.query("UPDATE identity.accounts SET security_version = security_version + 1, updated_at = $2 WHERE account_id = $1", [accountId, account.now]);
    const { rows } = await tx.query<{ session_id: string }>("SELECT session_id FROM identity.sessions WHERE account_id = $1 AND revoked_at IS NULL ORDER BY session_id", [accountId]);
    for (const { session_id } of rows) await revoke(tx, accountId, session_id, reason, account.now);
  });
}

// --- Access check and activity (A6) ------------------------------------------

/** Runs on every request. A plain SELECT would also work on a replica that lags behind, so it asks. */
export async function verifySession(deps: Deps, accountId: string, sessionId: string): Promise<boolean> {
  const now = deps.clock?.() ?? null;
  const row = (await deps.pool.query<{ read_only: string; live: boolean | null }>(
    `SELECT current_setting('transaction_read_only') AS read_only, (SELECT ${LIVE.replaceAll("$2", "coalesce($2::timestamptz, clock_timestamp())")}
       FROM identity.sessions s JOIN identity.accounts a USING (account_id) WHERE s.session_id = $1 AND s.account_id = $3) AS live`, [sessionId, now, accountId])).rows[0]!;
  if (row.read_only !== "off") throw new Unavailable("READ_ONLY");
  return row.live === true;
}

export async function recordActivity(deps: Deps, accountId: string, sessionId: string): Promise<"EXTENDED" | "RECENT" | "ENDED"> {
  return inTransaction(deps, async (tx): Promise<"EXTENDED" | "RECENT" | "ENDED"> => {
    // Two statements: a single conditional UPDATE would extend a session that expired while the row was only locked.
    await tx.query("SELECT 1 FROM identity.sessions WHERE session_id = $1 AND account_id = $2 FOR UPDATE", [sessionId, accountId]);
    const now = await readClock(deps, tx);
    const row = (await tx.query<{ live: boolean; last_activity_at: Date; idle_expires_at: Date; absolute_expires_at: Date; idle_timeout_seconds: number }>(
      `SELECT ${LIVE} AS live, s.last_activity_at, s.idle_expires_at, s.absolute_expires_at, s.idle_timeout_seconds
         FROM identity.sessions s JOIN identity.accounts a USING (account_id) WHERE s.session_id = $1 AND s.account_id = $3`, [sessionId, now, accountId])).rows[0];
    if (!row?.live) return "ENDED";
    if (+now - +row.last_activity_at < MINUTE) return "RECENT";
    const idle = new Date(Math.min(+now + row.idle_timeout_seconds * 1000, +row.absolute_expires_at));
    await tx.query("UPDATE identity.sessions SET last_activity_at = $2, idle_expires_at = $3 WHERE session_id = $1", [sessionId, now, latest(idle, row.idle_expires_at)]);
    return "EXTENDED";
  });
}

// --- Refusal counts and cleanup (A9) -----------------------------------------

/** One number per type, scope and minute in memory. Written at most once a second, kept while the database is away. */
export class RejectionCounts {
  #pending = new Map<string, number>();
  #lastWrite = -Infinity;
  writes = 0;
  readonly pool: pg.Pool;
  readonly now: () => number;
  constructor(pool: pg.Pool, now: () => number = Date.now) { this.pool = pool; this.now = now; }
  add(type: string, scope: string): void {
    const key = `${type} ${scope} ${new Date(Math.floor(this.now() / MINUTE) * MINUTE).toISOString()}`;
    this.#pending.set(key, (this.#pending.get(key) ?? 0) + 1);
  }
  /** Called often. `force` at shutdown. */
  async flush(force = false): Promise<void> {
    if (this.#pending.size === 0 || (!force && this.now() - this.#lastWrite < 1000)) return;
    const batch = this.#pending;
    this.#pending = new Map();
    this.#lastWrite = this.now();
    const rows = [...batch].sort(([a], [b]) => (a < b ? -1 : 1)).map(([key, count]) => [...key.split(" "), count] as const); // one order, so that two processes cannot deadlock
    try {
      this.writes++;
      await inTransaction({ pool: this.pool }, (tx) => tx.query(`INSERT INTO identity.rejection_counts AS c (event_type, scope, minute, count) SELECT * FROM unnest($1::text[], $2::text[], $3::timestamptz[], $4::bigint[])
        ON CONFLICT (event_type, scope, minute) DO UPDATE SET count = c.count + excluded.count`, [0, 1, 2, 3].map((column) => rows.map((row) => row[column]))));
    } catch (error) {
      for (const [key, count] of batch) this.#pending.set(key, (this.#pending.get(key) ?? 0) + count);
      throw error;
    }
  }
}

/** With the maintenance role, one transaction for each kind. Tokens and counters go with their parents. */
export async function cleanUp(pool: pg.Pool): Promise<{ sessions: number; devices: number; counts: number }> {
  const remove = (sql: string) => inTransaction({ pool }, async (tx) => (await tx.query(sql)).rowCount ?? 0);
  return {
    sessions: await remove(`DELETE FROM identity.sessions s USING (SELECT session_id FROM identity.sessions WHERE idle_expires_at < statement_timestamp() - interval '30 days' ORDER BY session_id LIMIT 500) old
      WHERE s.session_id = old.session_id AND s.idle_expires_at < statement_timestamp() - interval '30 days'`),
    devices: await remove(`DELETE FROM identity.familiar_devices d USING (SELECT device_id FROM identity.familiar_devices WHERE expires_at < statement_timestamp() ORDER BY device_id LIMIT 500) old
      WHERE d.device_id = old.device_id AND d.expires_at < statement_timestamp()`),
    counts: await remove("DELETE FROM identity.rejection_counts WHERE minute < statement_timestamp() - interval '90 days'"),
  };
}

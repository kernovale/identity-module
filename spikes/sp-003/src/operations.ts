// EXPERIMENTAL concurrency candidates for SP-003. Not the Identity use cases.
//
// Lock order used by every operation:
//   1. authorization gate (one fixed row), only for role administration
//   2. accounts, in ascending account_id order
//   3. rows that belong to a locked account
// State and time are always read again after the account lock is held.
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { classify, OutcomeUnknownError } from "./errors.ts";
import type { Prisma, PrismaClient } from "../../sp-002/identity/generated/client.ts";

type Tx = Prisma.TransactionClient;
/** Lets a test pause an operation between its unlocked lookup and its lock. */
export type Hooks = { readonly beforeLock?: () => Promise<void> };

export const digest = (token: string): Uint8Array<ArrayBuffer> => new Uint8Array(createHash("sha256").update(token, "utf8").digest());
export const newToken = (): string => randomBytes(32).toString("base64url");

/** Tests may pass a fixed time. Production code passes a clock, read only after the lock is granted. */
export type Clock = Date | (() => Date);
const read = (clock: Clock): Date => (typeof clock === "function" ? clock() : clock);

/** Separates "nothing happened" from "the answer to COMMIT was lost". */
export async function inTransaction<T>(db: PrismaClient, work: (tx: Tx) => Promise<T>): Promise<T> {
  let finished = false;
  try {
    return await db.$transaction(async (tx) => {
      const result = await work(tx);
      finished = true;
      return result;
    }, { isolationLevel: "ReadCommitted" }); // Never the Host default: a snapshot older than the lock hides changes.
  } catch (error) {
    if (finished && ["UNAVAILABLE", "BUG"].includes(classify(error))) throw new OutcomeUnknownError("commit outcome unknown", { cause: error });
    throw error;
  }
}

interface AccountRow { account_id: string; status: string; security_version: number }

/** The only way operations lock accounts, so the order cannot vary. */
export async function lockAccounts(tx: Tx, ids: readonly string[]): Promise<Map<string, AccountRow>> {
  const rows = await tx.$queryRaw<AccountRow[]>`
    SELECT account_id, status, security_version FROM identity.accounts
     WHERE account_id = ANY(${[...ids]}::uuid[]) ORDER BY account_id FOR UPDATE`;
  return new Map(rows.map((row) => [row.account_id, row]));
}

/** Serializes role and permission administration across all replicas. Without the row there is no lock, so it must fail. */
export async function lockAuthorizationGate(tx: Tx): Promise<void> {
  const rows = await tx.$queryRaw<unknown[]>`SELECT singleton FROM identity.authorization_gate FOR UPDATE`;
  if (rows.length !== 1) throw new Error("authorization gate row is missing");
}

const event = (type: string, outcome: "SUCCESS" | "FAILURE", now: Date, subject: string, session?: string) => ({
  event_id: randomUUID(), event_type: type, outcome, occurred_at: now, subject_account_id: subject, session_id: session ?? null,
});
const notice = (type: string, now: Date) => ({
  message_id: randomUUID(), type, status: "PENDING", next_attempt_at: now, created_at: now, expires_at: new Date(+now + 3_600_000),
  // Placeholder bytes. Payload encryption is SP-005, delivery is SP-008.
  payload_ciphertext: new Uint8Array([0]), payload_key_id: "test", payload_nonce: new Uint8Array(12), payload_tag: new Uint8Array(16),
});

export async function register(db: PrismaClient, email: string, now: Date): Promise<string> {
  const id = randomUUID();
  await inTransaction(db, async (tx) => {
    await tx.accounts.create({ data: { account_id: id, status: "ACTIVE", created_at: now, updated_at: now } });
    await tx.account_email_claims.create({ data: {
      normalized_email: email.toUpperCase(), original_email: email, account_id: id, claim_type: "CURRENT", created_at: now } });
    await tx.security_events.create({ data: event("ACCOUNT_REGISTERED", "SUCCESS", now, id) });
  });
  return id;
}

export async function reserveEmail(db: PrismaClient, accountId: string, email: string, now: Date): Promise<string> {
  const requestId = randomUUID();
  await inTransaction(db, async (tx) => {
    const account = (await lockAccounts(tx, [accountId])).get(accountId);
    if (account?.status !== "ACTIVE") throw new Error("not active");
    const expires = new Date(+now + 86_400_000);
    await tx.email_change_requests.create({ data: {
      request_id: requestId, account_id: accountId, target_normalized_email: email.toUpperCase(), target_original_email: email,
      status: "PENDING", security_version: account.security_version, requested_at: now, expires_at: expires } });
    await tx.account_email_claims.create({ data: {
      normalized_email: email.toUpperCase(), original_email: email, account_id: accountId, claim_type: "RESERVED",
      email_change_request_id: requestId, created_at: now, expires_at: expires } });
  });
  return requestId;
}

export async function createSession(db: PrismaClient, accountId: string, now: Date) {
  const sessionId = randomUUID();
  const token = newToken();
  await inTransaction(db, async (tx) => {
    const account = (await lockAccounts(tx, [accountId])).get(accountId);
    if (account?.status !== "ACTIVE") throw new Error("not active");
    await tx.sessions.create({ data: {
      session_id: sessionId, account_id: accountId, security_version: account.security_version, primary_method: "PASSWORD",
      created_at: now, last_activity_at: now, idle_timeout_seconds: 1800,
      idle_expires_at: new Date(+now + 1_800_000), absolute_expires_at: new Date(+now + 86_400_000) } });
    await tx.refresh_tokens.create({ data: {
      refresh_token_id: randomUUID(), session_id: sessionId, token_digest: digest(token), issued_at: now } });
  });
  return { sessionId, token };
}

async function revokeSessions(tx: Tx, where: Prisma.sessionsWhereInput, reason: string, now: Date): Promise<void> {
  const active = { ...where, revoked_at: null };
  const ids = (await tx.sessions.findMany({ where: active, select: { session_id: true }, orderBy: { session_id: "asc" } }))
    .map((row) => row.session_id);
  await tx.sessions.updateMany({ where: { session_id: { in: ids } }, data: { revoked_at: now, revoked_reason: reason } });
  await tx.refresh_tokens.updateMany({ where: { session_id: { in: ids }, revoked_at: null }, data: { revoked_at: now } });
}

export type RefreshResult =
  | { readonly kind: "ROTATED"; readonly token: string }
  | { readonly kind: "REUSE_DETECTED" }
  | { readonly kind: "INVALID" };

/** The rejection is a returned value, so the revocation it caused is committed. */
export async function refresh(db: PrismaClient, token: string, clock: Clock, hooks: Hooks = {}): Promise<RefreshResult> {
  const tokenDigest = digest(token);
  return inTransaction(db, async (tx): Promise<RefreshResult> => {
    // Unlocked lookup, used only to learn which account to lock.
    const found = await tx.refresh_tokens.findUnique({
      where: { token_digest: tokenDigest }, select: { refresh_token_id: true, session_id: true, sessions: { select: { account_id: true } } } });
    if (!found) return { kind: "INVALID" };
    await hooks.beforeLock?.();
    const accountId = found.sessions.account_id;
    const account = (await lockAccounts(tx, [accountId])).get(accountId);
    const now = read(clock);
    // Read committed: these statements see everything committed before the lock was granted.
    const session = await tx.sessions.findUnique({ where: { session_id: found.session_id } });
    const current = await tx.refresh_tokens.findUnique({ where: { refresh_token_id: found.refresh_token_id } });
    if (!account || !session || !current || account.status !== "ACTIVE" || session.revoked_at !== null || current.revoked_at !== null
      || session.security_version !== account.security_version || session.idle_expires_at <= now || session.absolute_expires_at <= now) {
      return { kind: "INVALID" };
    }
    if (current.consumed_at !== null) {
      await revokeSessions(tx, { session_id: session.session_id }, "REFRESH_REUSE", now);
      await tx.security_events.create({ data: event("REFRESH_TOKEN_REUSE_DETECTED", "FAILURE", now, accountId, session.session_id) });
      await tx.outbox_messages.create({ data: notice("REFRESH_REUSE_NOTICE", now) });
      return { kind: "REUSE_DETECTED" };
    }
    const next = newToken();
    await tx.refresh_tokens.update({ where: { refresh_token_id: current.refresh_token_id }, data: { consumed_at: now } });
    await tx.refresh_tokens.create({ data: {
      refresh_token_id: randomUUID(), session_id: session.session_id, previous_token_id: current.refresh_token_id,
      token_digest: digest(next), issued_at: now } });
    return { kind: "ROTATED", token: next };
  });
}

/** Password change, logout-all and similar: bump the version and revoke everything. */
export async function invalidateAccount(db: PrismaClient, accountId: string, reason: string, now: Date): Promise<void> {
  await inTransaction(db, async (tx) => {
    await lockAccounts(tx, [accountId]);
    await tx.accounts.update({ where: { account_id: accountId }, data: { security_version: { increment: 1 }, updated_at: now } });
    await revokeSessions(tx, { account_id: accountId }, reason, now);
    await tx.security_events.create({ data: event("SESSION_REVOKED", "SUCCESS", now, accountId) });
  });
}

const LOCK_MINUTES = [1, 2, 4, 8, 15] as const;
export type FailureOutcome = { readonly kind: "COUNTED"; readonly count: number } | { readonly kind: "LOCKED"; readonly until: Date } | { readonly kind: "BLOCKED" };

/** PWD-002: 5 failures in 15 minutes, escalating lock, blocked attempts never extend it. */
export async function recordPasswordFailure(db: PrismaClient, accountId: string, clock: Clock): Promise<FailureOutcome> {
  return inTransaction(db, async (tx): Promise<FailureOutcome> => {
    await lockAccounts(tx, [accountId]);
    const now = read(clock);
    const key = { account_id_category: { account_id: accountId, category: "PASSWORD" } };
    const row = await tx.authentication_lockouts.findUnique({ where: key });
    if (row?.locked_until && row.locked_until > now) return { kind: "BLOCKED" };
    const inWindow = row !== null && +now - +row.window_started_at < 900_000 && row.locked_until === null;
    const count = inWindow ? row.failure_count + 1 : 1;
    const level = row?.lock_level ?? 0;
    const locks = count >= 5;
    const minutes = LOCK_MINUTES[Math.min(level, LOCK_MINUTES.length - 1)] ?? 15;
    const until = locks ? new Date(+now + minutes * 60_000) : null;
    const data = { failure_count: count, window_started_at: inWindow ? row.window_started_at : now,
      lock_level: locks ? level + 1 : level, locked_until: until, last_failure_at: now, updated_at: now };
    await tx.authentication_lockouts.upsert({ where: key, create: { account_id: accountId, category: "PASSWORD", ...data }, update: data });
    return until ? { kind: "LOCKED", until } : { kind: "COUNTED", count };
  });
}

/** One atomic statement: no row is returned once the budget is used up. Its own transaction only sets the isolation level. */
export async function admit(db: PrismaClient, scope: string, identifier: Uint8Array<ArrayBuffer>, limit: number, windowSeconds: number, now: Date): Promise<boolean> {
  const start = new Date(Math.floor(+now / (windowSeconds * 1000)) * windowSeconds * 1000);
  const end = new Date(+start + windowSeconds * 1000);
  const rows = await inTransaction(db, (tx) => tx.$queryRaw<unknown[]>`
    INSERT INTO identity.rate_limit_buckets AS b (scope, identifier_digest, window_start, window_end, count)
    VALUES (${scope}, ${identifier}, ${start}, ${end}, 1)
    ON CONFLICT (scope, identifier_digest, window_start) DO UPDATE SET count = b.count + 1 WHERE b.count < ${limit}
    RETURNING b.count`);
  return rows.length === 1;
}

async function hasPermission(tx: Tx, accountId: string, code: string): Promise<boolean> {
  return (await tx.account_roles.count({ where: { account_id: accountId, roles: { status: "ACTIVE",
    role_permissions: { some: { permissions: { code, status: "ACTIVE" } } } } } })) > 0;
}
export type AdminResult = "DONE" | "DENIED";

export async function suspendAccount(db: PrismaClient, actorId: string, targetId: string, now: Date): Promise<AdminResult> {
  return inTransaction(db, async (tx): Promise<AdminResult> => {
    const accounts = await lockAccounts(tx, [actorId, targetId]);
    if (actorId === targetId || accounts.get(actorId)?.status !== "ACTIVE" || accounts.get(targetId)?.status !== "ACTIVE") return "DENIED";
    if (!(await hasPermission(tx, actorId, "identity.account.suspend"))) return "DENIED";
    await tx.accounts.update({ where: { account_id: targetId }, data: { status: "SUSPENDED", security_version: { increment: 1 }, updated_at: now } });
    await revokeSessions(tx, { account_id: targetId }, "SUSPENDED", now);
    await tx.security_events.create({ data: { ...event("ACCOUNT_SUSPENDED", "SUCCESS", now, targetId), actor_account_id: actorId } });
    return "DONE";
  });
}

export async function changeRole(db: PrismaClient, actorId: string, targetId: string, roleId: string, change: "ASSIGN" | "REVOKE", now: Date): Promise<AdminResult> {
  return inTransaction(db, async (tx): Promise<AdminResult> => {
    await lockAuthorizationGate(tx);
    const accounts = await lockAccounts(tx, [actorId, targetId]);
    if (actorId === targetId || accounts.get(actorId)?.status !== "ACTIVE" || !accounts.has(targetId)) return "DENIED";
    if (!(await hasPermission(tx, actorId, "identity.role.assign"))) return "DENIED";
    const role = await tx.roles.findUnique({ where: { role_id: roleId } });
    if (!role || role.protected) return "DENIED";
    if (change === "ASSIGN" && (role.status !== "ACTIVE" || accounts.get(targetId)?.status !== "ACTIVE")) return "DENIED";
    const key = { account_id: targetId, role_id: roleId };
    if (change === "ASSIGN") {
      await tx.account_roles.createMany({ data: [{ ...key, assigned_at: now, assigned_by_account_id: actorId }], skipDuplicates: true });
    } else {
      await tx.account_roles.deleteMany({ where: key });
    }
    await tx.security_events.create({ data: { ...event(change === "ASSIGN" ? "ROLE_ASSIGNED" : "ROLE_REVOKED", "SUCCESS", now, targetId), actor_account_id: actorId } });
    return "DONE";
  });
}

/** Touches no target account, so only the gate serializes two of these. */
export async function removeRolePermission(db: PrismaClient, actorId: string, roleId: string, permissionId: string, now: Date,
  test: { readonly skipGate?: boolean; readonly beforeWrite?: () => Promise<void> } = {}): Promise<AdminResult> {
  return inTransaction(db, async (tx): Promise<AdminResult> => {
    if (!test.skipGate) await lockAuthorizationGate(tx);
    if ((await lockAccounts(tx, [actorId])).get(actorId)?.status !== "ACTIVE") return "DENIED";
    if (!(await hasPermission(tx, actorId, "identity.role.manage"))) return "DENIED";
    await test.beforeWrite?.();
    await tx.role_permissions.deleteMany({ where: { role_id: roleId, permission_id: permissionId } });
    await tx.security_events.create({ data: event("ROLE_PERMISSIONS_CHANGED", "SUCCESS", now, actorId) });
    return "DONE";
  });
}

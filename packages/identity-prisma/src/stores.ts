import { EmailClaimConflictError, IdentityUnavailableError, type AccountState, type AccountStatus, type SessionState, type Transaction, type VerificationMode } from "@kernovale/identity-core";
import { Prisma } from "./generated/client.js";
import type { Tx } from "./transaction.js";

type NormalizedEmail = AccountState["email"]["normalized"];
const PURPOSE = "EMAIL_VERIFICATION";
/** Prisma wants its own buffer type. */
export const bytes = (value: Uint8Array): Uint8Array<ArrayBuffer> => new Uint8Array(value);

/** A change that must hit exactly one row. Anything else is a bug, and the transaction rolls back. */
async function one(change: Promise<{ count: number }>, what: string): Promise<void> {
  const { count } = await change;
  if (count !== 1) throw new Error(`${what} changed ${String(count)} rows`);
}

interface HolderRow {
  readonly account_id: string;
  readonly status: AccountStatus;
  readonly security_version: number;
  readonly original_email: string;
  readonly normalized_email: NormalizedEmail;
  readonly expires_at: Date | null;
}

interface SessionRow {
  readonly session_id: string;
  readonly account_id: string;
  readonly security_version: number;
  readonly device_name: string | null;
  readonly created_at: Date;
  readonly last_activity_at: Date;
  readonly idle_timeout_seconds: number;
  readonly idle_expires_at: Date;
  readonly absolute_expires_at: Date;
  readonly revoked_at: Date | null;
}
export const sessionOf = (row: SessionRow): SessionState => ({
  sessionId: row.session_id, accountId: row.account_id, securityVersion: row.security_version, deviceName: row.device_name, createdAt: row.created_at, lastActivityAt: row.last_activity_at,
  idleTimeoutSeconds: row.idle_timeout_seconds, idleExpiresAt: row.idle_expires_at, absoluteExpiresAt: row.absolute_expires_at, revokedAt: row.revoked_at });

/** The stores of one transaction. */
export function createStores(tx: Tx): Transaction {
  // One statement: Prisma would read a relation with a second one, and the account can change or disappear in between.
  const holder = async (where: Prisma.Sql): Promise<AccountState | undefined> => {
    const [row] = await tx.$queryRaw<HolderRow[]>`
      SELECT a.account_id, a.status, a.security_version, c.original_email, c.normalized_email, c.expires_at
        FROM identity.account_email_claims c JOIN identity.accounts a USING (account_id)
       WHERE c.claim_type = 'CURRENT' AND ${where}`;
    return row && {
      accountId: row.account_id,
      status: row.status,
      securityVersion: row.security_version,
      email: { original: row.original_email, normalized: row.normalized_email },
      pendingUntil: row.expires_at,
    };
  };
  /** A time never precedes the one it follows, also after a failover to a server whose clock is behind. */
  const end = (which: Prisma.Sql, reason: string, now: Date) => tx.$queryRaw<{ session_id: string }[]>`
    UPDATE identity.sessions SET revoked_at = greatest(${now}::timestamptz, last_activity_at), revoked_reason = ${reason} WHERE revoked_at IS NULL AND ${which} RETURNING session_id`;
  const byEmail = (email: NormalizedEmail) => holder(Prisma.sql`c.normalized_email = ${email}`);
  const lockRow = async (accountId: string): Promise<void> => {
    await tx.$queryRaw`SELECT 1 FROM identity.accounts WHERE account_id = ${accountId}::uuid FOR UPDATE`;
  };

  return {
    // Cut to milliseconds like every Date, so that a stored time is never later than the clock it came from.
    async now() {
      const [row] = await tx.$queryRaw<{ now: Date; read_only: string }[]>`SELECT date_trunc('milliseconds', clock_timestamp()) AS now, current_setting('transaction_read_only') AS read_only`;
      if (!row) throw new Error("no time");
      if (row.read_only !== "off") throw new IdentityUnavailableError("DATABASE_UNAVAILABLE");
      return row.now;
    },

    accounts: {
      findByEmail: byEmail,
      /*
       * Lock and read are separate statements. One statement that joins and locks would return the new
       * account row after a wait, but the old claim. The address can move to another account during the wait.
       */
      async lockByEmail(email) {
        let found = await byEmail(email);
        for (let round = 1; found && round <= 5; round++) {
          await lockRow(found.accountId);
          const current = await byEmail(email);
          if (!current || current.accountId === found.accountId) return current;
          found = current;
        }
        if (found) throw new IdentityUnavailableError("CONTENTION");
        return undefined;
      },
      async lock(accountId) {
        await lockRow(accountId);
        return holder(Prisma.sql`c.account_id = ${accountId}::uuid`);
      },
      find: (accountId) => holder(Prisma.sql`c.account_id = ${accountId}::uuid`),
      async raiseSecurityVersion(accountId, now) {
        await one(tx.accounts.updateMany({ where: { account_id: accountId }, data: { security_version: { increment: 1 }, updated_at: now } }), "raiseSecurityVersion");
      },
      async createPending({ accountId, email, passwordHash, now, pendingUntil }) {
        await tx.accounts.createMany({ data: { account_id: accountId, status: "PENDING_VERIFICATION", created_at: now, updated_at: now } });
        // ON CONFLICT DO NOTHING waits like a plain insert. But that one would fail, and PostgreSQL writes the address of a failed insert into its log.
        const { count } = await tx.account_email_claims.createMany({ skipDuplicates: true, data: {
          normalized_email: email.normalized, original_email: email.original, account_id: accountId, claim_type: "CURRENT", created_at: now, expires_at: pendingUntil } });
        if (count !== 1) throw new EmailClaimConflictError("the address was claimed by another transaction");
        await tx.password_credentials.createMany({ data: { account_id: accountId, password_hash: passwordHash, updated_at: now } });
      },
      async releasePending(accountId, now) {
        await one(tx.accounts.updateMany({ where: { account_id: accountId, status: "PENDING_VERIFICATION" }, data: { status: "DELETED", deleted_at: now, updated_at: now } }), "releasePending");
        await tx.account_email_claims.deleteMany({ where: { account_id: accountId } });
        await tx.password_credentials.deleteMany({ where: { account_id: accountId } });
      },
      async activate(accountId, now) {
        await one(tx.accounts.updateMany({ where: { account_id: accountId, status: "PENDING_VERIFICATION" }, data: { status: "ACTIVE", activated_at: now, updated_at: now } }), "activate");
        await one(tx.account_email_claims.updateMany({ where: { account_id: accountId, claim_type: "CURRENT" }, data: { verified_at: now, expires_at: null } }), "activate claim");
      },
    },

    credentials: {
      async find(accountId) {
        const row = await tx.password_credentials.findFirst({ where: { account_id: accountId } });
        return row ? { passwordHash: row.password_hash, revision: row.revision } : undefined;
      },
      async replace(accountId, passwordHash, now) {
        await one(tx.password_credentials.updateMany({ where: { account_id: accountId }, data: { password_hash: passwordHash, revision: { increment: 1 }, updated_at: now } }), "replace credential");
      },
      async renewHash(accountId, oldHash, newHash, now) {
        // The condition is enough without the account lock: a password that changed meanwhile has another hash.
        await tx.password_credentials.updateMany({ where: { account_id: accountId, password_hash: oldHash }, data: { password_hash: newHash, updated_at: now } });
      },
    },

    devices: {
      async lock(digest, { accountId, securityVersion }, now) {
        const [row] = await tx.$queryRaw<{ device_id: string; created_at: Date; last_used_at: Date; expires_at: Date }[]>`
          SELECT device_id, created_at, last_used_at, expires_at FROM identity.familiar_devices
           WHERE token_digest = ${bytes(digest)} AND account_id = ${accountId}::uuid AND security_version = ${securityVersion}::integer AND expires_at > ${now}
             FOR UPDATE`;
        return row && { deviceId: row.device_id, digest, issuedAt: row.created_at, lastUsedAt: row.last_used_at, expiresAt: row.expires_at };
      },
      async add({ deviceId, digest, issuedAt, lastUsedAt, expiresAt }, { accountId, securityVersion }) {
        await tx.familiar_devices.createMany({ data: { device_id: deviceId, account_id: accountId, token_digest: bytes(digest), security_version: securityVersion, created_at: issuedAt, last_used_at: lastUsedAt, expires_at: expiresAt } });
      },
      async renew({ deviceId, digest, issuedAt, lastUsedAt, expiresAt }) {
        await one(tx.familiar_devices.updateMany({ where: { device_id: deviceId }, data: { token_digest: bytes(digest), created_at: issuedAt, last_used_at: lastUsedAt, expires_at: expiresAt } }), "renew device");
      },
      async keepLastUsed(accountId, currentId, count) {
        await tx.$executeRaw`
          DELETE FROM identity.familiar_devices WHERE device_id IN (
            SELECT device_id FROM identity.familiar_devices WHERE account_id = ${accountId}::uuid AND device_id <> ${currentId}::uuid
             ORDER BY last_used_at DESC, created_at DESC, device_id OFFSET ${count - 1}::integer)`;
      },
    },

    lockouts: {
      async find({ accountId, deviceId }) {
        const row = await tx.authentication_lockouts.findFirst({ where: { account_id: accountId, category: "PASSWORD", device_id: deviceId } });
        return row ? { recentFailures: row.recent_failures, level: row.lock_level, lockedUntil: row.locked_until } : undefined;
      },
      async save({ accountId, deviceId, newId }, { recentFailures, level, lockedUntil }, now) {
        const values = { recent_failures: [...recentFailures], lock_level: level, locked_until: lockedUntil, updated_at: now };
        // The account lock keeps others out between the two statements.
        const { count } = await tx.authentication_lockouts.updateMany({ where: { account_id: accountId, category: "PASSWORD", device_id: deviceId }, data: values });
        if (count === 0) await tx.authentication_lockouts.createMany({ data: { lockout_id: newId, account_id: accountId, category: "PASSWORD", device_id: deviceId, ...values } });
      },
    },

    sessions: {
      async create(session, now) {
        await tx.sessions.createMany({ data: {
          session_id: session.sessionId, account_id: session.accountId, security_version: session.securityVersion, primary_method: "PASSWORD", device_name: session.deviceName,
          created_at: now, last_activity_at: now, idle_timeout_seconds: session.idleTimeoutSeconds, idle_expires_at: session.idleExpiresAt, absolute_expires_at: session.absoluteExpiresAt } });
        await tx.refresh_tokens.createMany({ data: { refresh_token_id: session.refreshTokenId, session_id: session.sessionId, token_digest: bytes(session.refreshDigest), issued_at: now } });
      },
      async find(sessionId) {
        const row = await tx.sessions.findFirst({ where: { session_id: sessionId } });
        return row ? sessionOf(row) : undefined;
      },
      async findByRefreshToken(digest) {
        // One statement, so that token and session are of the same moment.
        const [row] = await tx.$queryRaw<(SessionRow & { refresh_token_id: string; issued_at: Date; consumed_at: Date | null })[]>`
          SELECT t.refresh_token_id, t.issued_at, t.consumed_at, s.* FROM identity.refresh_tokens t JOIN identity.sessions s USING (session_id) WHERE t.token_digest = ${bytes(digest)}`;
        return row && { token: { refreshTokenId: row.refresh_token_id, issuedAt: row.issued_at, consumedAt: row.consumed_at }, session: sessionOf(row) };
      },
      async rotate(sessionId, { refreshTokenId }, next, at) {
        await one(tx.refresh_tokens.updateMany({ where: { refresh_token_id: refreshTokenId, session_id: sessionId, consumed_at: null }, data: { consumed_at: at } }), "rotate");
        await tx.refresh_tokens.createMany({ data: { refresh_token_id: next.refreshTokenId, session_id: sessionId, token_digest: bytes(next.digest), previous_token_id: refreshTokenId, issued_at: at } });
      },
      async revoke(sessionId, reason, now) {
        return (await end(Prisma.sql`session_id = ${sessionId}::uuid`, reason, now)).length === 1;
      },
      async revokeAll(accountId, reason, now) {
        return (await end(Prisma.sql`account_id = ${accountId}::uuid AND idle_expires_at > ${now}`, reason, now)).map((row) => row.session_id);
      },
      async listLive({ accountId, securityVersion }, now, after, limit) {
        const rows = await tx.sessions.findMany({
          // The idle deadline is never later than the absolute one, which a check of the table guarantees.
          where: { account_id: accountId, security_version: securityVersion, revoked_at: null, idle_expires_at: { gt: now },
            ...(after && { OR: [{ created_at: { lt: after.createdAt } }, { created_at: after.createdAt, session_id: { lt: after.sessionId } }] }) },
          orderBy: [{ created_at: "desc" }, { session_id: "desc" }], take: limit });
        return rows.map(sessionOf);
      },
      async lock(sessionId) {
        await tx.$queryRaw`SELECT 1 FROM identity.sessions WHERE session_id = ${sessionId}::uuid FOR UPDATE`;
      },
      async recordActivity(sessionId, now, idleExpiresAt) {
        await one(tx.sessions.updateMany({ where: { session_id: sessionId, revoked_at: null }, data: { last_activity_at: now, idle_expires_at: idleExpiresAt } }), "recordActivity");
      },
    },

    proofs: {
      async findAccountByLink(digest) {
        return (await tx.security_action_tokens.findFirst({ where: { token_digest: bytes(digest), format: "LINK", purpose: PURPOSE }, select: { account_id: true } }))?.account_id;
      },
      async findOpen(accountId) {
        const row = await tx.security_action_tokens.findFirst({ where: { account_id: accountId, purpose: PURPOSE, consumed_at: null, invalidated_at: null } });
        return row ? {
          proofId: row.token_id, accountId: row.account_id, mode: row.format as VerificationMode, digest: row.token_digest, keyId: row.key_id,
          normalizedEmail: row.target_normalized_email, securityVersion: row.security_version,
          attempts: row.attempt_count, maxAttempts: row.max_attempts, expiresAt: row.expires_at,
        } : undefined;
      },
      async issue(proof, now) {
        await tx.security_action_tokens.createMany({ data: {
          token_id: proof.proofId, account_id: proof.accountId, purpose: PURPOSE, format: proof.mode, token_digest: bytes(proof.digest), key_id: proof.keyId,
          target_normalized_email: proof.normalizedEmail, security_version: proof.securityVersion, max_attempts: proof.maxAttempts, created_at: now, expires_at: proof.expiresAt } });
      },
      async invalidateOpen(accountId, now) {
        const ended = await tx.security_action_tokens.updateManyAndReturn({
          where: { account_id: accountId, purpose: PURPOSE, consumed_at: null, invalidated_at: null }, data: { invalidated_at: now }, select: { token_id: true } });
        return ended[0]?.token_id;
      },
      async consume(proofId, now) {
        await one(tx.security_action_tokens.updateMany({ where: { token_id: proofId, consumed_at: null, invalidated_at: null }, data: { consumed_at: now } }), "consume");
      },
      async addAttempt(proofId) {
        await one(tx.security_action_tokens.updateMany({ where: { token_id: proofId, consumed_at: null, invalidated_at: null }, data: { attempt_count: { increment: 1 } } }), "addAttempt");
      },
      async giveBackAttempt(proofId) {
        // One statement, because the caller holds no lock.
        await tx.$executeRaw`
          UPDATE identity.security_action_tokens SET attempt_count = attempt_count - 1
           WHERE token_id = ${proofId}::uuid AND attempt_count > 0 AND consumed_at IS NULL AND invalidated_at IS NULL`;
      },
    },

    messages: {
      async enqueue(message) {
        await tx.$executeRaw`
          INSERT INTO identity.outbox_messages
            (message_id, type, correlation_id, payload_ciphertext, payload_key_id, payload_nonce, payload_tag, status, next_attempt_at, created_at, expires_at)
          VALUES (${message.messageId}::uuid, ${message.type}, ${message.correlationId}::uuid, ${bytes(message.ciphertext)}, ${message.keyId},
                  ${bytes(message.nonce)}, ${bytes(message.tag)}, 'PENDING', statement_timestamp(), statement_timestamp(), ${message.expiresAt})`;
      },
      async cancel(correlationId) {
        // Also takes the message away from a worker that holds it.
        await tx.$executeRaw`
          UPDATE identity.outbox_messages
             SET status = 'CANCELLED', completed_at = statement_timestamp(), lease_until = NULL, claim_token = NULL,
                 payload_ciphertext = NULL, payload_key_id = NULL, payload_nonce = NULL, payload_tag = NULL
           WHERE correlation_id = ${correlationId}::uuid AND status IN ('PENDING', 'LEASED')`;
      },
    },

    roles: {
      async find(code) {
        const role = await tx.roles.findFirst({ where: { code } });
        if (!role) return undefined;
        // Retired permissions count too: somebody could activate them again.
        const identityPermissions = await tx.role_permissions.count({ where: { role_id: role.role_id, permissions: { code: { startsWith: "identity." } } } });
        return { roleId: role.role_id, retired: role.status !== "ACTIVE", markedAsDefault: role.is_default, hasIdentityPermission: identityPermissions > 0 };
      },
      async assign(accountId, roleId, now) {
        await tx.account_roles.createMany({ data: { account_id: accountId, role_id: roleId, assigned_at: now } });
      },
      async givesIdentityPermission(accountId) {
        const count = await tx.account_roles.count({ where: { account_id: accountId, roles: { status: "ACTIVE", role_permissions: { some: { permissions: { status: "ACTIVE", code: { startsWith: "identity." } } } } } } });
        return count > 0;
      },
    },

    events: {
      async append(events) {
        // As arrays, because a statement holds no more than 65,535 parameters.
        const of = <T>(read: (event: (typeof events)[number]) => T) => events.map(read);
        await tx.$executeRaw`
          INSERT INTO identity.security_events (event_id, event_type, outcome, occurred_at, subject_account_id, session_id, trace_id, metadata)
          SELECT id::uuid, type, outcome, at, account::uuid, session::uuid, trace, CASE WHEN reason IS NULL THEN '{}'::jsonb ELSE jsonb_build_object('reason', reason) END
            FROM unnest(${of((e) => e.eventId)}::text[], ${of((e) => e.type)}::text[], ${of((e) => e.outcome)}::text[], ${of((e) => e.occurredAt)}::timestamptz[], ${of((e) => e.accountId)}::text[],
              ${of((e) => e.sessionId ?? null)}::text[], ${of((e) => e.traceId)}::text[], ${of((e) => e.reason ?? null)}::text[]) AS e (id, type, outcome, at, account, session, trace, reason)`;
      },
    },
  };
}

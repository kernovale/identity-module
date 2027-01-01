import { EmailClaimConflictError, IdentityUnavailableError, type AccountState, type AccountStatus, type Transaction, type VerificationMode } from "@kernovale/identity-core";
import { isEmailClaimConflict } from "./errors.js";
import type { Tx } from "./transaction.js";

const PURPOSE = "EMAIL_VERIFICATION";
/** Prisma wants its own buffer type. */
export const bytes = (value: Uint8Array): Uint8Array<ArrayBuffer> => new Uint8Array(value);

/** A change that must hit exactly one row. Anything else is a bug, and the transaction rolls back. */
async function one(change: Promise<{ count: number }>, what: string): Promise<void> {
  const { count } = await change;
  if (count !== 1) throw new Error(`${what} changed ${String(count)} rows`);
}

/** The stores of one transaction. */
export function createStores(tx: Tx): Transaction {
  const holder = async (where: { normalized_email: string } | { account_id: string }): Promise<AccountState | undefined> => {
    const claim = await tx.account_email_claims.findFirst({ where: { ...where, claim_type: "CURRENT" }, include: { accounts: true } });
    return claim ? {
      accountId: claim.account_id,
      status: claim.accounts.status as AccountStatus,
      securityVersion: claim.accounts.security_version,
      email: { original: claim.original_email, normalized: claim.normalized_email },
      pendingUntil: claim.expires_at,
    } : undefined;
  };
  const lockRow = async (accountId: string): Promise<void> => {
    await tx.$queryRaw`SELECT 1 FROM identity.accounts WHERE account_id = ${accountId}::uuid FOR UPDATE`;
  };

  return {
    // Cut to milliseconds like every Date, so that a stored time is never later than the clock it came from.
    async now() {
      const rows = await tx.$queryRaw<{ now: Date }[]>`SELECT date_trunc('milliseconds', clock_timestamp()) AS now`;
      if (!rows[0]) throw new Error("no time");
      return rows[0].now;
    },

    accounts: {
      findByEmail: (email) => holder({ normalized_email: email }),
      /*
       * Lock and read are separate statements. One statement that joins and locks would return the new
       * account row after a wait, but the old claim. The address can move to another account during the wait.
       */
      async lockByEmail(email) {
        let found = await holder({ normalized_email: email });
        for (let round = 1; found && round <= 5; round++) {
          await lockRow(found.accountId);
          const current = await holder({ normalized_email: email });
          if (!current || current.accountId === found.accountId) return current;
          found = current;
        }
        if (found) throw new IdentityUnavailableError("CONTENTION");
        return undefined;
      },
      async lock(accountId) {
        await lockRow(accountId);
        return holder({ account_id: accountId });
      },
      async createPending({ accountId, email, passwordHash, now, pendingUntil }) {
        await tx.accounts.createMany({ data: { account_id: accountId, status: "PENDING_VERIFICATION", created_at: now, updated_at: now } });
        try {
          await tx.account_email_claims.createMany({ data: {
            normalized_email: email.normalized, original_email: email.original, account_id: accountId, claim_type: "CURRENT", created_at: now, expires_at: pendingUntil } });
        } catch (error) {
          throw isEmailClaimConflict(error) ? new EmailClaimConflictError("the address was claimed by another transaction") : error;
        }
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
        return (await tx.password_credentials.findFirst({ where: { account_id: accountId } }))?.password_hash;
      },
      async replace(accountId, passwordHash, now) {
        await one(tx.password_credentials.updateMany({ where: { account_id: accountId }, data: { password_hash: passwordHash, revision: { increment: 1 }, updated_at: now } }), "replace credential");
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
    },

    events: {
      async append(event) {
        await tx.security_events.createMany({ data: {
          event_id: event.eventId, event_type: event.type, outcome: event.outcome, occurred_at: event.occurredAt,
          subject_account_id: event.accountId, trace_id: event.traceId, metadata: event.reason === undefined ? {} : { reason: event.reason } } });
      },
    },
  };
}

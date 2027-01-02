// EXPERIMENTAL. Just enough of AUTH-001 to give the outbox a real reason, proof and audit event.
import { randomUUID } from "node:crypto";
import type { Prisma, PrismaClient } from "../../sp-002/identity/generated/client.ts";
import { digest, inTransaction, lockAccounts, newToken } from "../../sp-003/src/operations.ts";
import type { SecretCipher } from "../../sp-005/src/secrets.ts";
import { cancelMessages, enqueue, sealMessage } from "./outbox.ts";

type Tx = Prisma.TransactionClient;
const TYPE = "EMAIL_VERIFICATION";

async function issue(tx: Tx, accountId: string, tokenId: string, proof: string, email: string, now: Date, expiresAt: Date): Promise<void> {
  await tx.security_action_tokens.create({ data: {
    token_id: tokenId, account_id: accountId, purpose: TYPE, format: "LINK", token_digest: digest(proof), target_normalized_email: email.toUpperCase(),
    security_version: 1, max_attempts: 5, created_at: now, expires_at: expiresAt } });
  await tx.security_events.create({ data: {
    event_id: randomUUID(), event_type: "EMAIL_VERIFICATION_REQUESTED", outcome: "SUCCESS", occurred_at: now, subject_account_id: accountId } });
}

export interface Issued { readonly accountId: string; readonly tokenId: string; readonly messageId: string; readonly proof: string }
export type Fault = { readonly beforeCommit?: () => Promise<void> };

export async function registerPending(db: PrismaClient, cipher: SecretCipher, email: string, ttlMs = 3_600_000, fault: Fault = {}): Promise<Issued> {
  const now = new Date();
  const [accountId, tokenId, proof, expiresAt] = [randomUUID(), randomUUID(), newToken(), new Date(+now + ttlMs)];
  const message = sealMessage(cipher, TYPE, tokenId, { to: email, proof }, expiresAt);
  await inTransaction(db, async (tx) => {
    await tx.accounts.create({ data: { account_id: accountId, status: "PENDING_VERIFICATION", created_at: now, updated_at: now } });
    await tx.account_email_claims.create({ data: {
      normalized_email: email.toUpperCase(), original_email: email, account_id: accountId, claim_type: "CURRENT", created_at: now, expires_at: new Date(+now + 86_400_000) } });
    await issue(tx, accountId, tokenId, proof, email, now, expiresAt);
    await enqueue(tx, message);
    await fault.beforeCommit?.();
  });
  return { accountId, tokenId, messageId: message.messageId, proof };
}

/** Replaces the proof and cancels the older message in one transaction. */
export async function resend(db: PrismaClient, cipher: SecretCipher, accountId: string, email: string): Promise<Issued> {
  const now = new Date();
  const [tokenId, proof, expiresAt] = [randomUUID(), newToken(), new Date(+now + 3_600_000)];
  const message = sealMessage(cipher, TYPE, tokenId, { to: email, proof }, expiresAt);
  await inTransaction(db, async (tx) => {
    await lockAccounts(tx, [accountId]);
    const live = await tx.security_action_tokens.findMany({ where: { account_id: accountId, purpose: TYPE, consumed_at: null, invalidated_at: null } });
    for (const token of live) {
      await tx.security_action_tokens.update({ where: { token_id: token.token_id }, data: { invalidated_at: now } });
      await cancelMessages(tx, token.token_id);
    }
    await issue(tx, accountId, tokenId, proof, email, now, expiresAt);
    await enqueue(tx, message);
  });
  return { accountId, tokenId, messageId: message.messageId, proof };
}

/** What a mailed proof is worth when it arrives, however late. */
export async function proofIsLive(db: PrismaClient, proof: string): Promise<boolean> {
  return (await db.security_action_tokens.count({ where: {
    token_digest: digest(proof), format: "LINK", consumed_at: null, invalidated_at: null, expires_at: { gt: new Date() } } })) === 1;
}

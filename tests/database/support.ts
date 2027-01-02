import { randomUUID } from "node:crypto";
import { checkConfiguration, type IdentityConfigurationInput, type MailContent, type OutboxQueue } from "../../packages/identity-core/dist/index.js";
import { createMailWorker, MailRefusedError, type KeyDefinition, type MailSender, type OutgoingMail, type WorkerEvent } from "../../packages/identity-node/src/index.js";
import { Keyring } from "../../packages/identity-node/src/keys.js";
import { createMessageSealer } from "../../packages/identity-node/src/sealer.js";
import type { IdentityPersistence } from "../../packages/identity-prisma/src/index.js";
import type { TestDatabase } from "../../packages/identity-prisma/test/support.js";

/** The shortest times that the configuration allows. */
export const FAST = { concurrency: 5, maxAttempts: 3, deliveryTimeoutMs: 1000, leaseMs: 2000, backoffBaseMs: 1000, backoffCapMs: 4000, pollMs: 100 };
export const settings = (outbox: Partial<typeof FAST> = {}, more: Partial<IdentityConfigurationInput> = {}) =>
  checkConfiguration({ verification: { confirmationPage: "https://app.example.test/verify" }, mfa: { mode: "DISABLED" }, accessTokens: { issuer: "https://identity.example.test", audience: "product" }, productWords: ["Kernovale"], trustedProxies: "none", ...more, outbox: { ...FAST, ...outbox } });
export const LINK = "https://app.example.test/verify#proof=secret";

export class TestSender implements MailSender {
  readonly sent: OutgoingMail[] = [];
  answer: (mail: OutgoingMail, signal: AbortSignal) => Promise<void> = () => Promise.resolve();
  check() { return Promise.resolve([]); }
  async send(mail: OutgoingMail, signal: AbortSignal) { this.sent.push(mail); await this.answer(mail, signal); }
  get recipients() { return this.sent.map(({ content }) => content.to); }
}
export const refuse = () => Promise.reject(new MailRefusedError("no"));
export const fail = () => Promise.reject(new Error("550 owner@example.test is not here"));

export async function startWorker(queue: OutboxQueue, keys: readonly KeyDefinition[], options: { outbox?: Partial<typeof FAST>; sender?: MailSender & { check(): Promise<never[]> } } = {}) {
  const sender = new TestSender();
  const events: WorkerEvent[] = [];
  const worker = await createMailWorker(settings(options.outbox), { queue, keys, checks: [], mail: options.sender ?? sender, observe: (event) => { events.push(event); } });
  return { worker, sender, events };
}

export interface Row extends Record<string, unknown> { status: string; last_error: string | null; attempt_count: number; payload_ciphertext: Buffer | null; claim_token: string | null; wait_ms: number }
export const rows = (db: TestDatabase) => db.query<Row>("SELECT *, (extract(epoch FROM next_attempt_at - statement_timestamp()) * 1000)::integer AS wait_ms FROM identity.outbox_messages ORDER BY created_at, message_id");
export const row = async (db: TestDatabase, messageId: string): Promise<Row> => {
  const found = (await rows(db)).find((item) => item["message_id"] === messageId);
  if (!found) throw new Error("no such message");
  return found;
};
/** Everything that waits is due now, in the same order. */
export const due = (db: TestDatabase) => db.query("UPDATE identity.outbox_messages SET next_attempt_at = next_attempt_at - interval '1 hour' WHERE status = 'PENDING'");
export const endLeases = (db: TestDatabase) => db.query("UPDATE identity.outbox_messages SET lease_until = statement_timestamp() - interval '1 second' WHERE status = 'LEASED'");

export async function enqueue(persistence: IdentityPersistence, keys: readonly KeyDefinition[], content: MailContent = { type: "EMAIL_VERIFICATION", to: "owner@example.test", link: LINK }, lifetimeMs = 3_600_000, correlationId: string | null = null): Promise<string> {
  const messageId = randomUUID();
  const sealer = createMessageSealer(new Keyring("outbox-payload", "keys.outbox", keys));
  await persistence.unitOfWork.run(async (tx) => {
    const now = await tx.now();
    await tx.messages.enqueue(sealer.seal({ messageId, correlationId, expiresAt: new Date(now.getTime() + lifetimeMs) }, content));
  });
  return messageId;
}
export const to = (address: string): MailContent => ({ type: "EMAIL_VERIFICATION", to: address, link: LINK });

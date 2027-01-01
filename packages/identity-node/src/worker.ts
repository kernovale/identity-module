import { randomInt } from "node:crypto";
import {
  IdentityConfigurationError, IdentityUnavailableError, type ClaimedMessage, type IdentityConfiguration, type MailContent, type OutboxQueue, type StartupCheck,
} from "@kernovale/identity-core";
import { keyProblems, Keyring, type KeyDefinition } from "./keys.js";
import { MailRefusedError, type MailSender, type OutgoingMail } from "./mail.js";
import { workerFingerprint } from "./security.js";
import { openMessage, PayloadKeyMissingError, PayloadMismatchError, PayloadUnreadableError } from "./sealer.js";

export type WorkerPolicy = IdentityConfiguration["outbox"];
/**
 * DELIVERED: the provider took it. DISCARDED: a message that is never sent. RETRY: failed, later again. FAILED: refused for good.
 * EXPIRED: not sent in time. LOST: cancelled, or taken by another worker. NOT_SENT: no longer valid right before sending. UNRECORDED: the database did not
 * take the result, so the mail may be sent again.
 */
export type DeliveryOutcome = "DELIVERED" | "DISCARDED" | "RETRY" | "FAILED" | "EXPIRED" | "LOST" | "NOT_SENT" | "KEY_UNAVAILABLE" | "PAYLOAD_UNREADABLE" | "UNRECORDED" | "INTERNAL_ERROR";
/** For metrics and alerts: fixed codes, message IDs and counts. `waiting` counts messages this worker skips because of their key. */
export interface WorkerEvent { readonly code: DeliveryOutcome | "OUTBOX_UNAVAILABLE"; readonly messageId?: string; readonly waiting?: number }

export interface MailWorkerOptions {
  /** From the persistence adapter. */
  readonly queue: OutboxQueue;
  /** The same `outbox` keys as the API. */
  readonly keys: readonly KeyDefinition[];
  readonly mail: MailSender & StartupCheck;
  /** The check of the persistence adapter. */
  readonly checks: readonly StartupCheck[];
  /** Must not wait. Its errors are ignored. */
  readonly observe?: (event: WorkerEvent) => void | Promise<void>;
}

/** Half fixed, half random: bounded, never zero, and workers do not retry in step. */
export function backoffMs({ backoffBaseMs, backoffCapMs }: WorkerPolicy, attempt: number): number {
  const full = Math.min(backoffCapMs, backoffBaseMs * 2 ** Math.min(attempt - 1, 30));
  const half = Math.ceil(full / 2);
  return half + randomInt(full - half + 1);
}

/** Until the time is over or the signal aborts. */
const pause = (ms: number, signal: AbortSignal): Promise<void> => new Promise((resume) => {
  if (signal.aborted) { resume(); return; }
  const end = () => { clearTimeout(timer); signal.removeEventListener("abort", end); resume(); };
  const timer = setTimeout(end, ms);
  signal.addEventListener("abort", end, { once: true });
});

export interface MailWorker {
  /** Cleans up, then handles one batch and returns its outcomes. Rejects when the database cannot answer. */
  runOnce(): Promise<readonly DeliveryOutcome[]>;
  start(): void;
  /** Claims nothing more, then waits for the deliveries in progress. Each ends with its timeout. */
  stop(): Promise<void>;
  /** Equal on workers with the same policy and keys, and to `workerFingerprint` of the API. */
  readonly fingerprint: string;
}

/** A result is written up to three times. The pauses outlast a short outage, take a tenth of the lease and hardly delay a stop. */
const resultPauseMs = ({ leaseMs }: WorkerPolicy): number => Math.min(leaseMs / 20, 3000);

/** Checks keys, mail settings and database first. Throws IdentityConfigurationError. */
export async function createMailWorker(configuration: IdentityConfiguration, options: MailWorkerOptions): Promise<MailWorker> {
  const ring = new Keyring("outbox-payload", "keys.outbox", options.keys);
  const problems = [...keyProblems([ring]), ...(await Promise.all([options.mail, ...options.checks].map((check) => check.check()))).flat()];
  if (problems.length > 0) throw new IdentityConfigurationError(problems);
  return new OutboxWorker(configuration.outbox, ring, workerFingerprint(configuration, ring), options);
}

/**
 * Delivers waiting mail at least once: a crash between sending and recording sends again. No transaction is open
 * while it sends. Any number of workers can run at once (SP-008).
 */
class OutboxWorker implements MailWorker {
  readonly #policy: WorkerPolicy;
  readonly #ring: Keyring;
  readonly #queue: OutboxQueue;
  readonly #mail: MailSender;
  readonly #observe: (event: WorkerEvent) => void | Promise<void>;
  /**
   * What this worker learned about each key ID. Its keys never change.
   * PROVEN: opened a message. UNAVAILABLE: unknown or revoked. A number: could not read a message, so the
   * key may be wrong; skipped until that time of the monotonic clock, then tried with one message.
   */
  readonly #keys = new Map<string, "PROVEN" | "UNAVAILABLE" | number>();
  #countAt = 0;
  #running: { readonly stop: AbortController; readonly done: Promise<void> } | undefined;

  constructor(policy: WorkerPolicy, ring: Keyring, readonly fingerprint: string, { queue, mail, observe = () => undefined }: Pick<MailWorkerOptions, "queue" | "observe"> & { readonly mail: MailSender }) {
    this.#policy = policy;
    this.#ring = ring;
    this.#queue = queue;
    this.#mail = mail;
    this.#observe = observe;
  }

  async runOnce(): Promise<readonly DeliveryOutcome[]> {
    for (const { messageId, status } of await this.#queue.sweep(this.#policy.maxAttempts)) this.#report({ code: status, messageId });
    await this.#countSkipped();
    // A worker with a bad key fails at once and would win most claims from healthy ones, so it leaves that key alone.
    const skipped = [...this.#keys].filter(([, state]) => state !== "PROVEN");
    // All keys in doubt that are due together: one without messages must not hold up the others.
    const retry = skipped.filter(([, state]) => typeof state === "number" && state <= performance.now()).map(([id]) => id);
    let batch = retry.length > 0 ? await this.#queue.claimInDoubt({ ...this.#policy, limit: 1 }, retry) : [];
    if (batch.length === 0) batch = await this.#queue.claim({ ...this.#policy, limit: this.#policy.concurrency }, skipped.map(([id]) => id));
    return Promise.all(batch.map((message) => this.#process(message)));
  }

  start(): void {
    if (this.#running) throw new Error("already started");
    const stop = new AbortController();
    this.#running = { stop, done: this.#loop(stop.signal) };
  }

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
        this.#report({ code: "OUTBOX_UNAVAILABLE" });
      }
      if (!busy) await pause(this.#policy.pollMs, stop);
    }
  }

  /** Skipped messages have no outcome, so their number is reported. */
  async #countSkipped(): Promise<void> {
    const skipped = [...this.#keys].filter(([, state]) => state !== "PROVEN");
    if (skipped.length === 0 || performance.now() < this.#countAt) return;
    this.#countAt = performance.now() + this.#policy.backoffBaseMs;
    for (const code of ["KEY_UNAVAILABLE", "PAYLOAD_UNREADABLE"] as const) {
      const ids = skipped.filter(([, state]) => (state === "UNAVAILABLE") === (code === "KEY_UNAVAILABLE")).map(([id]) => id);
      const waiting = ids.length > 0 ? await this.#queue.countWaiting(ids) : 0;
      if (waiting > 0) this.#report({ code, waiting });
    }
  }

  #report(event: WorkerEvent): void {
    // Covers an exception and a rejected promise. Neither may stop deliveries.
    void Promise.resolve().then(() => this.#observe(event)).catch(() => undefined);
  }

  async #process(message: ClaimedMessage): Promise<DeliveryOutcome> {
    let code: DeliveryOutcome;
    try {
      code = await this.#attempt(message);
    } catch (error) {
      // The lease ends by itself, and the message is claimed again.
      code = error instanceof IdentityUnavailableError ? "UNRECORDED" : "INTERNAL_ERROR";
    }
    this.#report({ code, messageId: message.messageId });
    return code;
  }

  async #attempt(message: ClaimedMessage): Promise<DeliveryOutcome> {
    const queue = this.#queue;
    let content: MailContent;
    try {
      content = openMessage(this.#ring, message);
      this.#keys.set(message.keyId, "PROVEN");
    } catch (error) {
      if (error instanceof PayloadMismatchError) {
        this.#keys.set(message.keyId, "PROVEN");
        return await queue.finish(message, "FAILED", "PAYLOAD_INVALID") ? "FAILED" : "LOST";
      }
      // Our outage, not a failed delivery: it costs no attempt, and the expiry bounds it. Ending the message
      // instead would let one worker with a wrong key empty the queue.
      const code = error instanceof PayloadKeyMissingError ? "KEY_UNAVAILABLE" : "PAYLOAD_UNREADABLE";
      if (code === "KEY_UNAVAILABLE") this.#keys.set(message.keyId, "UNAVAILABLE");
      // With a proven key the message itself is damaged, and nothing else has to wait. A newer format does pause the key.
      else if (!(error instanceof PayloadUnreadableError && this.#keys.get(message.keyId) === "PROVEN")) this.#keys.set(message.keyId, performance.now() + this.#policy.backoffBaseMs);
      return await queue.release(message, backoffMs(this.#policy, 1), code, true) ? code : "LOST";
    }
    if (content.type === "DISCARDED") return await queue.finish(message, "DELIVERED", null) ? "DISCARDED" : "LOST";
    if (!await queue.maySend(message, this.#policy.deliveryTimeoutMs)) return "NOT_SENT";
    try {
      await this.#send({ messageId: message.messageId, expiresAt: message.expiresAt, content });
    } catch (error) {
      // The error can contain the address, so it goes nowhere.
      if (error instanceof MailRefusedError) return await queue.finish(message, "FAILED", "REJECTED") ? "FAILED" : "LOST";
      return await queue.release(message, backoffMs(this.#policy, message.attempt), "DELIVERY_FAILED", false) ? "RETRY" : "LOST";
    }
    return this.#finishDelivered(message);
  }

  /** The timeout holds even when the sender ignores the signal. */
  async #send(mail: OutgoingMail): Promise<void> {
    const timeout = new AbortController();
    let timer: NodeJS.Timeout | undefined;
    try {
      await Promise.race([
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => { const error = new Error("delivery timeout"); reject(error); timeout.abort(error); }, this.#policy.deliveryTimeoutMs);
        }),
        this.#mail.send(mail, timeout.signal),
      ]);
    } finally {
      clearTimeout(timer);
    }
  }

  /** The mail is out, so a result that is not recorded means a duplicate. The claim token makes repeating safe. */
  async #finishDelivered(message: ClaimedMessage): Promise<DeliveryOutcome> {
    for (let attempt = 1; ; attempt++) {
      try {
        if (await this.#queue.finish(message, "DELIVERED", null)) return "DELIVERED";
        // After an error, this can also mean that the first try did commit.
        return attempt === 1 ? "LOST" : "UNRECORDED";
      } catch (error) {
        if (attempt >= 3) throw error;
        await new Promise((done) => { setTimeout(done, resultPauseMs(this.#policy)); });
      }
    }
  }
}

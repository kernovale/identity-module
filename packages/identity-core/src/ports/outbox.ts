import type { SealedMessage } from "./security.js";

/** A message one worker holds until the lease ends. */
export interface ClaimedMessage extends SealedMessage {
  /** New for every claim. Only the current holder can finish or release the message. */
  readonly claimToken: string;
  /** Counts this claim. */
  readonly attempt: number;
}
/** A message that ended without a worker holding it. */
export interface EndedMessage { readonly messageId: string; readonly status: "EXPIRED" | "FAILED" }
export interface ClaimRule { readonly limit: number; readonly leaseMs: number; readonly maxAttempts: number }

/**
 * What the delivery worker needs from the database (SP-008). Every call is its own short transaction on the
 * clock of the database, and throws IdentityUnavailableError when it cannot answer.
 */
export interface OutboxQueue {
  /** Ends messages that expired or have no attempts left, removes their payload and says which. Never one that a worker holds. */
  sweep(maxAttempts: number): Promise<readonly EndedMessage[]>;
  /** Takes the messages that have waited longest, except those sealed with `skippedKeys`. */
  claim(rule: ClaimRule, skippedKeys: readonly string[]): Promise<readonly ClaimedMessage[]>;
  /**
   * Takes messages sealed with `keys` only, to find out whether a key in doubt works: first the newest that nobody
   * failed to read, then the unreadable ones in turn, so that no damaged message holds up a good one for ever.
   */
  claimInDoubt(rule: ClaimRule, keys: readonly string[]): Promise<readonly ClaimedMessage[]>;
  /** The last check before sending: still held, not expired, and the lease lasts for a full delivery. */
  maySend(message: ClaimedMessage, deliveryTimeoutMs: number): Promise<boolean>;
  /** Ends the message and removes its payload. False when it is no longer held. */
  finish(message: ClaimedMessage, status: "DELIVERED" | "FAILED", error: string | null): Promise<boolean>;
  /** Gives it back for later. False when it is no longer held. `refund` takes the attempt back. */
  release(message: ClaimedMessage, delayMs: number, error: string, refund: boolean): Promise<boolean>;
  /** Open messages sealed with these keys. */
  countWaiting(keys: readonly string[]): Promise<number>;
}

import type { AccountState } from "../domain/account/account.js";
import type { EmailAddress } from "../domain/email/email-address.js";
import type { SealedMessage, StoredDigest, VerificationMode } from "./security.js";

/** Another transaction took the address first. Ends the transaction; the use case starts again. */
export class EmailClaimConflictError extends Error { override readonly name = "EmailClaimConflictError"; }

export interface UnitOfWork {
  /**
   * One read committed transaction on the primary. Commits when the work returns, also when it returns a refusal,
   * and rolls back when it throws. `work` can run again after a deadlock or lock timeout, so it changes nothing outside the transaction.
   * Throws IdentityUnavailableError when the database cannot answer.
   */
  run<T>(work: (tx: Transaction) => Promise<T>): Promise<T>;
}

/** Callers lock the account before they read or change anything that belongs to it, except where a method says otherwise. */
export interface Transaction {
  /** The database clock at this moment, not at the start of the transaction. */
  now(): Promise<Date>;
  readonly accounts: AccountStore;
  readonly credentials: CredentialStore;
  readonly proofs: ProofStore;
  readonly messages: MessageStore;
  readonly roles: RoleStore;
  readonly events: EventStore;
}

export interface AccountStore {
  /** Without a lock. Only good for choosing what to do next. */
  findByEmail(normalizedEmail: string): Promise<AccountState | undefined>;
  /** Locks the account that holds the address and reads it again under the lock. */
  lockByEmail(normalizedEmail: string): Promise<AccountState | undefined>;
  lock(accountId: string): Promise<AccountState | undefined>;
  /** Account, unverified claim and credential. Throws EmailClaimConflictError. */
  createPending(account: { readonly accountId: string; readonly email: EmailAddress; readonly passwordHash: string; readonly now: Date; readonly pendingUntil: Date }): Promise<void>;
  /** Marks an unverified account DELETED and removes its claim and credential. */
  releasePending(accountId: string, now: Date): Promise<void>;
  /** ACTIVE, with a verified claim that no longer expires. */
  activate(accountId: string, now: Date): Promise<void>;
}

export interface CredentialStore {
  find(accountId: string): Promise<string | undefined>;
  replace(accountId: string, passwordHash: string, now: Date): Promise<void>;
}

export interface VerificationProof extends StoredDigest {
  readonly proofId: string;
  readonly accountId: string;
  readonly mode: VerificationMode;
  readonly normalizedEmail: string;
  readonly securityVersion: number;
  readonly attempts: number;
  readonly maxAttempts: number;
  readonly expiresAt: Date;
}
export interface ProofStore {
  /** Without a lock: the account to lock for a link. */
  findAccountByLink(digest: Uint8Array): Promise<string | undefined>;
  /** The one proof of the account that is neither used nor replaced. It can be expired. */
  findOpen(accountId: string): Promise<VerificationProof | undefined>;
  issue(proof: Omit<VerificationProof, "attempts">, now: Date): Promise<void>;
  /** Ends the open proof, if any, and returns its ID. */
  invalidateOpen(accountId: string, now: Date): Promise<string | undefined>;
  consume(proofId: string, now: Date): Promise<void>;
  addAttempt(proofId: string): Promise<void>;
  /** Called without the account lock, so it is one conditional UPDATE: never below zero, never on a proof that is used or replaced. */
  giveBackAttempt(proofId: string): Promise<void>;
}

export interface MessageStore {
  enqueue(message: SealedMessage): Promise<void>;
  /** Ends open messages of a proof and removes their payload. */
  cancel(correlationId: string): Promise<void>;
}

export interface DefaultRole {
  readonly roleId: string;
  readonly retired: boolean;
  /** Set by deployment. Keeps administration permissions away from the role. */
  readonly markedAsDefault: boolean;
  readonly hasIdentityPermission: boolean;
}
export interface RoleStore {
  find(code: string): Promise<DefaultRole | undefined>;
  assign(accountId: string, roleId: string, now: Date): Promise<void>;
}

/** Without personal data. */
export interface SecurityEvent {
  readonly eventId: string;
  readonly type: "ACCOUNT_REGISTERED" | "ACCOUNT_ACTIVATED" | "ACCOUNT_DELETED" | "EMAIL_VERIFICATION_REQUESTED" | "EMAIL_VERIFICATION_COMPLETED";
  readonly outcome: "SUCCESS" | "FAILURE";
  readonly accountId: string;
  readonly occurredAt: Date;
  readonly traceId: string | null;
  readonly reason?: "REGISTRATION_EXPIRED" | "WRONG_PASSWORD" | "WRONG_CODE" | "REGISTRATION_RESTARTED";
}
/** Only inserts, so it needs no account lock. */
export interface EventStore { append(event: SecurityEvent): Promise<void> }

export interface LimitDecision {
  readonly allowed: boolean;
  /** Database clock. */
  readonly now: Date;
  readonly retryAfterSeconds: number;
}
export interface SlidingDecision extends LimitDecision {
  /** Names this one entry for giveBackSliding. Opaque, because a Date loses the microseconds of PostgreSQL. Empty when refused. */
  readonly entry: string;
}
/** Each call is its own transaction and decides under a lock, across all replicas. A refusal changes nothing. */
export interface RateLimits {
  takeFixed(scope: string, identifier: Uint8Array, rule: { readonly limit: number; readonly windowSeconds: number }): Promise<LimitDecision>;
  /** Admits when fewer than `limit` entries lie in the window and the last one is at least `intervalSeconds` old. */
  takeSliding(scope: string, identifier: Uint8Array, rule: { readonly limit: number; readonly windowSeconds: number; readonly intervalSeconds: number }): Promise<SlidingDecision>;
  /** Removes exactly this entry, also when another has the same time. */
  giveBackSliding(scope: string, identifier: Uint8Array, entry: string): Promise<void>;
}

import type { AccountState } from "../domain/account/account.js";
import type { EmailAddress } from "../domain/email/email-address.js";
import type { FailureCounter } from "../domain/lockout/lockout.js";
import type { RevocationReason, SessionState } from "../domain/session/session.js";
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
  /**
   * The database clock at this moment, not at the start of the transaction.
   * Throws IdentityUnavailableError on a server that only reads. It can lag behind, so what it does not know may exist.
   */
  now(): Promise<Date>;
  readonly accounts: AccountStore;
  readonly credentials: CredentialStore;
  readonly proofs: ProofStore;
  readonly messages: MessageStore;
  readonly roles: RoleStore;
  readonly events: EventStore;
  readonly devices: DeviceStore;
  readonly lockouts: LockoutStore;
  readonly sessions: SessionStore;
}

export interface AccountStore {
  /** Without a lock. Only good for choosing what to do next. */
  findByEmail(normalizedEmail: string): Promise<AccountState | undefined>;
  /** Locks the account that holds the address and reads it again under the lock. */
  lockByEmail(normalizedEmail: string): Promise<AccountState | undefined>;
  lock(accountId: string): Promise<AccountState | undefined>;
  /** Without a lock. */
  find(accountId: string): Promise<AccountState | undefined>;
  /** Ends every session, device and proof that holds the version of before. */
  raiseSecurityVersion(accountId: string, now: Date): Promise<void>;
  /** Account, unverified claim and credential. Throws EmailClaimConflictError. */
  createPending(account: { readonly accountId: string; readonly email: EmailAddress; readonly passwordHash: string; readonly now: Date; readonly pendingUntil: Date }): Promise<void>;
  /** Marks an unverified account DELETED and removes its claim and credential. */
  releasePending(accountId: string, now: Date): Promise<void>;
  /** ACTIVE, with a verified claim that no longer expires. */
  activate(accountId: string, now: Date): Promise<void>;
}

export interface PasswordCredential {
  readonly passwordHash: string;
  /** Changes with the password, not with a new hash of the same password. */
  readonly revision: number;
}
export interface CredentialStore {
  find(accountId: string): Promise<PasswordCredential | undefined>;
  replace(accountId: string, passwordHash: string, now: Date): Promise<void>;
  /** The same password with current parameters. Needs no account lock: changes nothing when the old hash is gone. */
  renewHash(accountId: string, oldHash: string, newHash: string, now: Date): Promise<void>;
}

/** Selects a failure counter and never signs anybody in (M3 decision A1). */
export interface FamiliarDevice { readonly deviceId: string; readonly digest: Uint8Array; readonly issuedAt: Date; readonly lastUsedAt: Date; readonly expiresAt: Date }
export interface DeviceStore {
  /** Undefined unless it belongs to this account, has the current security version, and has not expired. Locks the row, because cleanup takes no account lock. */
  lock(digest: Uint8Array, account: Pick<AccountState, "accountId" | "securityVersion">, now: Date): Promise<FamiliarDevice | undefined>;
  add(device: FamiliarDevice, account: Pick<AccountState, "accountId" | "securityVersion">): Promise<void>;
  renew(device: FamiliarDevice): Promise<void>;
  /** Removes all but `count` devices, with their counters. Keeps `currentId` and then those with the latest `lastUsedAt`. */
  keepLastUsed(accountId: string, currentId: string, count: number): Promise<void>;
}

export interface LockoutStore {
  /** `deviceId` null is the general counter of the account. */
  find(counter: { readonly accountId: string; readonly deviceId: string | null }): Promise<FailureCounter | undefined>;
  save(counter: { readonly accountId: string; readonly deviceId: string | null; readonly newId: string }, value: FailureCounter, now: Date): Promise<void>;
}

export interface NewSession {
  readonly sessionId: string;
  readonly accountId: string;
  readonly securityVersion: number;
  readonly deviceName: string | null;
  readonly idleTimeoutSeconds: number;
  readonly idleExpiresAt: Date;
  readonly absoluteExpiresAt: Date;
  readonly refreshTokenId: string;
  readonly refreshDigest: Uint8Array;
}
export interface RefreshToken {
  readonly refreshTokenId: string;
  readonly issuedAt: Date;
  /** Set once it was exchanged for its successor. */
  readonly consumedAt: Date | null;
}
/** The place after one session in a list that is ordered by time and then ID. */
export interface SessionPosition { readonly createdAt: Date; readonly sessionId: string }
export interface SessionStore {
  /** The session and the first token of its refresh family. */
  create(session: NewSession, now: Date): Promise<void>;
  find(sessionId: string): Promise<SessionState | undefined>;
  findByRefreshToken(digest: Uint8Array): Promise<{ readonly token: RefreshToken; readonly session: SessionState } | undefined>;
  /** Uses `token` up and adds its successor. `at` is not before the time `token` was issued. */
  rotate(sessionId: string, token: RefreshToken, next: { readonly refreshTokenId: string; readonly digest: Uint8Array }, at: Date): Promise<void>;
  /** False when it was revoked before. */
  revoke(sessionId: string, reason: RevocationReason, now: Date): Promise<boolean>;
  /** Every session of the account that has not ended yet, and returns their IDs. */
  revokeAll(accountId: string, reason: RevocationReason, now: Date): Promise<readonly string[]>;
  /** Live ones of this account and version, newest first. Needs no lock. */
  listLive(account: Pick<AccountState, "accountId" | "securityVersion">, now: Date, after: SessionPosition | undefined, limit: number): Promise<readonly SessionState[]>;
  /**
   * For activity, which takes no account lock. Call `find` afterwards: one statement that locks and reads,
   * or one conditional UPDATE, could judge the row by what it held before the wait (M3 decision A6).
   */
  lock(sessionId: string): Promise<void>;
  recordActivity(sessionId: string, now: Date, idleExpiresAt: Date): Promise<void>;
}

/** For every protected request. */
export interface SessionAccess {
  /**
   * Session, account and clock in one statement on the primary. Throws IdentityUnavailableError on a server
   * that only reads, because it can lag behind a revocation.
   */
  find(sessionId: string): Promise<{ readonly now: Date; readonly session?: SessionState; readonly account?: Pick<AccountState, "accountId" | "status" | "securityVersion"> }>;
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
  /** True for an administrator: an active role of the account holds an active `identity.*` permission. */
  givesIdentityPermission(accountId: string): Promise<boolean>;
}

/** Without personal data. */
export interface SecurityEvent {
  readonly eventId: string;
  readonly type: "ACCOUNT_REGISTERED" | "ACCOUNT_ACTIVATED" | "ACCOUNT_DELETED" | "EMAIL_VERIFICATION_REQUESTED" | "EMAIL_VERIFICATION_COMPLETED"
    | "AUTHENTICATION_ATTEMPT" | "AUTHENTICATION_LOCKED" | "SESSION_CREATED" | "SESSION_REVOKED" | "REFRESH_TOKEN_REUSE_DETECTED";
  readonly outcome: "SUCCESS" | "FAILURE";
  readonly accountId: string;
  readonly sessionId?: string;
  readonly occurredAt: Date;
  readonly traceId: string | null;
  readonly reason?: "REGISTRATION_EXPIRED" | "WRONG_PASSWORD" | "WRONG_CODE" | "REGISTRATION_RESTARTED" | RevocationReason;
}
/** Only inserts, so it needs no account lock. */
export interface EventStore {
  /** In one statement, because one security change can end thousands of sessions. */
  append(events: readonly SecurityEvent[]): Promise<void>;
}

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
  /** Says what takeFixed would, without counting. */
  peekFixed(scope: string, identifier: Uint8Array, rule: { readonly limit: number; readonly windowSeconds: number }): Promise<LimitDecision>;
  /** Admits when fewer than `limit` entries lie in the window and the last one is at least `intervalSeconds` old. */
  takeSliding(scope: string, identifier: Uint8Array, rule: { readonly limit: number; readonly windowSeconds: number; readonly intervalSeconds: number }): Promise<SlidingDecision>;
  /** Removes exactly this entry, also when another has the same time. */
  giveBackSliding(scope: string, identifier: Uint8Array, entry: string): Promise<void>;
}

/** SEC-005 for refusals that anybody can cause without end: counted per minute, never written one by one (M3 decision A9). */
export interface RefusalCounts {
  /** Returns at once and never throws. `scope` has up to 40 capital letters and underscores. No addresses, accounts or pseudonyms. */
  add(type: "RATE_LIMIT_EXCEEDED" | "AUTHENTICATION_ATTEMPT" | "CSRF_REJECTED", scope: string): void;
}

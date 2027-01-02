import type { ConfigurationProblem, IdentityConfiguration } from "../configuration/configuration.js";
import type { RateLimits, RefusalCounts, SessionAccess, UnitOfWork } from "./persistence.js";
import type { AccessTokens, AddressStandards, MessageSealer, OpaqueTokens, PasswordBlocklist, PasswordHasher, Pseudonyms, VerificationProofs } from "./security.js";

export interface RuntimeTools {
  /** UUID version 4 from a cryptographic source. */
  uuid(): string;
  /** SHA-256 in hexadecimal. */
  sha256(text: string): string;
  /** Resolves after this time, never earlier, and never rejects. */
  delay(milliseconds: number): Promise<void>;
}

/** What an adapter found wrong with its own settings, keys or data. Never contains secret values. */
export interface StartupCheck { check(): Promise<readonly ConfigurationProblem[]> }

/** For metrics and alerts. Must not throw and must not wait. */
export interface OperationalEvent {
  /** `MFA_UNAVAILABLE`: an administrator with the right password was refused, because no second step exists yet. */
  /**
   * `REFUSALS_NOT_WRITTEN`: from the persistence, once for each time it starts to fail. Counts wait in memory until then.
   * `REUSE_NOT_RECORDED`: a used refresh token came back, and its session may not have been ended. A thief may still have it.
   * `SESSION_NOT_REPLACED`: the session that a browser had before its new login still lives.
   * `UNDELIVERED_SESSION_NOT_ENDED`: a login failed after its session was made, and that session still lives. Nobody has its credentials.
   */
  readonly code: "DEFAULT_ROLE_UNSAFE" | "MFA_UNAVAILABLE" | "PASSWORD_REHASH_FAILED" | "SESSION_NOT_REPLACED" | "UNDELIVERED_SESSION_NOT_ENDED" | "REUSE_NOT_RECORDED" | "REFUSALS_NOT_WRITTEN";
}

export interface IdentityPorts {
  readonly runtime: RuntimeTools;
  readonly addresses: AddressStandards;
  readonly hasher: PasswordHasher;
  readonly blocklist: PasswordBlocklist;
  readonly proofs: VerificationProofs;
  readonly tokens: OpaqueTokens;
  readonly accessTokens: AccessTokens;
  readonly pseudonyms: Pseudonyms;
  readonly sealer: MessageSealer;
  readonly unitOfWork: UnitOfWork;
  readonly rateLimits: RateLimits;
  readonly sessionAccess: SessionAccess;
  readonly refusals: RefusalCounts;
  /** One per adapter that can be misconfigured: key rings, blocklist, database. */
  readonly checks: readonly StartupCheck[];
  /** Names every key for the fingerprint: purpose, ID and a check value. Never key material. */
  readonly keyIds: readonly string[];
  observe(event: OperationalEvent): void;
}
export type PortFactory = (configuration: IdentityConfiguration) => IdentityPorts;

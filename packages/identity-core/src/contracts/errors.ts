import type { PasswordRejection } from "../domain/credential/password-policy.js";

/** Depends only on the caller's own input, or on a proof the caller holds. */
export interface ValidationIssue {
  readonly field: "email" | "password" | "newPassword" | "proof" | "deviceName" | "limit" | "cursor";
  readonly reason: "MALFORMED" | "WRONG_MODE" | PasswordRejection;
}

/** Expected refusals. None of them says whether an address has an account. */
export type RegistrationError =
  | { readonly code: "VALIDATION_FAILED"; readonly issues: readonly ValidationIssue[] }
  | { readonly code: "RATE_LIMIT_EXCEEDED"; readonly retryAfterSeconds: number };
export type ConfirmationError =
  | RegistrationError
  /** The proof is wrong, expired, used, replaced or has no attempts left. Never says which. */
  | { readonly code: "INVALID_CHALLENGE" }
  /** The proof is valid, the original password is not. */
  | { readonly code: "AUTHENTICATION_FAILED" };

export type LoginError =
  | RegistrationError
  /** Unknown address, wrong password, locked, not active, or a missing step. Never says which. */
  | { readonly code: "AUTHENTICATION_FAILED" };

/** Unknown, used, ended or not ours. Never says which. */
type SessionInvalid = { readonly code: "SESSION_INVALID" };
/** The token is authentic, and a refresh can replace it. */
type AccessTokenExpired = { readonly code: "ACCESS_TOKEN_EXPIRED" };
export type AccessError = SessionInvalid | AccessTokenExpired;
export type RefreshError = SessionInvalid | { readonly code: "RATE_LIMIT_EXCEEDED"; readonly retryAfterSeconds: number };
export type SessionListError = SessionInvalid | { readonly code: "VALIDATION_FAILED"; readonly issues: readonly ValidationIssue[] };

export type UnavailableReason =
  | "DATABASE_UNAVAILABLE"
  /** The answer to COMMIT was lost. The change may or may not exist, so never retry automatically. */
  | "OUTCOME_UNKNOWN"
  | "HASHING_BUSY"
  | "KEY_UNAVAILABLE"
  | "BLOCKLIST_UNAVAILABLE"
  | "DEFAULT_ROLE_UNSAFE"
  | "CONTENTION";

/** Infrastructure cannot answer safely. Adapters throw it, HTTP maps it to 503. */
export class IdentityUnavailableError extends Error {
  override readonly name = "IdentityUnavailableError";
  constructor(readonly reason: UnavailableReason, options?: { readonly cause?: unknown }) {
    super(`identity is unavailable: ${reason}`, options);
  }
}

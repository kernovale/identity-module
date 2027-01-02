import type { NormalizedPassword } from "../domain/credential/password-policy.js";
import type { DomainStandard } from "../domain/email/email-address.js";

export type VerificationMode = "LINK" | "OTP";

export interface AddressStandards extends DomainStandard {
  /** What one client is for rate limits: an IPv4 address, or the /64 network of an IPv6 address. Undefined when invalid. */
  clientNetwork(ipAddress: string): string | undefined;
}

/** Argon2id behind a bounded queue. A full queue throws IdentityUnavailableError with HASHING_BUSY. */
export interface PasswordHasher {
  hash(password: NormalizedPassword): Promise<string>;
  verify(hash: string, password: NormalizedPassword): Promise<boolean>;
  /** Current parameters and no password that matches. Checking it costs as much as a real one. */
  readonly dummyHash: string;
  /** True when a new hash would use other parameters. */
  isOutdated(hash: string): boolean;
}

/** For refresh and device tokens: 256 random bits, of which only the SHA-256 digest is stored. */
export interface OpaqueTokens {
  issue(): { readonly secret: string; readonly digest: Uint8Array };
  /** Undefined when the text cannot be such a token. */
  digest(secret: string): Uint8Array | undefined;
}

export interface AccessTokenSubject { readonly accountId: string; readonly sessionId: string }
/** What an authentic token says. Its times are not judged yet, because only the clock of the database may do that. */
export interface AccessClaims extends AccessTokenSubject {
  readonly issuedAt: Date;
  readonly expiresAt: Date;
  /** When the key that signed it stops counting. Null for the active key. */
  readonly keyUsableUntil: Date | null;
}
/** SES-001. A valid token is necessary and never sufficient: the session in the database decides. */
export interface AccessTokens {
  /** Runs inside a transaction, so the key must be local. Both times are whole seconds. Throws IdentityUnavailableError with KEY_UNAVAILABLE. */
  issue(subject: AccessTokenSubject, issuedAt: Date, expiresAt: Date): Promise<string>;
  /** Checks form, key, signature, issuer and audience. Undefined when it is not one of ours. A failing key throws KEY_UNAVAILABLE. */
  verify(token: string): Promise<AccessClaims | undefined>;
}

export interface PasswordBlocklist {
  /** Gets the password in NFC and lower case. */
  contains(password: string): boolean | Promise<boolean>;
}

export interface StoredDigest {
  readonly digest: Uint8Array;
  /** Set for codes, which need a keyed digest. Null for links. */
  readonly keyId: string | null;
}
export interface IssuedProof extends StoredDigest {
  /** Goes into the message and nowhere else. */
  readonly secret: string;
}
/** A missing key throws IdentityUnavailableError with KEY_UNAVAILABLE. */
export interface VerificationProofs {
  /** At least 256 random bits, in characters that need no escaping in a URL. */
  issueLink(): IssuedProof;
  /** Six digits. The digest is bound to the proof ID. */
  issueCode(proofId: string): IssuedProof;
  /** Undefined when the text cannot be a link proof. */
  linkDigest(secret: string): Uint8Array | undefined;
  /** Constant time. */
  codeMatches(stored: StoredDigest, proofId: string, code: string): boolean;
}

/** Keyed digest of a rate-limit identifier, so that tables hold no addresses. */
export interface Pseudonyms {
  digest(scope: string, identifier: string): Uint8Array;
}

export type MailContent =
  | { readonly type: "EMAIL_VERIFICATION"; readonly to: string; readonly link: string }
  | { readonly type: "EMAIL_VERIFICATION"; readonly to: string; readonly code: string }
  | { readonly type: "ACCOUNT_EXISTS_NOTICE"; readonly to: string }
  /** A used refresh token came back, so one session was ended (SES-003). */
  | { readonly type: "REFRESH_TOKEN_REUSE_NOTICE"; readonly to: string }
  /** Never sent. It makes requests that send nothing do the same work. */
  | { readonly type: "DISCARDED" };
export interface SealedMessage {
  readonly messageId: string;
  readonly type: MailContent["type"];
  /** The proof a message carries. Ends the message when the proof ends. */
  readonly correlationId: string | null;
  readonly expiresAt: Date;
  readonly ciphertext: Uint8Array;
  readonly keyId: string;
  readonly nonce: Uint8Array;
  readonly tag: Uint8Array;
}
export interface MessageSealer {
  /**
   * Runs inside a transaction, so it must not wait for anything.
   * Every payload, DISCARDED included, is padded to one size.
   */
  seal(message: Pick<SealedMessage, "messageId" | "correlationId" | "expiresAt">, content: MailContent): SealedMessage;
}

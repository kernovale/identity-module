import type { EmailAddress } from "../email/email-address.js";

export const PASSWORD_MIN = 15;
export const PASSWORD_MAX = 128;
/** UTF-16 units before normalization. Every password the policy accepts is far shorter. */
export const PASSWORD_RAW_MAX = 2048;
/** Characters that must remain outside product words and the address. */
const MIN_REMAINING = 8;

export type PasswordRejection = "TOO_SHORT" | "TOO_LONG" | "TOO_PREDICTABLE" | "BLOCKLISTED";
declare const normalized: unique symbol;
/** NFC text. Only normalizePassword creates it, so hashing cannot skip normalization. */
export type NormalizedPassword = string & { readonly [normalized]: true };

/** No trimming and no policy. Undefined when the input can never be a password. */
export function normalizePassword(input: string): NormalizedPassword | undefined {
  if (input.length === 0 || input.length > PASSWORD_RAW_MAX || /\p{Surrogate}/u.test(input)) return undefined;
  return input.normalize("NFC") as NormalizedPassword;
}

/** PWD-001 without the blocklist. Undefined means accepted. */
export function checkPassword(password: NormalizedPassword, forbidden: readonly string[]): PasswordRejection | undefined {
  const length = Array.from(password).length;
  if (length < PASSWORD_MIN) return "TOO_SHORT";
  if (length > PASSWORD_MAX) return "TOO_LONG";
  return remaining(password, forbidden) < MIN_REMAINING ? "TOO_PREDICTABLE" : undefined;
}

/** Counts characters that belong to no forbidden term. Overlapping terms and their order make no difference. */
function remaining(password: string, forbidden: readonly string[]): number {
  const text = Array.from(password.toLowerCase());
  const covered = new Set<number>();
  for (const term of forbidden.map((value) => Array.from(value.normalize("NFC").toLowerCase()))) {
    if (term.length === 0) continue;
    for (let start = 0; start + term.length <= text.length; start++) {
      if (term.every((character, i) => text[start + i] === character)) term.forEach((_, i) => covered.add(start + i));
    }
  }
  return text.length - covered.size;
}

/** The address in every stored form, and its local part when it is long enough to matter. */
export function emailTerms(email: Pick<EmailAddress, "original" | "normalized">): string[] {
  const local = email.normalized.slice(0, email.normalized.lastIndexOf("@"));
  return [email.original, email.normalized, ...(local.length >= 4 ? [local] : [])];
}

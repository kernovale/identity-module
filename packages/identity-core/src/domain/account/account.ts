import type { EmailAddress } from "../email/email-address.js";

export type AccountStatus = "PENDING_VERIFICATION" | "ACTIVE" | "SUSPENDED" | "DELETED";

export interface AccountState {
  readonly accountId: string;
  readonly status: AccountStatus;
  readonly securityVersion: number;
  readonly email: Pick<EmailAddress, "original" | "normalized">;
  /** End of an unverified registration. Null once the address is verified. */
  readonly pendingUntil: Date | null;
}

/** Enforced here and not by the cleanup job (ACC-002). */
export const isLivePending = (account: AccountState, now: Date): boolean =>
  account.status === "PENDING_VERIFICATION" && account.pendingUntil !== null && account.pendingUntil > now;

/** False for a registration that ran out, even while its rows still exist. */
export const isLive = (account: AccountState, now: Date): boolean =>
  account.status === "ACTIVE" || account.status === "SUSPENDED" || isLivePending(account, now);

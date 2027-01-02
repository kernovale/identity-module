import type { AccountState } from "../account/account.js";

export type RevocationReason = "LOGOUT" | "REPLACED" | "NOT_DELIVERED" | "REFRESH_REUSE" | "REVOKED_BY_OWNER" | "LOGOUT_ALL" | "SECURITY_CHANGE";

export interface SessionState {
  readonly sessionId: string;
  readonly accountId: string;
  /** Of the account when the session began. */
  readonly securityVersion: number;
  readonly deviceName: string | null;
  readonly createdAt: Date;
  readonly lastActivityAt: Date;
  readonly idleTimeoutSeconds: number;
  readonly idleExpiresAt: Date;
  readonly absoluteExpiresAt: Date;
  readonly revokedAt: Date | null;
}

const ACTIVITY_INTERVAL_MS = 60_000;

/** SES-001. The only rule for whether a session still works. Both deadlines end it exactly at their time. */
export const isLive = (session: SessionState, account: Pick<AccountState, "accountId" | "status" | "securityVersion"> | undefined, now: Date): boolean =>
  account?.accountId === session.accountId && account.status === "ACTIVE" && account.securityVersion === session.securityVersion
  && session.revokedAt === null && session.idleExpiresAt > now && session.absoluteExpiresAt > now;

/**
 * SES-002. The new idle deadline of a live session, or undefined when the last activity is less than a minute old.
 * Never later than the absolute deadline, and never earlier than before, also when the clock stepped back.
 */
export function idleDeadlineAfterActivity(session: SessionState, now: Date): Date | undefined {
  if (now.getTime() - session.lastActivityAt.getTime() < ACTIVITY_INTERVAL_MS) return undefined;
  const next = Math.min(now.getTime() + session.idleTimeoutSeconds * 1000, session.absoluteExpiresAt.getTime());
  return new Date(Math.max(next, session.idleExpiresAt.getTime()));
}

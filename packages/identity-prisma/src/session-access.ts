import { IdentityUnavailableError, type AccountStatus, type SessionAccess } from "@kernovale/identity-core";
import type { PrismaClient } from "./generated/client.js";
import { sessionOf } from "./stores.js";
import { readOnce } from "./transaction.js";

type Row = { readonly now: Date; readonly read_only: string } & Partial<Parameters<typeof sessionOf>[0]> & { readonly status: AccountStatus | null; readonly account_version: number | null; readonly found: boolean };

/** SES-001. Runs for every protected request, so it is one statement with two lookups by primary key. */
export const createSessionAccess = (db: PrismaClient): SessionAccess => ({
  async find(sessionId) {
    const [row] = await readOnce(db, (on) => on.$queryRaw<Row[]>`
      SELECT date_trunc('milliseconds', clock_timestamp()) AS now, current_setting('transaction_read_only') AS read_only, s.session_id IS NOT NULL AS found, s.*, a.status, a.security_version AS account_version
        FROM (SELECT 1) AS always LEFT JOIN identity.sessions s ON s.session_id = ${sessionId}::uuid LEFT JOIN identity.accounts a USING (account_id)`);
    if (!row) throw new Error("no answer");
    // A replica, or a primary that was demoted. Both answer reads, and both can miss a revocation.
    if (row.read_only !== "off") throw new IdentityUnavailableError("DATABASE_UNAVAILABLE");
    if (!row.found || row.status === null || row.account_version === null) return { now: row.now };
    const session = sessionOf(row as Parameters<typeof sessionOf>[0]);
    return { now: row.now, session, account: { accountId: session.accountId, status: row.status, securityVersion: row.account_version } };
  },
});

import type { Pool } from "../../sp-003/src/m3.ts";
export const KINDS = ["unknown", "pending", "active", "suspended", "locked"] as const;
export type Kind = (typeof KINDS)[number];
export const emailOf = (kind: Kind, i: number) => `${kind}${i}@EXAMPLE.TEST`.toUpperCase();

/** `n` accounts of each kind but unknown, all with the same hash. */
export async function addAccounts(admin: Pool, n: number, hash: string): Promise<void> {
  for (const kind of KINDS.slice(1)) {
    const status = { pending: "PENDING_VERIFICATION", active: "ACTIVE", suspended: "SUSPENDED", locked: "ACTIVE", unknown: "" }[kind];
    await admin.query(`WITH new AS (INSERT INTO identity.accounts (account_id, status, created_at, updated_at, activated_at)
        SELECT gen_random_uuid(), $1, now(), now(), CASE WHEN $1 <> 'PENDING_VERIFICATION' THEN now() END FROM generate_series(1, $2::int) RETURNING account_id),
      numbered AS (SELECT account_id, row_number() OVER () - 1 AS i FROM new),
      claims AS (INSERT INTO identity.account_email_claims (normalized_email, original_email, account_id, claim_type, created_at, verified_at, expires_at)
        SELECT upper($3 || i || '@example.test'), 'x', account_id, 'CURRENT', now(), CASE WHEN $1 <> 'PENDING_VERIFICATION' THEN now() END, CASE WHEN $1 = 'PENDING_VERIFICATION' THEN now() + interval '1 day' END FROM numbered),
      locks AS (INSERT INTO identity.authentication_lockouts (lockout_id, account_id, category, lock_level, locked_until, updated_at)
        SELECT gen_random_uuid(), account_id, 'PASSWORD', 1, now() + interval '1 day', now() FROM numbered WHERE $3 = 'locked')
      INSERT INTO identity.password_credentials (account_id, password_hash, updated_at) SELECT account_id, $4, now() FROM numbered`, [status, n, kind, hash]);
  }
  await admin.query("ANALYZE");
}

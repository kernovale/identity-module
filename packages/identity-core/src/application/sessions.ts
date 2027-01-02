import type { IdentityConfiguration } from "../configuration/configuration.js";
import { IdentityUnavailableError, type AccessError, type RefreshError, type SessionListError } from "../contracts/errors.js";
import { fail, ok, type Result } from "../contracts/result.js";
import type { AccountState } from "../domain/account/account.js";
import { deliverableFrom } from "../domain/email/email-address.js";
import { idleDeadlineAfterActivity, isLive, type RevocationReason, type SessionState } from "../domain/session/session.js";
import type { RefreshToken, SessionPosition, Transaction } from "../ports/persistence.js";
import type { IdentityPorts } from "../ports/runtime.js";
import type { RefreshedCredentials } from "./login.js";
import { accessTimes, after, invalid, issueAccess, limited, record, recordAll, takePerIp, type RequestContext } from "./shared.js";

declare const verified: unique symbol;
/** Comes only from `authenticate`, for one request. A copy, or an object built from what a client sent, is refused with a TypeError. */
export interface VerifiedPrincipal { readonly accountId: string; readonly sessionId: string; readonly [verified]: true }

/** Across all modules of a process. One of another database finds no session there. */
const issued = new WeakSet();
function assertIssued(principal: VerifiedPrincipal): void {
  if (!issued.has(principal)) throw new TypeError("not a principal that authenticate returned");
}

/** For the owner only. Nothing in it proves which device it is. */
export interface SessionSummary {
  readonly sessionId: string;
  readonly current: boolean;
  readonly deviceName: string | null;
  readonly createdAt: Date;
  readonly lastActivityAt: Date;
  readonly idleExpiresAt: Date;
  readonly absoluteExpiresAt: Date;
}
export interface SessionPage { readonly items: readonly SessionSummary[]; readonly nextCursor: string | null }

const SESSION_INVALID = fail({ code: "SESSION_INVALID" as const });
/** Between the clocks of database and token. The deadlines of a session have none. */
const TOLERANCE_SECONDS = 5;
const NOTICE_LIFETIME_SECONDS = 86_400;
/** Reuse that could not be committed, for each session. Keeps somebody from repeating it without end while a key is missing. */
const FAILED_REUSE = { limit: 10, windowSeconds: 60 } as const;
const FAILED_REUSE_SCOPE = "REUSE_FAILED_SESSION";

interface Found { readonly digest: Uint8Array; readonly token: RefreshToken; readonly session: SessionState; readonly account: AccountState }

/** SES-001 to SES-005. Takes the account lock before it changes a session, except for activity. */
export class SessionService {
  readonly #ports: IdentityPorts;
  readonly #config: IdentityConfiguration;
  constructor(ports: IdentityPorts, configuration: IdentityConfiguration) {
    this.#ports = ports;
    this.#config = configuration;
  }

  /** For every protected request. Signature first, then the session in the database. An outage throws and is never an answer. */
  async authenticate(accessToken: string): Promise<Result<VerifiedPrincipal, AccessError>> {
    const found = await this.#inspect(accessToken);
    if (found.kind === "EXPIRED") return fail({ code: "ACCESS_TOKEN_EXPIRED" });
    if (found.kind !== "LIVE") {
      this.#ports.refusals.add("AUTHENTICATION_ATTEMPT", "ACCESS_TOKEN");
      return SESSION_INVALID;
    }
    const { accountId, sessionId } = found.session;
    const principal = Object.freeze({ accountId, sessionId }) as VerifiedPrincipal;
    issued.add(principal);
    return ok(principal);
  }

  /** INVALID: not ours. ENDED: authentic, but its session is over. */
  async #inspect(accessToken: string): Promise<{ readonly kind: "INVALID" | "EXPIRED" | "ENDED" } | { readonly kind: "LIVE"; readonly session: SessionState }> {
    const claims = await this.#ports.accessTokens.verify(accessToken);
    if (!claims) return { kind: "INVALID" };
    const { now, session, account } = await this.#ports.sessionAccess.find(claims.sessionId);
    if ((claims.keyUsableUntil !== null && claims.keyUsableUntil <= now) || claims.issuedAt > after(now, TOLERANCE_SECONDS)) return { kind: "INVALID" };
    const live = session?.accountId === claims.accountId && isLive(session, account, now);
    if (after(claims.expiresAt, TOLERANCE_SECONDS) <= now) return { kind: live ? "EXPIRED" : "ENDED" };
    return live ? { kind: "LIVE", session } : { kind: "ENDED" };
  }

  /** SES-003. Extends no deadline. After an unclear failure the client signs in again, because a second use ends the session. */
  async refresh(command: { readonly refreshToken: string }, context: RequestContext): Promise<Result<RefreshedCredentials, RefreshError>> {
    const seen = await this.#lookUp(command.refreshToken);
    if (seen?.token.consumedAt) {
      // No limit in front of a reuse, or somebody could hide it by using the limit up (C5). Only its own failures count.
      const failed = await this.#failedReuse(seen.session.sessionId);
      if (!failed.allowed) return limited(failed);
    } else {
      const perIp = await takePerIp(this.#ports, "REFRESH_IP", context, this.#config.limits.refreshesPerIpPerMinute, 60);
      if (!perIp.allowed) return limited(perIp);
      if (!seen) return this.#refusedRefresh();
      const scope = "REFRESH_SESSION";
      const perSession = await this.#ports.rateLimits.takeFixed(scope, this.#ports.pseudonyms.digest(scope, seen.session.sessionId), { limit: this.#config.limits.refreshesPerSessionPerMinute, windowSeconds: 60 });
      if (!perSession.allowed) return limited(perSession);
    }
    const credentials = await this.#underLock(seen, context, async (tx, { token, session }, now): Promise<RefreshedCredentials | undefined> => {
      const times = accessTimes(now, this.#config.accessTokens.lifetimeSeconds, session.absoluteExpiresAt);
      if (!times) return undefined;
      const { secret, digest: nextDigest } = this.#ports.tokens.issue();
      // After a failover the clock can be behind a stored time.
      const at = token.issuedAt > now ? token.issuedAt : now;
      await tx.sessions.rotate(session.sessionId, token, { refreshTokenId: this.#ports.runtime.uuid(), digest: nextDigest }, at);
      const access = await issueAccess(this.#ports, session, times);
      return { sessionId: session.sessionId, ...access, refreshToken: secret, absoluteExpiresAt: session.absoluteExpiresAt,
        absoluteExpiresInSeconds: Math.floor((session.absoluteExpiresAt.getTime() - now.getTime()) / 1000) };
    });
    // A reuse has its own event.
    if (credentials === "REUSE") return SESSION_INVALID;
    return credentials ? ok(credentials) : this.#refusedRefresh();
  }

  #refusedRefresh() {
    this.#ports.refusals.add("AUTHENTICATION_ATTEMPT", "REFRESH");
    return SESSION_INVALID;
  }

  /**
   * SES-004. Ends the session of each credential. Succeeds as well when there was nothing left to end, and fails
   * only when an access token alone shows that a session may still live.
   */
  async logout(command: { readonly accessToken?: string; readonly refreshToken?: string }, context: RequestContext): Promise<Result<void, AccessError>> {
    const { accessToken, refreshToken } = command;
    // First, so that a used token counts as reuse even when the access token ends the same session.
    const seen = refreshToken === undefined ? undefined : await this.#lookUp(refreshToken);
    const failure = seen && await this.#endFound(seen, "LOGOUT", context).then(() => undefined, (error: unknown) => ({ error }));
    const found = accessToken === undefined ? undefined : await this.#inspect(accessToken);
    // A reuse that could not be recorded keeps its session, or LOGOUT would hide it. Another session still ends.
    if (found?.kind === "LIVE" && !(failure && found.session.sessionId === seen.session.sessionId)) await this.#end(found.session, "LOGOUT", context);
    if (failure) throw failure.error;
    if (refreshToken !== undefined || found?.kind === "LIVE" || found?.kind === "ENDED") return ok(undefined);
    if (found?.kind === "EXPIRED") return fail({ code: "ACCESS_TOKEN_EXPIRED" });
    this.#ports.refusals.add("AUTHENTICATION_ATTEMPT", "LOGOUT");
    return SESSION_INVALID;
  }

  /**
   * After a completed login in a browser: ends the session it had before, which nobody could reach any more.
   * In its own transaction, because it can belong to another account. Never throws, because the login has succeeded.
   */
  async endReplaced(command: { readonly refreshToken: string }, context: RequestContext): Promise<void> {
    await this.#endQuietly(command.refreshToken, "REPLACED", context).catch(() => { this.#ports.observe({ code: "SESSION_NOT_REPLACED" }); });
  }

  /** After a completed login whose credentials could not be handed over, so that no session stays that nobody holds. Never throws. */
  async endUndelivered(command: { readonly refreshToken: string }, context: RequestContext): Promise<void> {
    await this.#endQuietly(command.refreshToken, "NOT_DELIVERED", context).catch(() => { this.#ports.observe({ code: "UNDELIVERED_SESSION_NOT_ENDED" }); });
  }

  async #endQuietly(refreshToken: string, reason: RevocationReason, context: RequestContext): Promise<void> {
    const seen = await this.#lookUp(refreshToken);
    if (seen) await this.#endFound(seen, reason, context);
  }

  async current(principal: VerifiedPrincipal): Promise<Result<SessionSummary, AccessError>> {
    assertIssued(principal);
    return this.#ports.unitOfWork.run(async (tx) => {
      const own = await this.#own(tx, principal, await tx.accounts.find(principal.accountId));
      return own ? ok(summaryOf(own.session, principal)) : SESSION_INVALID;
    });
  }

  /** Live sessions of the caller, newest first. `limit` from 1 to 100, 20 by default. */
  async list(principal: VerifiedPrincipal, query: { readonly limit?: number; readonly cursor?: string } = {}): Promise<Result<SessionPage, SessionListError>> {
    assertIssued(principal);
    const limit = query.limit ?? 20;
    const position = query.cursor === undefined ? undefined : positionOf(query.cursor);
    const limitIsValid = Number.isSafeInteger(limit) && limit >= 1 && limit <= 100;
    if (!limitIsValid || position === null) {
      return invalid(...(limitIsValid ? [] : [{ field: "limit", reason: "MALFORMED" } as const]), ...(position === null ? [{ field: "cursor", reason: "MALFORMED" } as const] : []));
    }
    return this.#ports.unitOfWork.run(async (tx) => {
      const own = await this.#own(tx, principal, await tx.accounts.find(principal.accountId));
      if (!own) return SESSION_INVALID;
      const found = await tx.sessions.listLive(own.account, own.now, position, limit + 1);
      const items = found.slice(0, limit);
      const last = items.at(-1);
      return ok({ items: items.map((session) => summaryOf(session, principal)), nextCursor: last && found.length > limit ? cursorOf(last) : null });
    });
  }

  /**
   * SES-002. Call it after an operation that the user wanted and was allowed to do, never for polling, lists or refresh.
   * Locks only the session row. Writes at most once a minute. False, and nothing else, when the session has ended.
   */
  async recordActivity(principal: VerifiedPrincipal): Promise<boolean> {
    assertIssued(principal);
    const { accountId, sessionId } = principal;
    return this.#ports.unitOfWork.run(async (tx) => {
      const judge = async () => {
        const now = await tx.now();
        const session = await tx.sessions.find(sessionId);
        const live = session !== undefined && isLive(session, await tx.accounts.find(accountId), now);
        return { now, live, idleExpiresAt: live ? idleDeadlineAfterActivity(session, now) : undefined };
      };
      // Most calls end here, without a lock. Anything else only counts once the row is locked: another request may be extending the session.
      const first = await judge();
      if (first.live && !first.idleExpiresAt) return true;
      await tx.sessions.lock(sessionId);
      const { now, live, idleExpiresAt } = await judge();
      if (idleExpiresAt) await tx.sessions.recordActivity(sessionId, now, idleExpiresAt);
      return live;
    });
  }

  // --- Need a reauthentication grant, which M4 brings. Not on the public module before (C2).

  /** True when it ended a live session of the caller. Says nothing about sessions of others. */
  async revokeOther(principal: VerifiedPrincipal, sessionId: string, context: RequestContext): Promise<boolean> {
    assertIssued(principal);
    return this.#ports.unitOfWork.run(async (tx) => {
      const own = await this.#own(tx, principal, await tx.accounts.lock(principal.accountId));
      const other = own && await tx.sessions.find(sessionId);
      if (!other || !isLive(other, own.account, own.now)) return false;
      return this.#revoke(tx, other, "REVOKED_BY_OWNER", own.now, context);
    });
  }

  async logoutAll(principal: VerifiedPrincipal, context: RequestContext): Promise<boolean> {
    assertIssued(principal);
    return this.#ports.unitOfWork.run(async (tx) => {
      const own = await this.#own(tx, principal, await tx.accounts.lock(principal.accountId));
      if (own) await endEverySession(this.#ports, tx, own.account.accountId, "LOGOUT_ALL", own.now, context);
      return own !== undefined;
    });
  }

  // --- Shared

  /** Account, clock and session of the caller, if the session is live at this moment. */
  async #own(tx: Transaction, principal: VerifiedPrincipal, account: AccountState | undefined) {
    const now = await tx.now();
    const session = await tx.sessions.find(principal.sessionId);
    return account && session && isLive(session, account, now) ? { account, session, now } : undefined;
  }

  /** Undefined for an unknown token and for a session that has ended. Those take no lock, so nobody can use an old token to block an account. */
  async #lookUp(refreshToken: string): Promise<Found | undefined> {
    const digest = this.#ports.tokens.digest(refreshToken);
    return digest && this.#ports.unitOfWork.run(async (tx) => this.#find(tx, digest, await tx.now(), (accountId) => tx.accounts.find(accountId)));
  }

  async #find(tx: Transaction, digest: Uint8Array, now: Date, accountOf: (accountId: string) => Promise<AccountState | undefined>): Promise<Found | undefined> {
    const found = await tx.sessions.findByRefreshToken(digest);
    const account = found && await accountOf(found.session.accountId);
    return account && isLive(found.session, account, now) ? { ...found, digest, account } : undefined;
  }

  /**
   * Reads everything again under the account lock. A used token ends the session, whatever the caller wanted, and gives REUSE.
   * Otherwise runs `work`, which returns undefined only before it has changed anything.
   */
  async #underLock<T>(seen: Found, context: RequestContext, work: (tx: Transaction, found: Found, now: Date) => Promise<T>): Promise<T | "REUSE" | undefined> {
    const seenNow = { reuse: false };
    try {
      return await this.#ports.unitOfWork.run(async (tx) => {
        seenNow.reuse = false;
        const account = await tx.accounts.lock(seen.session.accountId);
        const now = await tx.now();
        const found = await this.#find(tx, seen.digest, now, () => Promise.resolve(account));
        if (!found) return undefined;
        if (!found.token.consumedAt) return work(tx, found, now);
        seenNow.reuse = true;
        await this.#endByReuse(tx, found, now, context);
        return "REUSE";
      });
    } catch (error) {
      // For example, the notice could not be encrypted. Then nothing was committed, and the next use finds the reuse again.
      // Until then a thief may keep the session, so somebody has to hear of it. Also when only the answer to COMMIT was lost.
      if (seenNow.reuse) {
        this.#ports.observe({ code: "REUSE_NOT_RECORDED" });
        await this.#ports.rateLimits.takeFixed(FAILED_REUSE_SCOPE, this.#failedReuseId(seen.session.sessionId), FAILED_REUSE).catch(() => undefined);
      }
      throw error;
    }
  }

  #failedReuseId(sessionId: string) { return this.#ports.pseudonyms.digest(FAILED_REUSE_SCOPE, sessionId); }
  #failedReuse(sessionId: string) { return this.#ports.rateLimits.peekFixed(FAILED_REUSE_SCOPE, this.#failedReuseId(sessionId), FAILED_REUSE); }

  /** SES-003: the end of the session, its events and the notice commit together. */
  async #endByReuse(tx: Transaction, { session, account }: Found, now: Date, context: RequestContext): Promise<void> {
    await this.#revoke(tx, session, "REFRESH_REUSE", now, context);
    await record(this.#ports, tx, "REFRESH_TOKEN_REUSE_DETECTED", account.accountId, now, context, { outcome: "FAILURE", sessionId: session.sessionId });
    // Without the email limit of the address, or a stranger could use it up to suppress the warning. There is one for each session at most.
    await tx.messages.enqueue(this.#ports.sealer.seal({ messageId: this.#ports.runtime.uuid(), correlationId: null, expiresAt: after(now, NOTICE_LIFETIME_SECONDS) },
      { type: "REFRESH_TOKEN_REUSE_NOTICE", to: deliverableFrom(account.email) }));
  }

  async #endFound(seen: Found, reason: RevocationReason, context: RequestContext): Promise<void> {
    if (seen.token.consumedAt && !(await this.#failedReuse(seen.session.sessionId)).allowed) {
      // The most likely cause. The ten errors before this one named the real one.
      throw new IdentityUnavailableError("KEY_UNAVAILABLE");
    }
    await this.#underLock(seen, context, (tx, { session }, now) => this.#revoke(tx, session, reason, now, context));
  }

  #end({ accountId, sessionId }: SessionState, reason: RevocationReason, context: RequestContext): Promise<boolean> {
    return this.#ports.unitOfWork.run(async (tx) => {
      await tx.accounts.lock(accountId);
      return this.#revoke(tx, { accountId, sessionId }, reason, await tx.now(), context);
    });
  }

  async #revoke(tx: Transaction, { accountId, sessionId }: Pick<SessionState, "accountId" | "sessionId">, reason: RevocationReason, now: Date, context: RequestContext): Promise<boolean> {
    const ended = await tx.sessions.revoke(sessionId, reason, now);
    if (ended) await record(this.#ports, tx, "SESSION_REVOKED", accountId, now, context, { reason, sessionId });
    return ended;
  }
}

/**
 * SES-005. For every change that must sign the user out everywhere, inside its transaction and under its account lock.
 * Familiar devices hold the old version as well, so they end with the sessions.
 */
export async function endEverySession(ports: IdentityPorts, tx: Transaction, accountId: string, reason: "LOGOUT_ALL" | "SECURITY_CHANGE", now: Date, context: RequestContext): Promise<void> {
  await tx.accounts.raiseSecurityVersion(accountId, now);
  const ended = await tx.sessions.revokeAll(accountId, reason, now);
  await recordAll(ports, tx, "SESSION_REVOKED", accountId, now, context, ended.map((sessionId) => ({ reason, sessionId })));
}

const summaryOf = ({ sessionId, deviceName, createdAt, lastActivityAt, idleExpiresAt, absoluteExpiresAt }: SessionState, principal: VerifiedPrincipal): SessionSummary =>
  ({ sessionId, current: sessionId === principal.sessionId, deviceName, createdAt, lastActivityAt, idleExpiresAt, absoluteExpiresAt });

const cursorOf = ({ createdAt, sessionId }: SessionPosition): string => `${createdAt.getTime().toString(36)}.${sessionId}`;
/** Null when this module cannot have made it. It selects only among the sessions of the caller, so it needs no signature. */
function positionOf(cursor: string): SessionPosition | null {
  const match = /^([0-9a-z]{1,9})\.([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$/.exec(cursor);
  // Nine characters reach the year 5188, which every database can read.
  return match?.[1] !== undefined && match[2] !== undefined ? { createdAt: new Date(parseInt(match[1], 36)), sessionId: match[2] } : null;
}

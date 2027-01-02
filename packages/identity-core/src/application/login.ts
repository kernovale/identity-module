import type { IdentityConfiguration } from "../configuration/configuration.js";
import type { LoginError } from "../contracts/errors.js";
import { fail, ok, type Result } from "../contracts/result.js";
import type { AccountState } from "../domain/account/account.js";
import { normalizePassword, type NormalizedPassword } from "../domain/credential/password-policy.js";
import { parseEmailAddress } from "../domain/email/email-address.js";
import { isLocked, NO_FAILURES, withFailure } from "../domain/lockout/lockout.js";
import type { FamiliarDevice, Transaction } from "../ports/persistence.js";
import type { IdentityPorts } from "../ports/runtime.js";
import { accessTimes, after, atLeast, invalid, issueAccess, limited, record, takePerIp, type RequestContext } from "./shared.js";

export interface LoginCommand {
  readonly email: string;
  readonly password: string;
  /** 1 to 64 characters without control characters. Shown in the session list, trusted for nothing. */
  readonly deviceName?: string;
  /** From an earlier login on this device. It only chooses which failures count. A wrong one is ignored. */
  readonly deviceToken?: string;
}

/** Secrets, released only after the commit. Never log them or send them to another client. */
export interface RefreshedCredentials {
  readonly sessionId: string;
  readonly accessToken: string;
  readonly accessTokenExpiresInSeconds: number;
  /** Works once. Using it a second time ends the session. */
  readonly refreshToken: string;
  readonly absoluteExpiresAt: Date;
  /** The same by the clock of the database, for the lifetime of a cookie. */
  readonly absoluteExpiresInSeconds: number;
}
export interface SessionCredentials extends RefreshedCredentials {
  /** Marks the device as familiar. Gives no access. */
  readonly deviceToken: string;
}
export interface AuthenticationChallenge {
  readonly type: "MFA_TOTP" | "MFA_ENROLLMENT" | "MFA_RECOVERY" | "ACCOUNT_LINKING";
  readonly challengeToken: string;
  readonly expiresInSeconds: number;
}
export type AuthenticationResult =
  | { readonly kind: "AUTHENTICATED"; readonly session: SessionCredentials }
  /** Not before M4. */
  | { readonly kind: "CHALLENGE_REQUIRED"; readonly challenge: AuthenticationChallenge };

const DEVICES_PER_ACCOUNT = 20;
const DEVICE_TOKEN_DAYS = 180;

/** Read before the hash, without a lock. Everything in it is checked again. */
interface Evidence { readonly accountId: string; readonly passwordHash: string; readonly revision: number; readonly securityVersion: number }
type Decision = { readonly kind: "AUTHENTICATED"; readonly session: SessionCredentials } | { readonly kind: "REFUSED" | "MFA_UNAVAILABLE"; /** Has its own event. Every other refusal is only counted. */ readonly recorded: boolean };
const REFUSED: Decision = { kind: "REFUSED", recorded: false };

/** AUTH-002 and AUTH-004 for passwords. */
export class LoginService {
  readonly #ports: IdentityPorts;
  readonly #config: IdentityConfiguration;
  constructor(ports: IdentityPorts, configuration: IdentityConfiguration) {
    this.#ports = ports;
    this.#config = configuration;
  }

  async login(command: LoginCommand, context: RequestContext): Promise<Result<AuthenticationResult, LoginError>> {
    const email = parseEmailAddress(command.email, this.#ports.addresses);
    // Without the policy: a password it would refuse is simply wrong.
    const password = normalizePassword(command.password);
    const nameIsValid = command.deviceName === undefined || isDeviceName(command.deviceName);
    if (!email || password === undefined || !nameIsValid) {
      return invalid(...(email ? [] : [{ field: "email", reason: "MALFORMED" } as const]), ...(password === undefined ? [{ field: "password", reason: "MALFORMED" } as const] : []),
        ...(nameIsValid ? [] : [{ field: "deviceName", reason: "MALFORMED" } as const]));
    }
    const perIp = await takePerIp(this.#ports, "LOGIN_IP", context, this.#config.limits.loginsPerIpPerMinute, 60);
    if (!perIp.allowed) return limited(perIp);

    const { minimumAnswerMs, minimumDatabaseMs } = this.#config.limits;
    return atLeast(this.#ports, minimumAnswerMs, async () => {
      const evidence = await atLeast(this.#ports, minimumDatabaseMs, () => this.#read(email.normalized));
      // One hash for every address, outside any transaction.
      const matches = await this.#ports.hasher.verify(evidence?.passwordHash ?? this.#ports.hasher.dummyHash, password);
      const decision = await atLeast(this.#ports, minimumDatabaseMs, async () =>
        evidence ? this.#ports.unitOfWork.run((tx) => this.#decide(tx, evidence, matches, command, context)) : REFUSED);
      if (decision.kind === "MFA_UNAVAILABLE") this.#ports.observe({ code: "MFA_UNAVAILABLE" });
      if (decision.kind !== "AUTHENTICATED" && !decision.recorded) this.#ports.refusals.add("AUTHENTICATION_ATTEMPT", "LOGIN");
      if (!evidence || decision.kind !== "AUTHENTICATED") return fail({ code: "AUTHENTICATION_FAILED" });
      // Only now: before the decision, a second hash would show a right password on a locked account.
      await this.#renewHash(evidence, password);
      return ok(decision);
    });
  }

  #read(normalizedEmail: string): Promise<Evidence | undefined> {
    return this.#ports.unitOfWork.run(async (tx) => {
      const account = await tx.accounts.findByEmail(normalizedEmail);
      const credential = account && await tx.credentials.find(account.accountId);
      return account && credential && { accountId: account.accountId, securityVersion: account.securityVersion, ...credential };
    });
  }

  /** Judges results one after another under the account lock, so parallel guesses cannot exceed the limit. */
  async #decide(tx: Transaction, evidence: Evidence, matches: boolean, command: LoginCommand, context: RequestContext): Promise<Decision> {
    const { accountId } = evidence;
    const account = await tx.accounts.lock(accountId);
    const now = await tx.now();
    const credential = await tx.credentials.find(accountId);
    // Counted only for ACTIVE accounts, and never against a password that was replaced meanwhile.
    if (account?.status !== "ACTIVE" || credential?.revision !== evidence.revision || account.securityVersion !== evidence.securityVersion) return REFUSED;

    const digest = command.deviceToken === undefined ? undefined : this.#ports.tokens.digest(command.deviceToken);
    const device = digest && await tx.devices.lock(digest, account, now);
    const counterOf = { accountId, deviceId: device?.deviceId ?? null };
    const counter = await tx.lockouts.find(counterOf);
    if (counter && isLocked(counter, now)) return REFUSED;

    if (!matches) {
      const next = withFailure(counter ?? NO_FAILURES, now);
      await tx.lockouts.save({ ...counterOf, newId: this.#ports.runtime.uuid() }, next, now);
      await record(this.#ports, tx, "AUTHENTICATION_ATTEMPT", accountId, now, context, { outcome: "FAILURE", reason: "WRONG_PASSWORD" });
      if (next.lockedUntil) await record(this.#ports, tx, "AUTHENTICATION_LOCKED", accountId, now, context);
      return { kind: "REFUSED", recorded: true };
    }
    return this.#complete(tx, account, device, command, now, context);
  }

  /** The only way to a session. Every further step belongs here, before anything is cleared or issued. */
  async #complete(tx: Transaction, account: AccountState, device: FamiliarDevice | undefined, command: LoginCommand, now: Date, context: RequestContext): Promise<Decision> {
    const { accountId } = account;
    // ADMIN-001. No second step exists before M4, so an administrator cannot sign in.
    if (await tx.roles.givesIdentityPermission(accountId)) return { kind: "MFA_UNAVAILABLE", recorded: false };

    const counterOf = { accountId, deviceId: device?.deviceId ?? null };
    if (await tx.lockouts.find(counterOf)) await tx.lockouts.save({ ...counterOf, newId: this.#ports.runtime.uuid() }, NO_FAILURES, now);
    const deviceToken = await this.#keepDevice(tx, account, device, command.deviceToken, now);

    const { idleTimeoutSeconds, absoluteLifetimeSeconds } = this.#config.sessions;
    const sessionId = this.#ports.runtime.uuid();
    const refresh = this.#ports.tokens.issue();
    const absoluteExpiresAt = after(now, absoluteLifetimeSeconds);
    await tx.sessions.create({ sessionId, accountId, securityVersion: account.securityVersion, deviceName: command.deviceName ?? null,
      idleTimeoutSeconds, idleExpiresAt: after(now, idleTimeoutSeconds), absoluteExpiresAt, refreshTokenId: this.#ports.runtime.uuid(), refreshDigest: refresh.digest }, now);
    await record(this.#ports, tx, "AUTHENTICATION_ATTEMPT", accountId, now, context, { sessionId });
    await record(this.#ports, tx, "SESSION_CREATED", accountId, now, context, { sessionId });
    const times = accessTimes(now, this.#config.accessTokens.lifetimeSeconds, absoluteExpiresAt);
    if (!times) throw new Error("a new session ends at once");
    const access = await issueAccess(this.#ports, { accountId, sessionId }, times);
    return { kind: "AUTHENTICATED", session: { sessionId, ...access, refreshToken: refresh.secret, deviceToken, absoluteExpiresAt, absoluteExpiresInSeconds: absoluteLifetimeSeconds } };
  }

  async #keepDevice(tx: Transaction, account: AccountState, device: FamiliarDevice | undefined, given: string | undefined, now: Date): Promise<string> {
    const expiresAt = after(now, this.#config.sessions.familiarDeviceSeconds);
    if (device && given !== undefined && after(device.issuedAt, DEVICE_TOKEN_DAYS * 86_400) > now) {
      await tx.devices.renew({ ...device, lastUsedAt: now, expiresAt });
      return given;
    }
    const { secret, digest } = this.#ports.tokens.issue();
    if (device) await tx.devices.renew({ ...device, digest, issuedAt: now, lastUsedAt: now, expiresAt });
    else {
      const deviceId = this.#ports.runtime.uuid();
      await tx.devices.add({ deviceId, digest, issuedAt: now, lastUsedAt: now, expiresAt }, account);
      await tx.devices.keepLastUsed(account.accountId, deviceId, DEVICES_PER_ACCOUNT);
    }
    return secret;
  }

  /** PWD-001. The login has already succeeded, so a failure here changes nothing. The next login tries again. */
  async #renewHash({ accountId, passwordHash }: Evidence, password: NormalizedPassword): Promise<void> {
    if (!this.#ports.hasher.isOutdated(passwordHash)) return;
    try {
      const newHash = await this.#ports.hasher.hash(password);
      await this.#ports.unitOfWork.run(async (tx) => { await tx.credentials.renewHash(accountId, passwordHash, newHash, await tx.now()); });
    } catch {
      this.#ports.observe({ code: "PASSWORD_REHASH_FAILED" });
    }
  }
}

const isDeviceName = (name: string): boolean => {
  const length = Array.from(name).length;
  return length >= 1 && length <= 64 && !/[\p{Cc}\p{Surrogate}]/u.test(name);
};

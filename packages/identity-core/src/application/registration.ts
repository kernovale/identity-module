import type { IdentityConfiguration } from "../configuration/configuration.js";
import { IdentityUnavailableError, type ConfirmationError, type RegistrationError, type ValidationIssue } from "../contracts/errors.js";
import { fail, ok, type Result } from "../contracts/result.js";
import { isLive, isLivePending, type AccountState } from "../domain/account/account.js";
import { checkPassword, emailTerms, normalizePassword, type NormalizedPassword } from "../domain/credential/password-policy.js";
import { deliverableFrom, parseEmailAddress, type EmailAddress } from "../domain/email/email-address.js";
import { EmailClaimConflictError, type DefaultRole, type LimitDecision, type SecurityEvent, type Transaction, type VerificationProof } from "../ports/persistence.js";
import type { IdentityPorts } from "../ports/runtime.js";
import type { MailContent } from "../ports/security.js";

export interface RequestContext {
  /** Of the client, after trusted proxies were evaluated. */
  readonly ipAddress: string;
  /** Up to 64 letters, digits, dots, hyphens or underscores. Anything else is dropped. */
  readonly traceId?: string;
}
export interface RegisterCommand { readonly email: string; readonly password: string }
export interface ResendCommand { readonly email: string }
/** A proof alone never activates an account: the caller also needs the original password or sets a new one. */
export type ConfirmEmailCommand =
  ({ readonly proofToken: string; readonly email?: undefined; readonly code?: undefined }
    | { readonly email: string; readonly code: string; readonly proofToken?: undefined })
  & ({ readonly action: "CONFIRM_EXISTING_CREDENTIAL"; readonly password: string } | { readonly action: "RESTART_REGISTRATION"; readonly newPassword: string });

const NOTICE_LIFETIME_SECONDS = 86_400;
const QUARTER_HOUR = 900;
const after = (from: Date, seconds: number) => new Date(from.getTime() + seconds * 1000);
const invalid = (...issues: ValidationIssue[]) => fail({ code: "VALIDATION_FAILED" as const, issues });
const limited = (decision: LimitDecision) => fail({ code: "RATE_LIMIT_EXCEEDED" as const, retryAfterSeconds: decision.retryAfterSeconds });

/** Only what we answer with 503 is refunded (A6). A programming error must not become a way to guess. */
const isOutage = (error: unknown): boolean => error instanceof IdentityUnavailableError;
/** Often comes from a request header. Anything the database could refuse would end the transaction it is written in. */
const traceIdOf = (context: RequestContext): string | null =>
  context.traceId !== undefined && /^[A-Za-z0-9._-]{1,64}$/.test(context.traceId) ? context.traceId : null;

/** What the transaction that reserved an attempt found out. */
interface Reserved { readonly accountId: string; readonly proofId: string; readonly passwordHash: string }
type Reservation = { readonly kind: "RESERVED"; readonly reserved: Reserved } | { readonly kind: "INVALID" } | { readonly kind: "PREDICTABLE" };

/** True for a role that must not be given to everyone. Without the mark, a deployment could add `identity.*` to it (A2). */
const isUnsafeDefaultRole = (role: DefaultRole | undefined): boolean => role === undefined || !role.markedAsDefault || role.hasIdentityPermission;

/** AUTH-001, ACC-001, ACC-002, EMAIL-001 and EMAIL-002. */
export class RegistrationService {
  readonly #ports: IdentityPorts;
  readonly #config: IdentityConfiguration;
  constructor(ports: IdentityPorts, configuration: IdentityConfiguration) {
    this.#ports = ports;
    this.#config = configuration;
  }

  async register(command: RegisterCommand, context: RequestContext): Promise<Result<void, RegistrationError>> {
    const email = parseEmailAddress(command.email, this.#ports.addresses);
    const password = await this.#newPassword(command.password, "password", email ? emailTerms(email) : []);
    if (!email || !password.ok) {
      return invalid(...(email ? [] : [{ field: "email", reason: "MALFORMED" } as const]), ...(password.ok ? [] : [password.error]));
    }
    const perIp = await this.#perIp("REGISTER_IP", context, this.#config.limits.registrationsPerIpPer15Minutes, QUARTER_HOUR);
    if (!perIp.allowed) return limited(perIp);
    return this.#paced(async () => {
      // Before the email limit: a full queue must not cost an email. And always, because a faster answer
      // would show that the address was used a moment ago.
      const passwordHash = await this.#ports.hasher.hash(password.value);
      const budget = await this.#emailBudget("EMAIL_RECIPIENT", email.normalized);

      for (let round = 1; ; round++) {
        try {
          await this.#ports.unitOfWork.run(async (tx) => {
            const holder = await tx.accounts.lockByEmail(email.normalized);
            const now = await tx.now();
            // Whoever registers last must not replace the first password.
            if (holder && isLive(holder, now)) {
              if (budget.allowed) await this.#writeTo(tx, holder, now, context);
              else await this.#discard(tx);
              return;
            }
            if (holder) await this.#release(tx, holder.accountId, now, context);
            const { account, pendingUntil } = await this.#create(tx, email, passwordHash, now, context);
            // Without an email the account still exists, so that a later resend can send one.
            if (budget.allowed) await this.#issue(tx, account, pendingUntil, now, context);
            else await this.#discard(tx);
          });
          return ok(undefined);
        } catch (error) {
          if (!(error instanceof EmailClaimConflictError)) throw error;
          if (round === 3) throw new IdentityUnavailableError("CONTENTION", { cause: error });
        }
      }
    });
  }

  async resendVerification(command: ResendCommand, context: RequestContext): Promise<Result<void, RegistrationError>> {
    const email = parseEmailAddress(command.email, this.#ports.addresses);
    if (!email) return invalid({ field: "email", reason: "MALFORMED" });
    const perIp = await this.#perIp("RESEND_IP", context, this.#config.limits.resendsPerIpPer15Minutes, QUARTER_HOUR);
    if (!perIp.allowed) return limited(perIp);
    return this.#paced(async () => {
      const known = await this.#ports.unitOfWork.run(async (tx) => {
        const holder = await tx.accounts.findByEmail(email.normalized);
        return holder !== undefined && isLive(holder, await tx.now());
      });
      // Its own scope, so that a stranger cannot use up the emails of an address before its owner registers.
      const budget = await this.#emailBudget(known ? "EMAIL_RECIPIENT" : "EMAIL_UNKNOWN", email.normalized);
      await this.#ports.unitOfWork.run(async (tx) => {
        const holder = await tx.accounts.lockByEmail(email.normalized);
        const now = await tx.now();
        // `known` and not only the current state: nothing is sent that the recipient's limit did not count.
        if (budget.allowed && known && holder && isLive(holder, now)) await this.#writeTo(tx, holder, now, context);
        else await this.#discard(tx);
      });
      return ok(undefined);
    });
  }

  /** Activates the account. Never logs in. */
  async confirmEmail(command: ConfirmEmailCommand, context: RequestContext): Promise<Result<void, ConfirmationError>> {
    // First everything that depends on the input alone. Later refusals could tell something about the address.
    const proof = this.#readProof(command);
    if (!proof.ok) return invalid(proof.error);
    const password = command.action === "RESTART_REGISTRATION"
      ? await this.#newPassword(command.newPassword, "newPassword", [])
      : this.#existingPassword(command.password);
    if (!password.ok) return invalid(password.error);

    const perIp = await this.#perIp("CONFIRM_IP", context, this.#config.limits.confirmationsPerIpPerMinute, 60);
    if (!perIp.allowed) return limited(perIp);
    return this.#paced(async () => {
      const codeBudget = proof.value.kind === "CODE" ? await this.#codeBudget(proof.value.email.normalized) : undefined;
      // Not a 429, which would show that the address is being confirmed.
      if (codeBudget && !codeBudget.decision.allowed) return fail({ code: "INVALID_CHALLENGE" });

      const restart = command.action === "RESTART_REGISTRATION";
      const verdict = { wrongCode: false };
      let reservation: Reservation;
      try {
        reservation = await this.#ports.unitOfWork.run((tx) => this.#reserve(tx, proof.value, restart ? password.value : undefined, context, verdict));
      } catch (error) {
        // A code that was judged wrong stays counted, whatever failed afterwards: a refund would allow endless guesses.
        if (!verdict.wrongCode && isOutage(error)) await Promise.allSettled([codeBudget?.giveBack()]);
        throw error;
      }
      if (reservation.kind === "INVALID") return fail({ code: "INVALID_CHALLENGE" });
      if (reservation.kind === "PREDICTABLE") {
        await codeBudget?.giveBack();
        return invalid({ field: "newPassword", reason: "TOO_PREDICTABLE" });
      }

      const { reserved } = reservation;
      try {
        // Argon2id runs outside any transaction, so the next one checks everything again.
        const newHash = restart ? await this.#ports.hasher.hash(password.value) : undefined;
        if (restart || await this.#ports.hasher.verify(reserved.passwordHash, password.value)) {
          const activated = await this.#ports.unitOfWork.run((tx) => this.#activate(tx, reserved, newHash, context));
          return activated ? ok(undefined) : fail({ code: "INVALID_CHALLENGE" });
        }
      } catch (error) {
        if (isOutage(error)) await this.#giveBack(reserved.proofId, codeBudget);
        throw error;
      }
      // Outside the block above: a password known to be wrong is never given back.
      await this.#ports.unitOfWork.run((tx) => this.#failure(tx, reserved.accountId, "WRONG_PASSWORD", context));
      return fail({ code: "AUTHENTICATION_FAILED" });
    });
  }

  /**
   * Every answer that depends on the address takes at least this long, also a failure. Otherwise its time would show whether an account exists.
   * Work that takes longer, as under heavy load, is not hidden.
   */
  async #paced<T>(work: () => Promise<T>): Promise<T> {
    const minimum = this.#ports.runtime.delay(this.#config.limits.minimumAnswerMs);
    try {
      return await work();
    } finally {
      await minimum;
    }
  }

  // --- Input ---------------------------------------------------------------

  async #newPassword(input: string, field: "password" | "newPassword", terms: readonly string[]): Promise<Result<NormalizedPassword, ValidationIssue>> {
    const password = normalizePassword(input);
    if (password === undefined) return fail({ field, reason: "MALFORMED" });
    const reason = checkPassword(password, [...this.#config.productWords, ...terms]);
    if (reason) return fail({ field, reason });
    return (await this.#ports.blocklist.contains(password.toLowerCase())) ? fail({ field, reason: "BLOCKLISTED" }) : ok(password);
  }

  /** Without the policy: a password it would refuse is simply wrong. */
  #existingPassword(input: string): Result<NormalizedPassword, ValidationIssue> {
    const password = normalizePassword(input);
    return password === undefined ? fail({ field: "password", reason: "MALFORMED" }) : ok(password);
  }

  #readProof(command: ConfirmEmailCommand): Result<{ kind: "LINK"; digest: Uint8Array | undefined } | { kind: "CODE"; email: EmailAddress; code: string }, ValidationIssue> {
    if ((command.proofToken !== undefined) !== (this.#config.verification.mode === "LINK")) return fail({ field: "proof", reason: "WRONG_MODE" });
    if (command.proofToken !== undefined) return ok({ kind: "LINK", digest: this.#ports.proofs.linkDigest(command.proofToken) });
    const email = parseEmailAddress(command.email, this.#ports.addresses);
    if (!email) return fail({ field: "email", reason: "MALFORMED" });
    return /^[0-9]{6}$/.test(command.code) ? ok({ kind: "CODE", email, code: command.code }) : fail({ field: "proof", reason: "MALFORMED" });
  }

  // --- Limits. They commit before the business transaction (SEC-001). -------

  #perIp(scope: string, context: RequestContext, limit: number, windowSeconds: number): Promise<LimitDecision> {
    const network = this.#ports.addresses.clientNetwork(context.ipAddress);
    // The adapter always knows its peer, so this is a wiring mistake and not bad input.
    if (network === undefined) throw new TypeError("the request context needs the client IP address");
    return this.#ports.rateLimits.takeFixed(scope, this.#ports.pseudonyms.digest(scope, network), { limit, windowSeconds });
  }

  #emailBudget(scope: "EMAIL_RECIPIENT" | "EMAIL_UNKNOWN", normalizedEmail: string): Promise<LimitDecision> {
    const { emailsPerHour, emailIntervalSeconds } = this.#config.limits;
    return this.#ports.rateLimits.takeSliding(scope, this.#ports.pseudonyms.digest(scope, normalizedEmail),
      { limit: emailsPerHour, windowSeconds: 3600, intervalSeconds: emailIntervalSeconds });
  }

  async #codeBudget(normalizedEmail: string) {
    const scope = "CODE_RECIPIENT";
    const identifier = this.#ports.pseudonyms.digest(scope, normalizedEmail);
    const decision = await this.#ports.rateLimits.takeSliding(scope, identifier,
      { limit: this.#config.limits.codeAttemptsPer15Minutes, windowSeconds: QUARTER_HOUR, intervalSeconds: 0 });
    return { decision, giveBack: () => this.#ports.rateLimits.giveBackSliding(scope, identifier, decision.entry) };
  }

  /** The failure was ours, so it costs no attempt. If this fails too, the user loses one attempt, never gains one. */
  async #giveBack(proofId: string, codeBudget: { readonly giveBack: () => Promise<void> } | undefined): Promise<void> {
    await Promise.allSettled([
      this.#ports.unitOfWork.run((tx) => tx.proofs.giveBackAttempt(proofId)),
      codeBudget?.giveBack(),
    ]);
  }

  // --- Inside a transaction --------------------------------------------------

  async #create(tx: Transaction, email: EmailAddress, passwordHash: string, now: Date, context: RequestContext): Promise<{ account: AccountState; pendingUntil: Date }> {
    const accountId = this.#ports.runtime.uuid();
    const pendingUntil = after(now, this.#config.verification.pendingLifetimeSeconds);
    await tx.accounts.createPending({ accountId, email, passwordHash, now, pendingUntil });
    await this.#event(tx, "ACCOUNT_REGISTERED", accountId, now, context);
    const account = await tx.accounts.lock(accountId);
    if (!account) throw new Error("the new account is missing");
    return { account, pendingUntil };
  }

  /** An expired registration. It needs no cleanup job, and the next owner gets a new account ID. */
  async #release(tx: Transaction, accountId: string, now: Date, context: RequestContext): Promise<void> {
    await this.#endOpenProof(tx, accountId, now);
    await tx.accounts.releasePending(accountId, now);
    await this.#event(tx, "ACCOUNT_DELETED", accountId, now, context, "REGISTRATION_EXPIRED");
  }

  /** A new proof while the address is unverified, otherwise a notice that carries none. */
  async #writeTo(tx: Transaction, account: AccountState, now: Date, context: RequestContext): Promise<void> {
    if (account.pendingUntil !== null && isLivePending(account, now)) {
      await this.#endOpenProof(tx, account.accountId, now);
      await this.#issue(tx, account, account.pendingUntil, now, context);
    } else {
      await this.#send(tx, null, after(now, NOTICE_LIFETIME_SECONDS), { type: "ACCOUNT_EXISTS_NOTICE", to: deliverableFrom(account.email) });
    }
  }

  async #issue(tx: Transaction, account: AccountState, pendingUntil: Date, now: Date, context: RequestContext): Promise<void> {
    const { mode, confirmationPage, linkLifetimeSeconds, codeLifetimeSeconds, maxAttempts } = this.#config.verification;
    const proofId = this.#ports.runtime.uuid();
    const { secret, digest, keyId } = mode === "LINK" ? this.#ports.proofs.issueLink() : this.#ports.proofs.issueCode(proofId);
    const ownEnd = after(now, mode === "LINK" ? linkLifetimeSeconds : codeLifetimeSeconds);
    const expiresAt = ownEnd < pendingUntil ? ownEnd : pendingUntil;
    await tx.proofs.issue({ proofId, accountId: account.accountId, mode, digest, keyId, maxAttempts, expiresAt,
      normalizedEmail: account.email.normalized, securityVersion: account.securityVersion }, now);
    // To the address of the account, not the one just typed: providers may treat "A@" and "a@" as two mailboxes.
    const to = deliverableFrom(account.email);
    await this.#send(tx, proofId, expiresAt, mode === "LINK"
      // In the fragment, which browsers do not send to any server.
      ? { type: "EMAIL_VERIFICATION", to, link: `${confirmationPage ?? ""}#proof=${secret}` }
      : { type: "EMAIL_VERIFICATION", to, code: secret });
    await this.#event(tx, "EMAIL_VERIFICATION_REQUESTED", account.accountId, now, context);
  }

  async #send(tx: Transaction, correlationId: string | null, expiresAt: Date, content: MailContent): Promise<void> {
    await tx.messages.enqueue(this.#ports.sealer.seal({ messageId: this.#ports.runtime.uuid(), correlationId, expiresAt }, content));
  }

  async #discard(tx: Transaction): Promise<void> {
    await this.#send(tx, null, after(await tx.now(), NOTICE_LIFETIME_SECONDS), { type: "DISCARDED" });
  }

  async #endOpenProof(tx: Transaction, accountId: string, now: Date): Promise<void> {
    const proofId = await tx.proofs.invalidateOpen(accountId, now);
    if (proofId !== undefined) await tx.messages.cancel(proofId);
  }

  /** The open proof of a pending account, both still valid. The account must be locked. */
  async #usableProof(tx: Transaction, account: AccountState | undefined, now: Date): Promise<VerificationProof | undefined> {
    if (!account || !isLivePending(account, now)) return undefined;
    const proof = await tx.proofs.findOpen(account.accountId);
    return proof && proof.expiresAt > now && proof.mode === this.#config.verification.mode && proof.securityVersion === account.securityVersion
      && proof.normalizedEmail === account.email.normalized ? proof : undefined;
  }

  /** Checks the proof and counts the attempt before any password work, so parallel requests cannot exceed the limit. */
  async #reserve(tx: Transaction, given: { kind: "LINK"; digest: Uint8Array | undefined } | { kind: "CODE"; email: EmailAddress; code: string },
    newPassword: NormalizedPassword | undefined, context: RequestContext, verdict: { wrongCode: boolean }): Promise<Reservation> {
    let account: AccountState | undefined;
    if (given.kind === "CODE") account = await tx.accounts.lockByEmail(given.email.normalized);
    else if (given.digest) {
      const accountId = await tx.proofs.findAccountByLink(given.digest);
      if (accountId !== undefined) account = await tx.accounts.lock(accountId);
    }
    const proof = await this.#usableProof(tx, account, await tx.now());
    if (!account || !proof || proof.attempts >= proof.maxAttempts) return { kind: "INVALID" };
    if (given.kind === "LINK") {
      // The lookup ran before the lock. A resend in between leaves another proof open.
      if (!given.digest || !sameBytes(given.digest, proof.digest)) return { kind: "INVALID" };
    } else if (!this.#ports.proofs.codeMatches(proof, proof.proofId, given.code)) {
      verdict.wrongCode = true;
      await tx.proofs.addAttempt(proof.proofId);
      await this.#failure(tx, account.accountId, "WRONG_CODE", context);
      return { kind: "INVALID" };
    }
    // Only now, because this answer depends on the address of the account.
    if (newPassword !== undefined && checkPassword(newPassword, [...this.#config.productWords, ...emailTerms(account.email)])) return { kind: "PREDICTABLE" };
    const passwordHash = await tx.credentials.find(account.accountId);
    if (passwordHash === undefined) return { kind: "INVALID" };
    await tx.proofs.addAttempt(proof.proofId);
    return { kind: "RESERVED", reserved: { accountId: account.accountId, proofId: proof.proofId, passwordHash } };
  }

  /** False when anything changed since the attempt was reserved. */
  async #activate(tx: Transaction, reserved: Reserved, newHash: string | undefined, context: RequestContext): Promise<boolean> {
    const { accountId, proofId } = reserved;
    const account = await tx.accounts.lock(accountId);
    const now = await tx.now();
    const proof = await this.#usableProof(tx, account, now);
    if (proof?.proofId !== proofId || (await tx.credentials.find(accountId)) !== reserved.passwordHash) return false;

    if (this.#config.defaultRole !== null) {
      const role = await tx.roles.find(this.#config.defaultRole);
      // A retired role is assigned as well: it grants nothing.
      if (role !== undefined) await tx.roles.assign(accountId, role.roleId, now);
      // Judged after the assignment, which holds back changes of the role until this transaction ends.
      if (role === undefined || isUnsafeDefaultRole(await tx.roles.find(this.#config.defaultRole))) {
        this.#ports.observe({ code: "DEFAULT_ROLE_UNSAFE" });
        throw new IdentityUnavailableError("DEFAULT_ROLE_UNSAFE");
      }
    }
    await tx.proofs.consume(proofId, now);
    await tx.messages.cancel(proofId);
    if (newHash !== undefined) await tx.credentials.replace(accountId, newHash, now);
    await tx.accounts.activate(accountId, now);
    await this.#event(tx, "EMAIL_VERIFICATION_COMPLETED", accountId, now, context, newHash === undefined ? undefined : "REGISTRATION_RESTARTED");
    await this.#event(tx, "ACCOUNT_ACTIVATED", accountId, now, context);
    return true;
  }

  async #failure(tx: Transaction, accountId: string, reason: "WRONG_PASSWORD" | "WRONG_CODE", context: RequestContext): Promise<void> {
    await this.#event(tx, "EMAIL_VERIFICATION_COMPLETED", accountId, await tx.now(), context, reason, "FAILURE");
  }

  async #event(tx: Transaction, type: SecurityEvent["type"], accountId: string, occurredAt: Date, context: RequestContext,
    reason?: SecurityEvent["reason"], outcome: SecurityEvent["outcome"] = "SUCCESS"): Promise<void> {
    await tx.events.append({ eventId: this.#ports.runtime.uuid(), type, outcome, accountId, occurredAt, traceId: traceIdOf(context), ...(reason ? { reason } : {}) });
  }
}

/** Both are digests of a 256-bit secret, so comparing them needs no constant time. */
const sameBytes = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && a.every((byte, i) => byte === b[i]);

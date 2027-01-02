import { LoginService, type AuthenticationResult, type LoginCommand, type RefreshedCredentials } from "./application/login.js";
import { RegistrationService, type ConfirmEmailCommand, type RegisterCommand, type ResendCommand } from "./application/registration.js";
import { SessionService, type SessionPage, type SessionSummary, type VerifiedPrincipal } from "./application/sessions.js";
import type { RequestContext } from "./application/shared.js";
import { canonicalText, checkConfiguration, IdentityConfigurationError, type ConfigurationProblem, type IdentityConfiguration, type IdentityConfigurationInput } from "./configuration/configuration.js";
import type { AccessError, ConfirmationError, LoginError, RefreshError, RegistrationError, SessionListError } from "./contracts/errors.js";
import type { Result } from "./contracts/result.js";
import type { LimitDecision, RateLimits, RefusalCounts } from "./ports/persistence.js";
import type { IdentityPorts, PortFactory } from "./ports/runtime.js";

/** PRODUCT: a route of the Host behind a session cookie. NATIVE: any request of a browser to a mount for native clients. */
export type CsrfProtectedOperation = "LOGIN" | "REFRESH" | "LOGOUT" | "PRODUCT" | "NATIVE";

export interface IdentityModule {
  readonly authentication: {
    /** The result never says whether the address already has an account. */
    register(command: RegisterCommand, context: RequestContext): Promise<Result<void, RegistrationError>>;
    /** One generic refusal for every reason that depends on the account. */
    login(command: LoginCommand, context: RequestContext): Promise<Result<AuthenticationResult, LoginError>>;
  };
  readonly emails: {
    resendVerification(command: ResendCommand, context: RequestContext): Promise<Result<void, RegistrationError>>;
    confirmVerification(command: ConfirmEmailCommand, context: RequestContext): Promise<Result<void, ConfirmationError>>;
  };
  /** SES-001 to SES-004. Every method throws IdentityUnavailableError when the database or a key cannot answer. */
  readonly sessions: {
    /** For every protected request. Its result counts for this request only. */
    authenticate(accessToken: string): Promise<Result<VerifiedPrincipal, AccessError>>;
    /** Never repeat it after an unclear failure: a second use of the same token ends the session. */
    refresh(command: { readonly refreshToken: string }, context: RequestContext): Promise<Result<RefreshedCredentials, RefreshError>>;
    /** Ends the session of each credential. Also succeeds when nothing was left to end. */
    logout(command: { readonly accessToken?: string; readonly refreshToken?: string }, context: RequestContext): Promise<Result<void, AccessError>>;
    /** After a completed login: ends the session that the same browser had before. Never throws. */
    endReplaced(command: { readonly refreshToken: string }, context: RequestContext): Promise<void>;
    /** After a completed login whose credentials could not be handed over: ends that session. Never throws. */
    endUndelivered(command: { readonly refreshToken: string }, context: RequestContext): Promise<void>;
    current(principal: VerifiedPrincipal): Promise<Result<SessionSummary, AccessError>>;
    list(principal: VerifiedPrincipal, query?: { readonly limit?: number; readonly cursor?: string }): Promise<Result<SessionPage, SessionListError>>;
    /** After something the user wanted and was allowed to do. Not for polling, lists or refresh. False when the session has ended. */
    recordActivity(principal: VerifiedPrincipal): Promise<boolean>;
  };
  readonly audit: {
    /** For transport adapters: counts a request that failed the CSRF check (SEC-005). Returns at once and never throws. */
    countCsrfRejection(operation: CsrfProtectedOperation): void;
  };
  /** Frozen copy. Contains no secrets. */
  readonly configuration: IdentityConfiguration;
  /** Equal on replicas with the same policy and key IDs. Compare it in health checks. */
  readonly fingerprint: string;
}

/**
 * Starts the module or refuses with IdentityConfigurationError, which lists every problem found.
 * Adapters are built from the checked configuration, so none of them can run with other values.
 */
export async function createIdentity(input: IdentityConfigurationInput, createPorts: PortFactory): Promise<IdentityModule> {
  const configuration = checkConfiguration(input);
  const given = createPorts(configuration);
  // Here, so that no use case can forget to count a refused request.
  const ports = { ...given, rateLimits: counted(given.rateLimits, given.refusals) };
  const found = [...(await Promise.all(ports.checks.map((check) => check.check()))).flat(), ...await defaultRoleProblems(ports, configuration.defaultRole)];
  if (found.length > 0) throw new IdentityConfigurationError(found);

  const registration = new RegistrationService(ports, configuration);
  const login = new LoginService(ports, configuration);
  const sessions = new SessionService(ports, configuration);
  return Object.freeze({
    authentication: Object.freeze({ register: registration.register.bind(registration), login: login.login.bind(login) }),
    emails: Object.freeze({
      resendVerification: registration.resendVerification.bind(registration),
      confirmVerification: registration.confirmEmail.bind(registration),
    }),
    sessions: Object.freeze({
      authenticate: sessions.authenticate.bind(sessions),
      refresh: sessions.refresh.bind(sessions),
      logout: sessions.logout.bind(sessions),
      endReplaced: sessions.endReplaced.bind(sessions),
      endUndelivered: sessions.endUndelivered.bind(sessions),
      current: sessions.current.bind(sessions),
      list: sessions.list.bind(sessions),
      recordActivity: sessions.recordActivity.bind(sessions),
    }),
    audit: Object.freeze({ countCsrfRejection: (operation: CsrfProtectedOperation) => { ports.refusals.add("CSRF_REJECTED", operation); } }),
    configuration,
    fingerprint: ports.runtime.sha256(canonicalText(configuration, ports.keyIds)),
  });
}

function counted(limits: RateLimits, refusals: RefusalCounts): RateLimits {
  const count = async <T extends LimitDecision>(scope: string, decision: Promise<T>): Promise<T> => {
    const result = await decision;
    if (!result.allowed) refusals.add("RATE_LIMIT_EXCEEDED", scope);
    return result;
  };
  return {
    takeFixed: (scope, identifier, rule) => count(scope, limits.takeFixed(scope, identifier, rule)),
    peekFixed: (scope, identifier, rule) => count(scope, limits.peekFixed(scope, identifier, rule)),
    takeSliding: (scope, identifier, rule) => count(scope, limits.takeSliding(scope, identifier, rule)),
    giveBackSliding: (scope, identifier, entry) => limits.giveBackSliding(scope, identifier, entry),
  };
}

async function defaultRoleProblems(ports: IdentityPorts, code: string | null): Promise<readonly ConfigurationProblem[]> {
  if (code === null) return [];
  const role = await ports.unitOfWork.run((tx) => tx.roles.find(code));
  const path = "defaultRole";
  if (!role) return [{ path, reason: "NOT_FOUND" }];
  return [
    ...(role.markedAsDefault ? [] : [{ path, reason: "NOT_MARKED_AS_DEFAULT" } as const]),
    ...(role.retired ? [{ path, reason: "RETIRED" } as const] : []),
    ...(role.hasIdentityPermission ? [{ path, reason: "HAS_IDENTITY_PERMISSION" } as const] : []),
  ];
}

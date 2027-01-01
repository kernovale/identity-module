import { isUnsafeDefaultRole, RegistrationService, type ConfirmEmailCommand, type RegisterCommand, type RequestContext, type ResendCommand } from "./application/registration.js";
import { canonicalText, IdentityConfigurationError, readConfiguration, type ConfigurationProblem, type IdentityConfiguration, type IdentityConfigurationInput } from "./configuration/configuration.js";
import type { ConfirmationError, RegistrationError } from "./contracts/errors.js";
import type { Result } from "./contracts/result.js";
import type { IdentityPorts, PortFactory } from "./ports/runtime.js";

export interface IdentityModule {
  readonly authentication: {
    /** The result never says whether the address already has an account. */
    register(command: RegisterCommand, context: RequestContext): Promise<Result<void, RegistrationError>>;
  };
  readonly emails: {
    resendVerification(command: ResendCommand, context: RequestContext): Promise<Result<void, RegistrationError>>;
    confirmVerification(command: ConfirmEmailCommand, context: RequestContext): Promise<Result<void, ConfirmationError>>;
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
  const { configuration, problems } = readConfiguration(input);
  if (!configuration) throw new IdentityConfigurationError(problems);
  const ports = createPorts(configuration);
  const found = [...(await Promise.all(ports.checks.map((check) => check.check()))).flat(), ...await defaultRoleProblems(ports, configuration.defaultRole)];
  if (found.length > 0) throw new IdentityConfigurationError(found);

  const registration = new RegistrationService(ports, configuration);
  return Object.freeze({
    authentication: Object.freeze({ register: registration.register.bind(registration) }),
    emails: Object.freeze({
      resendVerification: registration.resendVerification.bind(registration),
      confirmVerification: registration.confirmEmail.bind(registration),
    }),
    configuration,
    fingerprint: ports.runtime.sha256(canonicalText(configuration, ports.keyIds)),
  });
}

async function defaultRoleProblems(ports: IdentityPorts, code: string | null): Promise<readonly ConfigurationProblem[]> {
  if (code === null) return [];
  const role = await ports.unitOfWork.run((tx) => tx.roles.find(code));
  const path = "defaultRole";
  if (!role) return [{ path, reason: "NOT_FOUND" }];
  return [
    ...(role.markedAsDefault ? [] : [{ path, reason: "NOT_MARKED_AS_DEFAULT" } as const]),
    ...(role.retired ? [{ path, reason: "RETIRED" } as const] : []),
    ...(isUnsafeDefaultRole(role) ? [{ path, reason: "HAS_IDENTITY_PERMISSION" } as const] : []),
  ];
}

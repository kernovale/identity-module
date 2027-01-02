import type { VerificationMode } from "../ports/security.js";

/** `path` names the setting. Values are never repeated, because a wrong field can hold a secret. */
export interface ConfigurationProblem {
  readonly path: string;
  readonly reason: "MISSING" | "UNKNOWN_FIELD" | "INVALID" | "OUT_OF_RANGE" | "NOT_FOUND" | "NOT_MARKED_AS_DEFAULT" | "RETIRED" | "NOT_AVAILABLE" | "HAS_IDENTITY_PERMISSION" | "NOT_READY" | "DUPLICATE";
}
export class IdentityConfigurationError extends Error {
  override readonly name = "IdentityConfigurationError";
  constructor(readonly problems: readonly ConfigurationProblem[]) {
    super(`invalid identity configuration: ${problems.map((p) => `${p.path} ${p.reason}`).join(", ")}`);
  }
}

/** [default, lowest, highest], decision A3 of M2, and A9 for the minimum answer time. Sessions and access tokens: A5 of M3. Only registrations per IP may be weaker than SEC-001. */
const NUMBERS = {
  verification: {
    linkLifetimeSeconds: [3600, 300, 3600],
    codeLifetimeSeconds: [600, 60, 600],
    pendingLifetimeSeconds: [86_400, 3600, 86_400],
    maxAttempts: [5, 1, 5],
  },
  limits: {
    codeAttemptsPer15Minutes: [10, 1, 10],
    emailIntervalSeconds: [60, 60, 3600],
    emailsPerHour: [5, 1, 5],
    registrationsPerIpPer15Minutes: [10, 1, 30],
    resendsPerIpPer15Minutes: [10, 1, 30],
    confirmationsPerIpPerMinute: [30, 1, 60],
    /** Hides how much work an answer needed. Must be longer than a password hash takes on the server. */
    minimumAnswerMs: [500, 100, 2000],
    loginsPerIpPerMinute: [30, 1, 30],
    /**
     * The same for the database work around a password hash, at login and registration. It must be longer than that work takes.
     * Raise it for a slow database or many replicas (M3 decision B2).
     */
    minimumDatabaseMs: [100, 100, 1000],
    refreshesPerIpPerMinute: [300, 30, 600],
    /** Only for the current token. A used one is judged before any limit. */
    refreshesPerSessionPerMinute: [10, 1, 10],
  },
  accessTokens: {
    lifetimeSeconds: [300, 60, 600],
  },
  sessions: {
    idleTimeoutSeconds: [1800, 300, 3600],
    absoluteLifetimeSeconds: [86_400, 3600, 86_400],
    /** After the last completed login on the device. */
    familiarDeviceSeconds: [7_776_000, 86_400, 7_776_000],
  },
  hashing: {
    concurrency: [1, 1, 2],
    queueLength: [8, 0, 8],
    queueWaitMs: [2000, 100, 2000],
  },
  outbox: {
    concurrency: [5, 1, 50],
    maxAttempts: [10, 1, 100],
    deliveryTimeoutMs: [20_000, 1000, 60_000],
    leaseMs: [60_000, 2000, 600_000],
    backoffBaseMs: [30_000, 1000, 86_400_000],
    backoffCapMs: [900_000, 1000, 86_400_000],
    pollMs: [2000, 100, 60_000],
  },
} as const satisfies Record<string, Record<string, readonly [number, number, number]>>;

type Section = keyof typeof NUMBERS;
type Numbers<S extends Section> = { readonly [K in keyof (typeof NUMBERS)[S]]: number };

export interface IdentityConfiguration {
  readonly verification: Numbers<"verification"> & {
    readonly mode: VerificationMode;
    /** Where links point to. Null only in OTP mode. */
    readonly confirmationPage: string | null;
  };
  readonly limits: Numbers<"limits">;
  readonly sessions: Numbers<"sessions">;
  /** Every product and environment needs its own pair, or it accepts the tokens of another. */
  readonly accessTokens: Numbers<"accessTokens"> & { readonly issuer: string; readonly audience: string };
  readonly mfa: { readonly mode: "DISABLED" };
  /** Argon2id parameters are fixed and not listed. */
  readonly hashing: Numbers<"hashing">;
  readonly outbox: Numbers<"outbox">;
  /** Product and company names, at least 4 characters each. */
  readonly productWords: readonly string[];
  /** Role code given at activation. Null for none. */
  readonly defaultRole: string | null;
  /** Addresses or networks that may set forwarding headers. */
  readonly trustedProxies: "none" | readonly string[];
}

/** What a Host writes. Everything that has a default can be left out. */
export interface IdentityConfigurationInput {
  readonly verification?: Partial<Numbers<"verification">> & { readonly mode?: VerificationMode; readonly confirmationPage?: string };
  readonly limits?: Partial<Numbers<"limits">>;
  readonly sessions?: Partial<Numbers<"sessions">>;
  /** `issuer` is an HTTPS URL of up to 200 characters without query or fragment, which nobody has to serve. `audience` is a name of up to 200 visible ASCII characters. */
  readonly accessTokens: Partial<Numbers<"accessTokens">> & { readonly issuer: string; readonly audience: string };
  /** A deliberate choice, so that nobody believes to have a second factor. `OPTIONAL` and `REQUIRED` follow in M4 and are refused until then. */
  readonly mfa: { readonly mode: "DISABLED" };
  readonly hashing?: Partial<Numbers<"hashing">>;
  readonly outbox?: Partial<Numbers<"outbox">>;
  readonly productWords: readonly string[];
  readonly defaultRole?: string;
  readonly trustedProxies: "none" | readonly string[];
}

const PAGE = /^(?:https:\/\/[a-z0-9-]+(?:\.[a-z0-9-]+)*|http:\/\/localhost)(?::(\d{1,5}))?(?:\/[^\s?#\\]*)?$/i;

const isPage = (text: string): boolean => {
  const match = PAGE.exec(text);
  const port = Number(match?.[1] ?? 443);
  return match !== null && port >= 1 && port <= 65_535;
};

const isObject = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value);
/** A real array of strings, copied so that later changes by the Host have no effect. */
const strings = (value: unknown): readonly string[] | undefined =>
  Array.isArray(value) && Array.from<unknown>(value).every((item) => typeof item === "string") ? Object.freeze([...value as string[]]) : undefined;

/** Copies, checks and freezes. Types are not trusted, because Hosts often build this from text. */
export function readConfiguration(input: unknown): { readonly configuration?: IdentityConfiguration; readonly problems: readonly ConfigurationProblem[] } {
  const problems: ConfigurationProblem[] = [];
  const report = (path: string, reason: ConfigurationProblem["reason"]) => { problems.push({ path, reason }); };
  if (!isObject(input)) return { problems: [{ path: "", reason: "INVALID" }] };
  const source = input;

  const unknownFields = (value: Record<string, unknown>, known: readonly string[], prefix: string) => {
    for (const field of Object.keys(value)) if (!known.includes(field)) report(prefix + field, "UNKNOWN_FIELD");
  };
  unknownFields(source, [...Object.keys(NUMBERS), "mfa", "productWords", "defaultRole", "trustedProxies"], "");

  const section = <S extends Section>(name: S, otherFields: readonly string[] = []): { numbers: Numbers<S>; raw: Record<string, unknown> } => {
    const given = source[name];
    const raw = isObject(given) ? given : {};
    if (given !== undefined && !isObject(given)) report(name, "INVALID");
    unknownFields(raw, [...Object.keys(NUMBERS[name]), ...otherFields], `${name}.`);
    const numbers = Object.fromEntries(Object.entries<readonly [number, number, number]>(NUMBERS[name]).map(([field, [standard, lowest, highest]]) => {
      const value = raw[field] ?? standard;
      if (typeof value !== "number" || !Number.isSafeInteger(value)) report(`${name}.${field}`, "INVALID");
      else if (value < lowest || value > highest) report(`${name}.${field}`, "OUT_OF_RANGE");
      return [field, value];
    })) as Numbers<S>;
    return { numbers, raw };
  };

  const verification = section("verification", ["mode", "confirmationPage"]);
  const mode = verification.raw["mode"] ?? "LINK";
  if (mode !== "LINK" && mode !== "OTP") report("verification.mode", "INVALID");
  const page = verification.raw["confirmationPage"] ?? null;
  if (page === null ? mode === "LINK" : typeof page !== "string" || !isPage(page)) report("verification.confirmationPage", page === null ? "MISSING" : "INVALID");

  const accessTokens = section("accessTokens", ["issuer", "audience"]);
  const { issuer, audience } = accessTokens.raw;
  if (typeof issuer !== "string" || issuer.length > 200 || !isPage(issuer) || !/^https:/i.test(issuer)) report("accessTokens.issuer", issuer === undefined ? "MISSING" : "INVALID");
  if (typeof audience !== "string" || !/^[!-~]{1,200}$/.test(audience)) report("accessTokens.audience", audience === undefined ? "MISSING" : "INVALID");

  const outbox = section("outbox").numbers;
  if (outbox.leaseMs < 2 * outbox.deliveryTimeoutMs) report("outbox.leaseMs", "OUT_OF_RANGE");
  if (outbox.backoffCapMs < outbox.backoffBaseMs) report("outbox.backoffCapMs", "OUT_OF_RANGE");

  const mfa = source["mfa"];
  if (mfa !== undefined && !isObject(mfa)) report("mfa", "INVALID");
  else {
    unknownFields(mfa ?? {}, ["mode"], "mfa.");
    const mfaMode = mfa?.["mode"];
    if (mfaMode !== "DISABLED") report("mfa.mode", mfaMode === undefined ? "MISSING" : mfaMode === "OPTIONAL" || mfaMode === "REQUIRED" ? "NOT_AVAILABLE" : "INVALID");
  }

  const productWords = strings(source["productWords"]);
  if (productWords === undefined) report("productWords", source["productWords"] === undefined ? "MISSING" : "INVALID");
  else if (productWords.length === 0) report("productWords", "MISSING");
  else if (productWords.some((word) => word !== word.trim() || Array.from(word.normalize("NFC")).length < 4)) report("productWords", "INVALID");

  const defaultRole = source["defaultRole"] ?? null;
  if (defaultRole !== null && (typeof defaultRole !== "string" || defaultRole.length === 0)) report("defaultRole", "INVALID");

  const proxies = source["trustedProxies"] === "none" ? "none" : strings(source["trustedProxies"]);
  if (proxies === undefined) report("trustedProxies", source["trustedProxies"] === undefined ? "MISSING" : "INVALID");
  else if (proxies.length === 0 || (proxies !== "none" && proxies.some((proxy) => proxy.trim() === ""))) report("trustedProxies", "INVALID");

  const limits = section("limits").numbers;
  const hashing = section("hashing").numbers;
  const sessions = section("sessions").numbers;
  if (problems.length > 0) return { problems };
  return { problems, configuration: Object.freeze({
    verification: Object.freeze({ ...verification.numbers, mode: mode as VerificationMode, confirmationPage: page as string | null }),
    limits: Object.freeze(limits),
    sessions: Object.freeze(sessions),
    accessTokens: Object.freeze({ ...accessTokens.numbers, issuer: issuer as string, audience: audience as string }),
    mfa: Object.freeze({ mode: "DISABLED" }),
    hashing: Object.freeze(hashing),
    outbox: Object.freeze(outbox),
    productWords: productWords ?? [],
    defaultRole: defaultRole as string | null,
    trustedProxies: proxies ?? "none",
  }) };
}

/** For a process that runs without `createIdentity`, such as a separate worker. Throws IdentityConfigurationError. */
export function checkConfiguration(input: IdentityConfigurationInput): IdentityConfiguration {
  const { configuration, problems } = readConfiguration(input);
  if (!configuration) throw new IdentityConfigurationError(problems);
  return configuration;
}

/** The same text for the same policy, whatever the order of fields or key IDs. */
export function canonicalText(configuration: IdentityConfiguration, keyIds: readonly string[]): string {
  const sorted = (value: unknown): unknown =>
    isObject(value) ? Object.fromEntries(Object.entries(value).sort(([a], [b]) => (a < b ? -1 : 1)).map(([key, item]) => [key, sorted(item)])) : value;
  return JSON.stringify(sorted({ ...configuration, productWords: [...configuration.productWords].sort(), keyIds: [...keyIds].sort() }));
}

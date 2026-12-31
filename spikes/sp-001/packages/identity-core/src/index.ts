// EXPERIMENTAL fixture for SP-001. Not the Identity domain model.
export interface AccountLookup {
  findEmail(accountId: string): Promise<string | null>;
}
export interface Digest {
  sha256Hex(value: string): string;
}
export type DescribeResult =
  | { readonly ok: true; readonly emailDigest: string }
  | { readonly ok: false; readonly code: "ACCOUNT_NOT_FOUND" };
export interface IdentityRuntime {
  describe(accountId: string): Promise<DescribeResult>;
}
export interface IdentityDependencies {
  readonly accounts: AccountLookup;
  readonly digest: Digest;
}

export function createIdentity(deps: IdentityDependencies): IdentityRuntime {
  return {
    async describe(accountId) {
      const email = await deps.accounts.findEmail(accountId);
      return email === null
        ? { ok: false, code: "ACCOUNT_NOT_FOUND" }
        : { ok: true, emailDigest: deps.digest.sha256Hex(email) };
    },
  };
}

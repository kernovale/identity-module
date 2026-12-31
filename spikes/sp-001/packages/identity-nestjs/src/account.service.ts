import { Inject, Injectable } from "@nestjs/common";
import type { DescribeResult, IdentityRuntime } from "@spike/identity-core";

export const IDENTITY_RUNTIME = Symbol("spike.identity-runtime");

@Injectable()
export class AccountService {
  // Interfaces have no runtime value, so ports need an explicit token.
  constructor(@Inject(IDENTITY_RUNTIME) private readonly runtime: IdentityRuntime) {}

  describe(accountId: string): Promise<DescribeResult> {
    return this.runtime.describe(accountId);
  }
}

// EXPERIMENTAL fixture for SP-001. Public signatures expose no Prisma types.
import { PrismaPg } from "@prisma/adapter-pg";
import type { AccountLookup } from "@spike/identity-core";
import { PrismaClient } from "./generated/client.js";

export interface PrismaAccountLookup extends AccountLookup {
  close(): Promise<void>;
}

export function createPrismaAccountLookup(connectionString: string): PrismaAccountLookup {
  const client = new PrismaClient({ adapter: new PrismaPg({ connectionString }) });
  return {
    async findEmail(accountId) {
      const row = await client.spikeAccount.findUnique({ where: { id: accountId } });
      return row?.email ?? null;
    },
    close: () => client.$disconnect(),
  };
}

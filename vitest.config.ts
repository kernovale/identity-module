import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    projects: [
      { test: { name: "unit", include: ["packages/*/test/**/*.test.ts", "tests/contract/**/*.test.ts"], exclude: ["packages/identity-prisma/test/**"], testTimeout: 30_000 } },
      // Real PostgreSQL. Each file gets its own database.
      { test: { name: "database", include: ["packages/identity-prisma/test/**/*.test.ts", "tests/database/**/*.test.ts"], globalSetup: ["packages/identity-prisma/test/global-setup.ts"], testTimeout: 30_000, hookTimeout: 60_000, maxWorkers: 4 } },
    ],
  },
});

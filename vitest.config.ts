import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    projects: [
      { test: { name: "unit", include: ["packages/*/test/**/*.test.ts", "tests/contract/**/*.test.ts"], exclude: ["packages/identity-prisma/test/**"], testTimeout: 30_000 } },
      // Real PostgreSQL. Each file gets its own database.
      { test: { name: "database", include: ["packages/identity-prisma/test/**/*.test.ts", "tests/database/**/*.test.ts"], globalSetup: ["packages/identity-prisma/test/global-setup.ts"], testTimeout: 30_000, hookTimeout: 60_000, maxWorkers: 3 } },
      // The packed packages in a Host of their own. Needs the npm registry.
      { test: { name: "packed", include: ["tests/packed/**/*.test.ts"], globalSetup: ["packages/identity-prisma/test/global-setup.ts"], testTimeout: 60_000 } },
      // The example application in Chromium and WebKit, over local HTTPS. Needs `playwright install chromium-headless-shell webkit`.
      { test: { name: "browser", include: ["tests/browser/**/*.test.ts"], globalSetup: ["packages/identity-prisma/test/global-setup.ts"], testTimeout: 30_000, hookTimeout: 90_000 } },
      { test: { name: "timing", include: ["tests/timing/**/*.test.ts"], fileParallelism: false, globalSetup: ["packages/identity-prisma/test/global-setup.ts"], hookTimeout: 60_000 } },
    ],
  },
});

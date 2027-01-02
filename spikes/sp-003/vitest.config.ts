import { defineConfig } from "vitest/config";

// One file after another: PostgreSQL allows 100 connections by default, and both files open many.
export default defineConfig({ test: { include: ["tests/**/*.test.ts"], testTimeout: 30_000, hookTimeout: 60_000, fileParallelism: false } });

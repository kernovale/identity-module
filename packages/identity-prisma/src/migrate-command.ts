#!/usr/bin/env node
// Settings come from the environment, so that the password shows up in no process list.
import { migrate } from "./migrate.js";

const setting = (name: string): string => {
  const value = process.env[name];
  if (!value) throw new Error(`set ${name}`);
  return value;
};
try {
  await migrate({
    connectionString: setting("IDENTITY_MIGRATION_URL"),
    runtimeRole: setting("IDENTITY_RUNTIME_ROLE"),
    maintenanceRole: setting("IDENTITY_MAINTENANCE_ROLE"),
    enginePath: setting("PRISMA_SCHEMA_ENGINE_BINARY"),
  });
} catch (error) {
  console.error(`identity-migrate: ${error instanceof Error ? error.message : "failed"}`);
  process.exitCode = 1;
}

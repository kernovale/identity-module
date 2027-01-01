import { defineConfig } from "prisma/config";

// No datasource URL: `prisma generate` must work without database credentials.
export default defineConfig({ schema: "prisma/schema.prisma" });

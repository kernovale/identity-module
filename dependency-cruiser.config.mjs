// Boundary rules from docs/ARCHITECTURE.md and ADR 0002. tests/contract
// proves that each rule reports a deliberate violation.
/** @type {import("dependency-cruiser").IConfiguration} */
export default {
  forbidden: [
    {
      name: "core-imports-only-itself",
      severity: "error",
      from: { path: "packages/identity-core/src/" },
      to: { pathNot: "packages/identity-core/src/" },
    },
    {
      name: "adapters-do-not-import-each-other",
      severity: "error",
      from: { path: "packages/identity-(node|prisma|nestjs)/src/" },
      to: { path: "(packages|@[a-z]+)/identity-(node|prisma|nestjs)(/|$)", pathNot: "packages/identity-$1/" },
    },
    {
      name: "no-deep-imports",
      severity: "error",
      from: { path: "packages/identity-([a-z]+)/src/" },
      to: {
        path: "(packages|@[a-z]+)/identity-[a-z]+/.+",
        pathNot: ["packages/identity-$1/", "packages/identity-[a-z]+/dist/index\\.(js|d\\.ts)$"],
      },
    },
    {
      // Workspace imports also resolve to dist/index.js, so match relative ones by type.
      name: "no-relative-cross-package",
      severity: "error",
      from: { path: "packages/identity-([a-z]+)/src/" },
      to: { path: "packages/identity-[a-z]+/", pathNot: "packages/identity-$1/", dependencyTypes: ["local"] },
    },
    {
      // Catches packages that resolve only because the workspace root has them.
      name: "no-undeclared",
      severity: "error",
      from: { path: "packages/identity-[a-z]+/src/" },
      to: { dependencyTypes: ["npm-no-pkg", "npm-unknown"] },
    },
    {
      name: "prisma-only-in-identity-prisma",
      severity: "error",
      from: { path: "packages/identity-(node|nestjs)/src/" },
      to: { path: "(^|/)(@prisma/|prisma(/|$)|pg(/|$))" },
    },
    {
      name: "nestjs-only-in-identity-nestjs",
      severity: "error",
      from: { path: "packages/identity-(node|prisma)/src/" },
      to: { path: "(^|/)@nestjs/" },
    },
    // Prisma's generated client is internally circular; only that directory is exempt.
    {
      name: "no-circular",
      severity: "error",
      from: { pathNot: "packages/identity-prisma/src/generated/" },
      to: { circular: true },
    },
    {
      // Shipped code must not need a package that a Host does not install.
      name: "no-dev-at-runtime",
      severity: "error",
      from: { path: "packages/identity-[a-z]+/src/", pathNot: "\\.test\\.ts$" },
      to: { dependencyTypes: ["npm-dev"], dependencyTypesNot: ["type-only", "npm", "npm-peer", "npm-optional"] },
    },
    { name: "no-unresolvable", severity: "error", from: {}, to: { couldNotResolve: true } },
  ],
  options: {
    doNotFollow: { path: "node_modules|/dist/" },
    tsPreCompilationDeps: true,
    enhancedResolveOptions: { exportsFields: ["exports"], conditionNames: ["types", "import"] },
  },
};

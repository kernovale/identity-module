import js from "@eslint/js";
import { defineConfig, globalIgnores } from "eslint/config";
import tseslint from "typescript-eslint";

// ASVS V1.2.4: only tagged templates, which send values as parameters.
const rawSql = [{
  selector: "MemberExpression[property.name=/^(\\$queryRawUnsafe|\\$executeRawUnsafe|raw)$/], MemberExpression[property.value=/^(\\$queryRawUnsafe|\\$executeRawUnsafe|raw)$/]",
  message: "Use $queryRaw or $executeRaw as a tagged template.",
}, {
  selector: ":not(TaggedTemplateExpression) > MemberExpression[property.name=/^(\\$queryRaw|\\$executeRaw|sql)$/], MemberExpression[property.value=/^(\\$queryRaw|\\$executeRaw|sql)$/], NewExpression[callee.property.name='Sql'], Property[key.name=/^\\$(query|execute)Raw/], ImportSpecifier[imported.name=/^(raw|sql|Sql)$/]",
  message: "Only as a tagged template on the transaction. A plain call could pass text as SQL.",
}, {
  selector: "ImportExpression",
  message: "Hides an import from the other rules.",
}];
// SP-002, finding 7: Prisma ignores the condition of a partial unique index, so a selector could return a used proof.
// Calls that take no unique selector cannot do that.
const selectors = [
  { selector: "CallExpression[callee.property.name=/^(findUnique|findUniqueOrThrow|upsert)$/], CallExpression[callee.property.value=/^(findUnique|findUniqueOrThrow|upsert|update|delete)$/]", message: "Use findFirst with every condition." },
  { selector: "CallExpression[callee.property.name=/^(update|delete)$/]", message: "Use updateMany or deleteMany with every condition, and check the count." },
  { selector: "Property[key.name=/^(connect|connectOrCreate|cursor)$/]", message: "Takes a unique selector. Use the ID columns." },
];

export default defineConfig(
  // Spikes are frozen evidence with their own checks, not production code.
  globalIgnores(["**/dist/", "**/generated/", "spikes/"]),
  js.configs.recommended,
  {
    files: ["**/*.{ts,mts,cts}"],
    extends: [tseslint.configs.strictTypeChecked],
    languageOptions: { parserOptions: { projectService: true } },
  },
  {
    // Import rules cannot see these ways of reaching the runtime from Core. They
    // catch mistakes and shortcuts. They are not a sandbox against hostile code.
    files: ["packages/identity-core/src/**/*.{ts,mts,cts}"],
    rules: {
      "no-restricted-globals": ["error", "process", "Buffer", "global", "globalThis", "require", "fetch", "Function", "Reflect"],
      "no-restricted-syntax": ["error", { selector: "ImportExpression", message: "Core must not import dynamically." },
        { selector: ":matches(VariableDeclaration, FunctionDeclaration, TSDeclareFunction, ClassDeclaration, TSModuleDeclaration)[declare=true]:not(:has(TSTypeOperator[operator='unique']))", message: "Core must not declare ambient names; use a port." }],
      "no-eval": "error",
      "no-new-func": "error",
    },
  },
  {
    // NestJS modules are classes without content, and its options are classes that everyone writes as plain objects.
    files: ["packages/identity-nestjs/**/*.ts", "examples/nestjs-api/src/**/*.ts"],
    rules: { "@typescript-eslint/no-extraneous-class": "off", "@typescript-eslint/no-unsafe-class-instance-assignment": "off" },
  },
  {
    files: ["packages/identity-prisma/src/**/*.{ts,mts,cts}"],
    ignores: ["packages/identity-prisma/src/transaction.ts"],
    rules: { "no-restricted-syntax": ["error", ...rawSql, ...selectors,
      { selector: "MemberExpression[property.name='$transaction'], MemberExpression[property.value='$transaction']", message: "Use inTransaction, which sets read committed." }] },
  },
  {
    files: ["packages/identity-prisma/src/transaction.ts"],
    rules: { "no-restricted-syntax": ["error", ...rawSql, ...selectors] },
  },
  {
    // The migration command runs the SQL files of the package, and client.ts builds the pool. Everything else goes through Prisma.
    files: ["packages/identity-prisma/src/**/*.{ts,mts,cts}"],
    ignores: ["packages/identity-prisma/src/migrate.ts", "packages/identity-prisma/src/client.ts"],
    rules: { "no-restricted-imports": ["error", { paths: [{ name: "pg", message: "Use Prisma with tagged templates." }] }] },
  },
);

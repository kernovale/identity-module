import js from "@eslint/js";
import { defineConfig, globalIgnores } from "eslint/config";
import tseslint from "typescript-eslint";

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
);

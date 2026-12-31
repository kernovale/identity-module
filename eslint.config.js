import js from "@eslint/js";
import { defineConfig, globalIgnores } from "eslint/config";
import tseslint from "typescript-eslint";

export default defineConfig(
  // Spikes are frozen evidence with their own checks, not production code.
  globalIgnores(["**/dist/", "**/generated/", "spikes/"]),
  js.configs.recommended,
  {
    files: ["**/*.ts"],
    extends: [tseslint.configs.strictTypeChecked],
    languageOptions: { parserOptions: { projectService: true } },
  },
  {
    // Import rules cannot see these ways of reaching the runtime from Core.
    files: ["packages/identity-core/src/**/*.ts"],
    rules: {
      "no-restricted-globals": ["error", "process", "Buffer", "global", "globalThis", "require", "fetch"],
      "no-restricted-syntax": ["error", { selector: "ImportExpression", message: "Core must not import dynamically." }],
      "no-eval": "error",
      "no-new-func": "error",
    },
  },
);

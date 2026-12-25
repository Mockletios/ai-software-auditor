// The auditor's own configuration. The audited project's ESLint configuration is never loaded,
// because an ESLint configuration file is code that would run.
import js from "@eslint/js";
import tseslint from "typescript-eslint";

const rules = {
  ...js.configs.recommended.rules,
  // The auditor does not know each project's globals, so this rule is mostly false alarms.
  "no-undef": "off",
  "no-eval": "error",
  "no-implied-eval": "error",
  "no-new-func": "error",
  complexity: ["warn", 15],
};

export default [
  { linterOptions: { noInlineConfig: true, reportUnusedDisableDirectives: "off" } },
  { files: ["**/*.{js,jsx,mjs,cjs}"], languageOptions: { parserOptions: { ecmaFeatures: { jsx: true } } }, rules },
  { files: ["**/*.{ts,tsx,mts,cts}"], languageOptions: { parser: tseslint.parser }, rules: { ...rules, "no-unused-vars": "off", "no-redeclare": "off" } },
  { ignores: ["**/node_modules/**", "**/dist/**", "**/build/**", "**/*.min.js"] },
];

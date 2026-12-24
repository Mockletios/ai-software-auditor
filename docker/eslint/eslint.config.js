// Cấu hình riêng của auditor. Cấu hình ESLint của dự án được audit không bao giờ được nạp,
// vì file cấu hình ESLint là code và sẽ được thực thi.
import js from "@eslint/js";
import tseslint from "typescript-eslint";

const rules = {
  ...js.configs.recommended.rules,
  // Auditor không biết biến toàn cục của từng dự án nên rule này báo sai rất nhiều.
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

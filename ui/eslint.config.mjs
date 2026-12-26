// Lint rules for the console: the recommended sets published by ESLint and by
// typescript-eslint, and the two Rules of Hooks checks from the React team.
// Type checking itself is the compiler's job (`strict` in tsconfig.json). The
// sources are listed in docs/STANDARDS.md.
import js from "@eslint/js";
import reactHooks from "eslint-plugin-react-hooks";
import tseslint from "typescript-eslint";

export default tseslint.config(
  { ignores: ["dist/**", "node_modules/**"] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    plugins: { "react-hooks": reactHooks },
    // The plugin's newer React Compiler rules are not on yet: they report two
    // findings in src/lib/useAsync.ts, and fixing them means rewriting the
    // data-loading hook, which has no tests to rewrite it against.
    rules: {
      "react-hooks/rules-of-hooks": "error",
      "react-hooks/exhaustive-deps": "error",
    },
  },
);

// Lint rules for the SDK: the recommended sets published by ESLint and by
// typescript-eslint. Type checking itself is the compiler's job (`strict` in
// tsconfig.json). The sources are listed in docs/STANDARDS.md.
import js from "@eslint/js";
import tseslint from "typescript-eslint";

export default tseslint.config(
  { ignores: ["dist/**", "node_modules/**"] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
);

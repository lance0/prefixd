import cloudflare from "@cloudflare/oxlint-config"
import { defineConfig } from "oxlint"

export default defineConfig({
  extends: [cloudflare],
  env: cloudflare.env,
  ignorePatterns: [".next/**", "out/**", "build/**", "node_modules/**", "next-env.d.ts"],
  rules: {
    // Tests answer real requests with the fake controller instead of replacing modules.
    "no-restricted-properties": ["error", { object: "vi", property: "mock" }, { object: "vi", property: "doMock" }],

    // Narrowed: the rule stays on, with an option that fits this code.
    // One-line `if` without braces is the style here; a body on its own lines still needs them.
    curly: ["error", "multi-line"],
    // `T[]` is the style here, so the rule asks for that instead of `Array<T>`.
    "typescript/array-type": ["error", { default: "array" }],
    // `== null` means "null or undefined" on purpose; every other loose comparison is an error.
    eqeqeq: ["error", "always", { null: "ignore" }],
    // Failures go to the browser console and the server log on purpose.
    "no-console": ["error", { allow: ["error"] }],
    // React ignores what a handler returns. Handlers must catch their own failures.
    "typescript/no-misused-promises": ["error", { checksVoidReturn: { attributes: false } }],

    // Off: many changes that find no defect.
    // TypeScript erases inline types; no-import-type-side-effects reports the one import that would stay.
    "import/consistent-type-specifier-style": "off",
    // Only changes how numbers are written.
    "unicorn/numeric-separators-style": "off",
    // Helpers stay next to the only code that uses them.
    "unicorn/consistent-function-scoping": "off",

    // Off: wrong for this code.
    // `instanceof` is how TypeScript narrows DOM nodes and caught errors.
    "@nkzw/no-instanceof": "off",
    // The shadcn/ui components and js-yaml use namespace imports.
    "import/no-namespace": "off",
    // Response types are asserted where JSON is read; checking each body at run time would change behavior.
    "typescript/no-unsafe-type-assertion": "off",
    // The JSON round trip is there to drop undefined values, which structuredClone keeps.
    "unicorn/prefer-structured-clone": "off",
    // These check code for the React Compiler, which is not in use. They reject refs that hold the latest value,
    // state that follows new data, and clock reads during render, all of which are deliberate here.
    "react/globals": "off",
    "react/immutability": "off",
    "react/preserve-manual-memoization": "off",
    "react/purity": "off",
    "react/refs": "off",
    "react/set-state-in-effect": "off",
  },
  overrides: [
    {
      files: ["**/__tests__/**"],
      rules: {
        // False alarm: `useFakeController` is a test fixture, not a React hook.
        "react/rules-of-hooks": "off",
        // The preset already allows `any` from JSON.parse in tests, except when a helper returns it.
        "typescript/no-unsafe-return": "off",
      },
    },
    {
      files: ["hooks/use-config-draft.ts"],
      // Its two effects without dependencies must run after every render, so a reload never sees an old draft.
      rules: { "@nkzw/require-use-effect-arguments": "off" },
    },
    {
      files: ["scripts/**"],
      // Command-line scripts print their results.
      rules: { "no-console": "off" },
    },
  ],
})

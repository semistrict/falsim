import "vite-plus/test/config";
import { defineConfig } from "vite-plus";
import { falsimComposePlugin } from "./sdk/ts/sdk/src/vite.ts";

const IGNORE_PATTERNS = [
  "crates/**",
  "docs/**",
  "assets/**",
  "nix/**",
  "proto/**",
  "sdk/c/**",
  "sdk/go/**",
  "sdk/java/**",
  "sdk/python/**",
  "sdk/rust/**",
  "sdk/sh/**",
  "target/**",
  "**/dist/**",
  "**/node_modules/**",
  "npm/falsim/sdk/**",
  "npm/falsim/ui/**",
  "sdk/ts/sdk/proto/**",
  "ui/**",
  "pnpm-lock.yaml",
  "**/*.d.yaml.ts",
  "**/*.d.yml.ts",
  "*.tsbuildinfo",
];

export default defineConfig({
  plugins: [falsimComposePlugin()],
  test: {
    environment: "node",
    testTimeout: 60_000,
    hookTimeout: 180_000,
    include: ["sdk/ts/sdk/test/vitest.test.ts", "examples/**/*.test.ts"],
  },
  fmt: {
    ignorePatterns: [
      ...IGNORE_PATTERNS,
      "**/*.md",
      "**/*.toml",
      "**/*.html",
      "**/*.yaml",
      "**/*.yml",
      "**/*.py",
      "**/*.sh",
      "examples/scroll-jank/*.js",
      "examples/todomvc-bombadil/app/**",
    ],
    sortPackageJson: {},
  },
  lint: {
    ignorePatterns: [
      ...IGNORE_PATTERNS,
      "examples/scroll-jank/*.js",
      "examples/todomvc-bombadil/app/**",
    ],
    plugins: ["eslint", "oxc", "unicorn", "typescript"],
    // A rule is an error or it is off: warnings fail nothing, so nobody fixes them.
    categories: {
      correctness: "error",
      suspicious: "error",
      perf: "error",
    },
    rules: {
      "oxc/no-accumulating-spread": "error",
      "typescript/no-extraneous-class": "error",
      "eslint/no-empty-pattern": "error",
      "eslint/no-new": "error",
      "eslint/no-unused-vars": [
        "error",
        {
          argsIgnorePattern: "^_",
          varsIgnorePattern: "^_",
          caughtErrorsIgnorePattern: "^_",
        },
      ],
      "eslint/no-unsafe-optional-chaining": "error",
      "eslint/no-unneeded-ternary": "error",
      "unicorn/no-useless-spread": "error",
      "unicorn/no-useless-fallback-in-spread": "error",
      "unicorn/require-module-specifiers": "error",
      // Deliberate patterns in low-level protocol/SDK code (matching D7's baseline).
      "eslint/no-await-in-loop": "off",
      "eslint/no-control-regex": "off",
      "eslint/no-shadow": "off",
      "eslint/no-underscore-dangle": "off",
      "eslint/no-unmodified-loop-condition": "off",
      "oxc/no-map-spread": "off",
      "unicorn/no-array-sort": "off",
      "unicorn/consistent-function-scoping": "off",
      "unicorn/prefer-string-starts-ends-with": "off",
      "unicorn/prefer-set-has": "off",
      "unicorn/prefer-array-find": "off",
      "unicorn/no-new-array": "off",
      "unicorn/no-array-reverse": "off",
    },
  },
});

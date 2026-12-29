import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./tests",
  // Parallelism is provided by Falsim whole-cluster CoW forks (`sim.fork`),
  // giving every Playwright test its own isolated Postgres + Umami + Chromium.
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 60_000,
  expect: {
    timeout: 15_000,
  },
  use: {
    baseURL: "http://app:3000",
  },
});

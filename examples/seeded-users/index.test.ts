import { expect, test } from "vite-plus/test";
import { runFalsimForkSuite } from "falsim/vitest";
import compose from "./compose.yaml";

test("seeded users and transfer properties", async () => {
  const report = await runFalsimForkSuite({ compose, cache: true, verifyReplay: "every" });
  expect(report.verdict, JSON.stringify(report, null, 2)).toBe("passed");
  expect(report.passed_leaves).toBe(5);
}, 120_000);

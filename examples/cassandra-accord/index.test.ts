// Run with pnpm exec vp test run examples/cassandra-accord/index.test.ts
import { expect, test } from "vite-plus/test";
import { runFalsimForkSuite } from "falsim/vitest";
import workload from "./index.ts";

test("Cassandra 6.0 Accord converges in both fault scenarios", async () => {
  const report = await runFalsimForkSuite<string>(workload, { cache: true });
  expect(report.verdict, JSON.stringify(report, null, 2)).toBe("passed");
  expect(report.branches).toHaveLength(2);
  expect(new Set(report.branches.map((b) => b.branch)).size).toBe(2);
  for (const branch of report.branches) {
    expect(branch.exit_code, branch.branch).toBe(0);
    expect(branch.reports, branch.branch).toHaveLength(1);
  }
}, 360_000);

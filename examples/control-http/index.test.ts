import { expect, test } from "vite-plus/test";
import { runFalsimForkSuite } from "falsim/vitest";
import workload from "./index.ts";

test("service nodes can heal their own partition in isolated copies", async () => {
  const report = await runFalsimForkSuite(workload, { verifyReplay: "every" });
  expect(report.verdict, JSON.stringify(report)).toBe("passed");
  expect(report.reports).toEqual([{ isolated: ["n2", "n3"] }]);
}, 60_000);

import { expect, test } from "vite-plus/test";
import { runFalsimForkSuite } from "falsim/vitest";
import workload from "./index.ts";

test("in-guest disk stalls, I/O errors, crash recovery, and cross-VM cat/files", async () => {
  const report = await runFalsimForkSuite(workload, { verifyReplay: "every" });
  expect(report.verdict, JSON.stringify(report, null, 2)).toBe("passed");
  expect(report.reports).toEqual([
    { scenarios: ["disk-stall", "disk-io-error", "crash-recovery"] },
  ]);
}, 90_000);

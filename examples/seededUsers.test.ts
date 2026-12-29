/**
 * Snapshot-after-seeding Vitest example:
 *
 * `ready()` boots the `api` + `runner` VMs ONCE and registers 5 users with
 * initial balances and roles, then snapshots the whole cluster. Every test
 * below (sequential restore, parallel `test.concurrent` forks, AND `fast-check`
 * property tests) starts instantly from that warm seeded snapshot with complete
 * isolation and zero repeated registration overhead.
 *
 * Run with:
 *   pnpm exec vp test run examples/seededUsers.test.ts
 */

import fc from "fast-check";
import { describe, expect } from "vite-plus/test";
import type { NodeHandle } from "falsim";
import { createFalsimTest } from "falsim/vitest";
import compose, { type ServiceName } from "./seeded_users/compose.yaml";

const SEEDED_USERS = [
  { id: "alice", role: "admin", balance: 500 },
  { id: "bob", role: "member", balance: 400 },
  { id: "carol", role: "member", balance: 300 },
  { id: "dave", role: "member", balance: 200 },
  { id: "eve", role: "viewer", balance: 100 },
] as const;

const INITIAL_TOTAL = SEEDED_USERS.reduce((sum, u) => sum + u.balance, 0);

async function apiCall<T = Record<string, unknown>>(
  runner: NodeHandle<ServiceName>,
  method: string,
  path: string,
  body?: unknown,
): Promise<{ status: number; data: T }> {
  await runner.release("cmd", { op: "request", method, path, body });
  const sig = await runner.waitSignal("res", { timeout: "10s" });
  expect(sig).not.toBeNull();
  // Re-park at the command barrier so the next call (or snapshot) is immediately ready.
  await runner.waitBarrier("cmd", { timeout: "10s" });
  return sig!.json<{ status: number; data: T }>();
}

// Expensive setup runs ONCE per file, then snapshots.
const test = createFalsimTest({
  compose,
  async ready({ nodes }) {
    await nodes.api.waitSignal("api_ready", { timeout: "20s" });
    await nodes.runner.waitSignal("runner_ready", { timeout: "20s" });
    await nodes.runner.waitBarrier("cmd", { timeout: "10s" });
    for (const user of SEEDED_USERS) {
      const res = await apiCall(nodes.runner, "POST", "/users", user);
      expect(res.status).toBe(201);
    }
  },
});

describe("snapshot-after-user-registration tests", () => {
  test("mutates alice and deletes bob without affecting sibling tests", async ({ nodes }) => {
    const patch = await apiCall<{ role: string }>(nodes.runner, "PATCH", "/users/alice", {
      role: "superadmin",
    });
    expect(patch.status).toBe(200);
    expect(patch.data.role).toBe("superadmin");

    const del = await apiCall<{ deleted: boolean }>(nodes.runner, "DELETE", "/users/bob");
    expect(del.status).toBe(200);
    expect(del.data.deleted).toBe(true);

    const missing = await apiCall(nodes.runner, "GET", "/users/bob");
    expect(missing.status).toBe(404);
  });

  test("starts from a clean seeded snapshot (bob still exists, alice is still admin)", async ({
    nodes,
  }) => {
    const list = await apiCall<{ users: Array<{ id: string; role: string; balance: number }> }>(
      nodes.runner,
      "GET",
      "/users",
    );
    expect(list.status).toBe(200);
    expect(list.data.users.map((u) => u.id)).toEqual(["alice", "bob", "carol", "dave", "eve"]);
    expect(list.data.users.find((u) => u.id === "alice")?.role).toBe("admin");
  });

  // Runs in parallel by automatically CoW-forking independent VM clusters from the warm snapshot.
  test.concurrent("parallel fork A: transfers from alice to eve", async ({ nodes }) => {
    const res = await apiCall(nodes.runner, "POST", "/transfer", {
      from: "alice",
      to: "eve",
      amount: 150,
    });
    expect(res.status).toBe(200);
    const eve = await apiCall<{ balance: number }>(nodes.runner, "GET", "/users/eve");
    expect(eve.data.balance).toBe(250);
  });

  test.concurrent("parallel fork B: deletes eve independently of fork A", async ({ nodes }) => {
    const del = await apiCall<{ deleted: boolean }>(nodes.runner, "DELETE", "/users/eve");
    expect(del.status).toBe(200);
    const check = await apiCall(nodes.runner, "GET", "/users/eve");
    expect(check.status).toBe(404);
  });

  // Snapshot-backed property test: every trial restores the warm seeded snapshot in ms.
  test.prop(
    "arbitrary transfer sequences conserve total balance across all seeded users",
    {
      transfers: fc.array(
        fc.record({
          from: fc.constantFrom("alice", "bob", "carol", "dave", "eve"),
          to: fc.constantFrom("alice", "bob", "carol", "dave", "eve"),
          amount: fc.integer({ min: 1, max: 250 }),
        }),
        { minLength: 1, maxLength: 6 },
      ),
    },
    async ({ transfers }, { nodes }) => {
      for (const tx of transfers) {
        const res = await apiCall(nodes.runner, "POST", "/transfer", tx);
        expect([200, 400]).toContain(res.status);
      }
      const list = await apiCall<{ users: Array<{ balance: number }> }>(
        nodes.runner,
        "GET",
        "/users",
      );
      const total = list.data.users.reduce((sum, u) => sum + u.balance, 0);
      expect(total).toBe(INITIAL_TOTAL);
      for (const u of list.data.users) {
        expect(u.balance).toBeGreaterThanOrEqual(0);
      }
    },
    { numRuns: 8, seed: 1337 },
  );
});

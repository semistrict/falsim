/**
 * Shared FoundationDB 8.0.1 cluster construction, guest file bundling, and
 * replay verification helpers for `examples/foundationdb/index.ts`.
 */

import assert from "node:assert/strict";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Cluster, type Duration } from "falsim";

const GUEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(GUEST_DIR, "..", "..");
const PY_SDK_DIR = path.join(REPO_ROOT, "sdk", "python", "falsim");

export interface FdbNodeSpec {
  name: string;
  ip: string;
  zone: string;
  cls: string;
  extraArgs?: readonly string[];
}

export const FDB_3_UNSET: readonly FdbNodeSpec[] = [1, 2, 3].map((i) => ({
  name: `fdb${i}`,
  ip: `10.0.0.${i}`,
  zone: `az-${i}`,
  cls: "unset",
}));

export const FDB_5_ROLES: readonly FdbNodeSpec[] = [
  { name: "fdb1", ip: "10.0.0.1", zone: "az-1", cls: "stateless" },
  { name: "fdb2", ip: "10.0.0.2", zone: "az-2", cls: "log" },
  { name: "fdb3", ip: "10.0.0.3", zone: "az-3", cls: "log" },
  { name: "fdb4", ip: "10.0.0.4", zone: "az-4", cls: "storage" },
  { name: "fdb5", ip: "10.0.0.5", zone: "az-5", cls: "storage" },
];

export async function maybeReplay(sim: Cluster<string>, verifyReplay: boolean) {
  if (!verifyReplay) return null;
  const rep = await sim.replay({ machine: "none" });
  assert.equal(rep.identical, true);
  return {
    identical: true,
    total_events: rep.total_events,
    net_events: rep.net_events,
  };
}

export function createFdbCluster(opts: {
  name: string;
  clientScript: string;
  nodes: readonly FdbNodeSpec[];
  maxVirtual?: Duration;
  sharedArgs?: readonly string[];
}): Cluster<string> {
  const sim = new Cluster({
    name: opts.name,
    latencyMs: 1,
    memMib: 512,
    stopWhen: "driver",
    maxVirtual: opts.maxVirtual ?? "60s",
    sliceUs: 500,
    keyframes: false,
  });
  for (const n of opts.nodes) {
    sim.addNode(
      n.name,
      [
        "/bin/sh",
        "/build/run_fdb.sh",
        n.ip,
        n.zone,
        n.name,
        n.cls,
        ...(opts.sharedArgs ?? []),
        ...(n.extraArgs ?? []),
      ],
      {
        ip: n.ip,
        role: "service",
        zone: n.zone,
        build: GUEST_DIR,
        mounts: [
          {
            source: path.join(GUEST_DIR, "run_fdb.sh"),
            target: "/build/run_fdb.sh",
            readOnly: true,
          },
        ],
      },
    );
  }
  sim.addNode("client", ["python3", "-u", `/build/${opts.clientScript}`], {
    ip: "10.0.0.10",
    role: "driver",
    memMib: 256,
    build: GUEST_DIR,
    mounts: [
      {
        source: path.join(GUEST_DIR, opts.clientScript),
        target: `/build/${opts.clientScript}`,
        readOnly: true,
      },
      { source: PY_SDK_DIR, target: "/build/falsim", readOnly: true },
    ],
  });
  return sim;
}

/**
 * Quorum: a replicated Raft-like key-value store with planted bugs (`none`,
 * `lease`, `stale-vote`, `truncate`, `delta-snapshot`) under guided exploration.
 *
 * Requires `nix` on PATH to build `.#quorum` or `.#quorum-plain`.
 *
 * Run with:
 *   npx falsim explore examples/quorum/index.ts --bug lease --mode guided --time-budget-s 300
 *   npx falsim run examples/quorum/index.ts --bug lease --write-spec /tmp/quorum.json
 */

import { execFileSync } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { defineNemesis, defineNode, defineSymbols, defineWorkload, resolveBackend } from "falsim";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const BUGS = new Set(["none", "lease", "stale-vote", "truncate", "delta-snapshot"]);
const REPLICAS = ["10.0.0.1", "10.0.0.2", "10.0.0.3"] as const;
const OPS = 600;

// Exact 1-to-1 ID order matching `examples/quorum/src/symbols.rs`.
const QUORUM_SYMBOLS = defineSymbols({
  finalRead: "final-read",
  workloadOutOfTime: "workload-out-of-time",
  clientThink: "client-think",
  clientRetry: "client-retry",
  clientShortTimeout: "client-short-timeout",
  clientRedirectedToLeader: "client-redirected-to-leader",
  clientNoLeaderKnown: "client-no-leader-known",
  clientTimeout: "client-timeout",
  putAcknowledged: "put-acknowledged",
  putGaveUp: "put-gave-up",
  getAnswered: "get-answered",
  getGaveUp: "get-gave-up",
  isolationEnded: "isolation-ended",
  isolateFromPeers: "isolate-from-peers",
  isolatedFromPeers: "isolated-from-peers",
  leaderIsolatedFromPeers: "leader-isolated-from-peers",
  skipHeartbeat: "skip-heartbeat",
  heartbeatSkipped: "heartbeat-skipped",
  electionStarted: "election-started",
  steppedDown: "stepped-down",
  becameLeader: "became-leader",
  leaderElectedFromASnapshot: "leader-elected-from-a-snapshot",
  followerLag: "follower-lag",
  appendOneEntry: "append-one-entry",
  duplicateAppend: "duplicate-append",
  appendDuplicated: "append-duplicated",
  followerNeedsASnapshot: "follower-needs-a-snapshot",
  voteIgnoredLeaderAlive: "vote-ignored-leader-alive",
  voteGranted: "vote-granted",
  voteDeniedLogBehind: "vote-denied-log-behind",
  voteDeniedAlreadyVoted: "vote-denied-already-voted",
  slowVotePersist: "slow-vote-persist",
  voteReplyDelayed: "vote-reply-delayed",
  staleVoteReply: "stale-vote-reply",
  appendFromOldTerm: "append-from-old-term",
  appendFromAnotherLeaderInMyTerm: "append-from-another-leader-in-my-term",
  leaderChangedWithinTerm: "leader-changed-within-term",
  appendMismatch: "append-mismatch",
  logShortened: "log-shortened",
  logConflictTruncated: "log-conflict-truncated",
  snapshotInstalled: "snapshot-installed",
  snapshotKeptTheLogAfterIt: "snapshot-kept-the-log-after-it",
  followerBehind: "follower-behind",
  followerLostAcknowledgedEntries: "follower-lost-acknowledged-entries",
  commitAdvanced: "commit-advanced",
  duplicatePutSkipped: "duplicate-put-skipped",
  logCompacted: "log-compacted",
  compactedPastAFollower: "compacted-past-a-follower",
  readWaitsForLease: "read-waits-for-lease",
  leaseRead: "lease-read",
  readServedOutOfTouch: "read-served-out-of-touch",
  clientRedirected: "client-redirected",
  putAlreadyApplied: "put-already-applied",
} as const);

const QUORUM_PROBES = QUORUM_SYMBOLS.names.filter(
  (name) =>
    ![
      "client-think",
      "client-short-timeout",
      "isolate-from-peers",
      "skip-heartbeat",
      "append-one-entry",
      "duplicate-append",
      "slow-vote-persist",
    ].includes(name),
);

function buildQuorumPackage(build: string): string {
  const attr = build === "plain" ? "quorum-plain" : "quorum";
  const out = execFileSync("nix", ["build", "--no-link", "--print-out-paths", `.#${attr}`], {
    cwd: REPO_ROOT,
    encoding: "utf8",
  });
  return out.trim().split(/\r?\n/).at(-1)!;
}

export default defineWorkload((args) => {
  const bug = typeof args.flags.bug === "string" ? args.flags.bug : "lease";
  if (!BUGS.has(bug)) {
    throw new Error(
      `unknown --bug ${JSON.stringify(bug)} (expected: ${Array.from(BUGS).join(", ")})`,
    );
  }
  const build = typeof args.flags.build === "string" ? args.flags.build : "sancov";
  if (build !== "sancov" && build !== "plain") {
    throw new Error(`unknown --build ${JSON.stringify(build)} (expected: sancov or plain)`);
  }

  const pkg = buildQuorumPackage(build);
  const binary = path.join(pkg, "bin", "quorum");
  // Keep the Nix loader and libraries in the image. Hotbed needs the full
  // package because the remote worker cannot mount a local executable.
  const remote = resolveBackend() === "hotbed";
  const program = remote ? "quorum" : "/build/quorum";
  const runtime = remote
    ? { packages: [pkg] }
    : {
        packages: execFileSync("nix-store", ["--query", "--references", pkg], { encoding: "utf8" })
          .split(/\r?\n/)
          .filter((ref) => ref && ref !== pkg),
        mounts: [{ source: binary, target: program, readOnly: true }],
      };
  const peers = REPLICAS.join(",");

  return {
    name: "quorum",
    symbols: QUORUM_SYMBOLS,
    network: { subnet: "10.0.0.0/24", latency: "500us", jitter: "300us" },
    memMib: 128,
    stopWhen: "driver",
    maxVirtual: "30s",
    nemesis: defineNemesis({
      tickMs: 50,
      partitionProbPpm: 30_000,
      healProbPpm: 450_000,
      pauseProbPpm: 20_000,
      crashProbPpm: 0,
      restartProbPpm: 0,
      maxCrashed: 1,
      protectNodes: ["client"],
    }),
    nodes: {
      s1: defineNode({
        ip: REPLICAS[0],
        role: "service",
        ...runtime,
        command: [program, "server", "--id", "0", "--bug", bug, "--peers", peers],
      }),
      s2: defineNode({
        ip: REPLICAS[1],
        role: "service",
        ...runtime,
        command: [program, "server", "--id", "1", "--bug", bug, "--peers", peers],
      }),
      s3: defineNode({
        ip: REPLICAS[2],
        role: "service",
        ...runtime,
        command: [program, "server", "--id", "2", "--bug", bug, "--peers", peers],
      }),
      client: defineNode({
        ip: "10.0.0.10",
        role: "driver",
        ...runtime,
        command: [program, "client", "--ops", String(OPS), "--peers", peers],
      }),
    },
    explore: {
      mode: "guided",
      branches: 100_000,
      timeBudget: "300s",
      warm: "5ms",
      seed: 1,
      nemesis: true,
      buggify: true,
      knownProbes: QUORUM_PROBES,
    },
  };
});

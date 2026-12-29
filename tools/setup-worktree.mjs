#!/usr/bin/env node
/**
 * Worktree bootstrap script for Falsim (invoked by t3.json on worktree create).
 *
 * - Exclusively acquires `.t3/setup-running` (PID) before touching terminal
 *   markers, and replaces it with `.t3/setup-done` or `.t3/setup-failed` on
 *   exit or signal cancellation so concurrent runs never clobber each other.
 * - Supports both the current `ui/` standalone pnpm lockfile layout and a
 *   root pnpm workspace layout (`pnpm-workspace.yaml` + root `pnpm-lock.yaml`).
 * - Warns when the pnpm store resides on a different filesystem than the
 *   worktree (which forces full copies instead of CoW clones/hardlinks).
 * - Safely symlinks `.env` files from `T3CODE_PROJECT_ROOT` without ever
 *   overwriting real files.
 */

import * as NodeChildProcess from "node:child_process";
import * as NodeFS from "node:fs";
import * as NodePath from "node:path";
import { fileURLToPath } from "node:url";

const ENV_FILES = [".env", NodePath.join("ui", ".env")];

/**
 * Detects whether this worktree uses a root pnpm workspace or the `ui/`
 * standalone package layout. Returns `{ installDir, modulesDir }` or `null`
 * if no pnpm lockfile is present.
 */
export function detectPnpmLayout(worktree) {
  const hasRootWorkspace =
    NodeFS.existsSync(NodePath.join(worktree, "pnpm-workspace.yaml")) &&
    NodeFS.existsSync(NodePath.join(worktree, "pnpm-lock.yaml"));
  if (hasRootWorkspace) {
    return {
      installDir: worktree,
      modulesDir: NodePath.join(worktree, "node_modules"),
    };
  }
  const uiDir = NodePath.join(worktree, "ui");
  if (NodeFS.existsSync(NodePath.join(uiDir, "pnpm-lock.yaml"))) {
    return {
      installDir: uiDir,
      modulesDir: NodePath.join(uiDir, "node_modules"),
    };
  }
  return null;
}

/**
 * Extracts `storeDir` from pnpm's `.modules.yaml` (handles YAML key-value
 * lines as well as JSON-formatted manifests).
 */
export function parseStoreDirFromModulesYaml(text) {
  const trimmed = text.trim();
  if (!trimmed) return null;
  if (trimmed.startsWith("{")) {
    try {
      const parsed = JSON.parse(trimmed);
      return typeof parsed?.storeDir === "string" ? parsed.storeDir : null;
    } catch {
      return null;
    }
  }
  for (const line of text.split(/\r?\n/)) {
    const match = /^\s*storeDir:\s*(.+?)\s*$/.exec(line);
    if (!match) continue;
    let raw = match[1].trim();
    const isQuoted =
      (raw.startsWith("'") && raw.endsWith("'")) || (raw.startsWith('"') && raw.endsWith('"'));
    if (isQuoted) {
      raw = raw.slice(1, -1);
    }
    return raw || null;
  }
  return null;
}

/**
 * Symlinks regular env files from `projectRoot` into `worktree`.
 * Replaces existing symlinks, never overwrites regular files, and skips
 * non-regular source paths.
 */
export function linkEnvFiles(projectRoot, worktree, envFiles = ENV_FILES, stderr = process.stderr) {
  const linked = [];
  for (const file of envFiles) {
    const source = NodePath.join(projectRoot, file);
    const sourceStat = NodeFS.lstatSync(source, { throwIfNoEntry: false });
    if (!sourceStat) continue;
    if (!sourceStat.isFile()) {
      stderr.write(`Skipping ${file}: ${source} is not a regular file.\n`);
      continue;
    }
    const target = NodePath.join(worktree, file);
    const existing = NodeFS.lstatSync(target, { throwIfNoEntry: false });
    if (existing && !existing.isSymbolicLink()) continue;
    if (existing) NodeFS.rmSync(target);
    NodeFS.mkdirSync(NodePath.dirname(target), { recursive: true });
    NodeFS.symlinkSync(source, target);
    linked.push(file);
  }
  return linked;
}

/**
 * Warns when pnpm's content-addressable store is on a different device than
 * `modulesDir`.
 */
export function warnIfCrossFilesystemStore(modulesDir, worktree, stderr = process.stderr) {
  const manifestPath = NodePath.join(modulesDir, ".modules.yaml");
  if (!NodeFS.existsSync(manifestPath)) return false;
  const storeDir = parseStoreDirFromModulesYaml(NodeFS.readFileSync(manifestPath, "utf8"));
  if (!storeDir || !NodeFS.existsSync(storeDir)) return false;
  const storeStat = NodeFS.statSync(storeDir);
  const modStat = NodeFS.statSync(modulesDir);
  if (storeStat.dev === modStat.dev) return false;
  stderr.write(
    [
      "",
      "WARNING: the pnpm store is on a different filesystem than this worktree.",
      `  store:    ${storeDir}`,
      `  worktree: ${worktree}`,
      "pnpm cannot hardlink or clone across filesystems, so it copied every package into node_modules.",
      "Fix: put the store on the worktree's filesystem, for example:",
      `  pnpm config set store-dir ${JSON.stringify(NodePath.join(NodePath.dirname(worktree), ".pnpm-store"))} --global`,
      "",
      "",
    ].join("\n"),
  );
  return true;
}

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code === "EPERM";
  }
}

/**
 * Atomically publishes `pid` to `runningMarker` by staging the complete file
 * first and linking it into place (`linkSync` fails with `EEXIST` without ever
 * exposing an empty file). Stale-PID recovery is serialized with an exclusive
 * directory lock (`mkdirSync`) so two cleaners cannot unlink a new owner's
 * marker. Ambiguous/unreadable markers fail closed.
 */
export function acquireRunningMarker(runningMarker, pid = process.pid) {
  const dir = NodePath.dirname(runningMarker);
  NodeFS.mkdirSync(dir, { recursive: true });
  const stagePath = NodePath.join(
    dir,
    `.setup-running.${pid}.${Date.now()}.${Math.random().toString(16).slice(2)}.tmp`,
  );
  NodeFS.writeFileSync(stagePath, `${pid}\n`);

  const tryLink = () => {
    try {
      NodeFS.linkSync(stagePath, runningMarker);
      return true;
    } catch (err) {
      if (err?.code === "EEXIST") return false;
      throw err;
    }
  };

  try {
    if (tryLink()) {
      return { acquired: true, ownerPid: pid };
    }

    let raw = "";
    try {
      raw = NodeFS.readFileSync(runningMarker, "utf8").trim();
    } catch {
      return { acquired: false, ownerPid: null };
    }
    const existingPid = /^\d+$/.test(raw) ? Number.parseInt(raw, 10) : Number.NaN;
    if (!Number.isInteger(existingPid) || existingPid <= 0 || isPidAlive(existingPid)) {
      return {
        acquired: false,
        ownerPid: Number.isInteger(existingPid) && existingPid > 0 ? existingPid : null,
      };
    }

    // Serialize stale recovery so a second cleaner cannot unlink a newly acquired marker.
    const recoveryLockDir = `${runningMarker}.recovering`;
    try {
      NodeFS.mkdirSync(recoveryLockDir);
    } catch (err) {
      if (err?.code === "EEXIST") return { acquired: false, ownerPid: null };
      throw err;
    }
    try {
      let currentRaw = "";
      try {
        currentRaw = NodeFS.readFileSync(runningMarker, "utf8").trim();
      } catch {
        // Marker vanished; try acquiring cleanly.
        return tryLink() ? { acquired: true, ownerPid: pid } : { acquired: false, ownerPid: null };
      }
      const currentPid = /^\d+$/.test(currentRaw) ? Number.parseInt(currentRaw, 10) : Number.NaN;
      if (!Number.isInteger(currentPid) || currentPid <= 0 || isPidAlive(currentPid)) {
        return {
          acquired: false,
          ownerPid: Number.isInteger(currentPid) && currentPid > 0 ? currentPid : null,
        };
      }
      NodeFS.rmSync(runningMarker, { force: true });
      return tryLink() ? { acquired: true, ownerPid: pid } : { acquired: false, ownerPid: null };
    } finally {
      NodeFS.rmSync(recoveryLockDir, { recursive: true, force: true });
    }
  } finally {
    NodeFS.rmSync(stagePath, { force: true });
  }
}

async function runSetup(argv = process.argv.slice(2)) {
  const skipInstall = argv.includes("--skip-install");
  const scriptDir = NodePath.dirname(fileURLToPath(import.meta.url));
  const worktree = process.env.FALSIM_WORKTREE_DIR || NodePath.dirname(scriptDir);

  const markerDir = NodePath.join(worktree, ".t3");
  const runningMarker = NodePath.join(markerDir, "setup-running");
  const doneMarker = NodePath.join(markerDir, "setup-done");
  const failedMarker = NodePath.join(markerDir, "setup-failed");

  const lock = acquireRunningMarker(runningMarker, process.pid);
  if (!lock.acquired) {
    process.stderr.write(
      `Another setup-worktree process (PID ${lock.ownerPid ?? "unknown"}) is already running for ${worktree}.\n`,
    );
    process.exit(1);
  }

  let ownsMarker = true;
  NodeFS.rmSync(doneMarker, { force: true });
  NodeFS.rmSync(failedMarker, { force: true });

  let failureDetail = "";
  process.on("uncaughtExceptionMonitor", (error) => {
    failureDetail = error?.stack ?? String(error);
  });
  process.on("exit", (code) => {
    if (!ownsMarker) return;
    ownsMarker = false;
    let stillOwned = false;
    try {
      const recorded = Number.parseInt(NodeFS.readFileSync(runningMarker, "utf8").trim(), 10);
      stillOwned = recorded === process.pid;
    } catch {
      stillOwned = false;
    }
    if (!stillOwned) return;
    if (code === 0) {
      NodeFS.writeFileSync(doneMarker, "");
    } else {
      NodeFS.writeFileSync(failedMarker, `Setup exited with code ${code}.\n${failureDetail}\n`);
    }
    NodeFS.rmSync(runningMarker, { force: true });
  });

  let cancelSignal;
  let activeInstall;
  for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"]) {
    process.on(signal, () => {
      cancelSignal = signal;
      if (activeInstall) activeInstall.kill(signal);
      else process.exit(1);
    });
  }

  const projectRoot = process.env.T3CODE_PROJECT_ROOT;
  if (!projectRoot) {
    throw new Error("T3CODE_PROJECT_ROOT is not set. Run this through the t3.json setup action.");
  }

  const layout = detectPnpmLayout(worktree);
  if (layout && !skipInstall) {
    const install = NodeChildProcess.spawn(
      "pnpm",
      ["install", "--frozen-lockfile", "--config.confirmModulesPurge=false"],
      {
        cwd: layout.installDir,
        shell: process.platform === "win32",
        stdio: ["ignore", "pipe", "pipe"],
      },
    );
    activeInstall = install;
    let installOutput = "";
    for (const [source, target] of [
      [install.stdout, process.stdout],
      [install.stderr, process.stderr],
    ]) {
      source.setEncoding("utf8");
      source.on("data", (chunk) => {
        target.write(chunk);
        installOutput = (installOutput + chunk).slice(-8_000);
      });
    }
    const installStatus = await new Promise((resolve) => {
      install.on("error", (err) => {
        failureDetail = err?.stack ?? String(err);
        resolve(1);
      });
      install.on("close", resolve);
    });
    activeInstall = undefined;
    if (installStatus !== 0 || cancelSignal) {
      if (!failureDetail) {
        failureDetail = cancelSignal
          ? `Cancelled by ${cancelSignal}.`
          : installOutput.trimEnd().split("\n").slice(-30).join("\n");
      }
      process.exit(installStatus || 1);
    }
    warnIfCrossFilesystemStore(layout.modulesDir, worktree);
  }

  linkEnvFiles(projectRoot, worktree);
}

const isMain =
  process.argv[1] && NodePath.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  await runSetup();
}

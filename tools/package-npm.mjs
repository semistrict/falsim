#!/usr/bin/env node

// Stage the built Web UI, presets, and gRPC proto into npm/falsim/ui/ so
// `npm pack` / `npm publish` in npm/falsim/ ships the full CLI + Web UI package.
//
// Usage:
//   tools/package-npm.mjs [--skip-ui-build] [--allow-empty-checksums] [--no-dry-run]

import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const REQUIRED_ARCHIVES = [
  "falsim-aarch64-darwin.tar.gz",
  "falsim-aarch64-linux.tar.gz",
  "falsim-x86_64-linux.tar.gz",
];

function run(cmd, args, cwd) {
  const res = spawnSync(cmd, args, { cwd, stdio: "inherit" });
  if (res.error) {
    throw new Error(`failed to run ${cmd}: ${res.error.message}`);
  }
  if (res.status !== 0) {
    throw new Error(`${cmd} ${args.join(" ")} exited with status ${res.status}`);
  }
}

function main() {
  let skipUiBuild = false;
  let allowEmptyChecksums = false;
  let dryRun = true;

  for (const arg of process.argv.slice(2)) {
    if (arg === "--skip-ui-build") {
      skipUiBuild = true;
    } else if (arg === "--allow-empty-checksums") {
      allowEmptyChecksums = true;
    } else if (arg === "--no-dry-run") {
      dryRun = false;
    } else {
      console.error(
        "usage: tools/package-npm.mjs [--skip-ui-build] [--allow-empty-checksums] [--no-dry-run]",
      );
      process.exit(2);
    }
  }

  const scriptDir = path.dirname(fileURLToPath(import.meta.url));
  const repoRoot = path.resolve(scriptDir, "..");
  const version = fs.readFileSync(path.join(repoRoot, "VERSION"), "utf8").trim();
  const npmDir = path.join(repoRoot, "npm", "falsim");
  const uiDir = path.join(repoRoot, "ui");

  const pkg = JSON.parse(fs.readFileSync(path.join(npmDir, "package.json"), "utf8"));
  if (pkg.version !== version) {
    throw new Error(`npm/falsim/package.json version (${pkg.version}) != VERSION (${version})`);
  }

  const checksums = JSON.parse(fs.readFileSync(path.join(npmDir, "checksums.json"), "utf8"));
  for (const key of REQUIRED_ARCHIVES) {
    const val = checksums[key] || "";
    if (!allowEmptyChecksums && !/^[0-9a-f]{64}$/.test(val)) {
      throw new Error(`missing valid SHA-256 checksum for ${key} in npm/falsim/checksums.json`);
    }
  }

  if (!skipUiBuild) {
    run("pnpm", ["install", "--frozen-lockfile"], uiDir);
    run("pnpm", ["build"], uiDir);
  }

  const uiDist = path.join(uiDir, "dist");
  const serverEntry = path.join(uiDist, "server", "server.js");
  const clientDir = path.join(uiDist, "client");
  if (!fs.existsSync(serverEntry) || !fs.existsSync(clientDir)) {
    throw new Error("ui/dist is missing; run without --skip-ui-build or build ui/ first");
  }

  const stageUi = path.join(npmDir, "ui");
  fs.rmSync(stageUi, { recursive: true, force: true });
  fs.mkdirSync(path.join(stageUi, "proto", "falsim", "cluster", "v1"), { recursive: true });
  fs.cpSync(uiDist, path.join(stageUi, "dist"), { recursive: true });
  fs.cpSync(path.join(uiDir, "presets"), path.join(stageUi, "presets"), { recursive: true });
  fs.copyFileSync(
    path.join(repoRoot, "proto", "falsim", "cluster", "v1", "cluster.proto"),
    path.join(stageUi, "proto", "falsim", "cluster", "v1", "cluster.proto"),
  );

  // Stage compiled TypeScript SDK (`falsim` + `falsim/guest`) when built.
  const hostDistIndex = path.join(repoRoot, "sdk", "ts", "sdk", "dist", "index.js");
  if (!skipUiBuild || fs.existsSync(hostDistIndex)) {
    if (!fs.existsSync(hostDistIndex)) {
      run("pnpm", ["run", "build:sdk"], repoRoot);
    } else {
      run(process.execPath, [path.join(repoRoot, "tools", "stage-ts-sdk.mjs")], repoRoot);
    }
  }

  console.log(`Staged Web UI and SDK assets into ${npmDir}`);
  if (dryRun) {
    run("npm", ["pack", "--dry-run"], npmDir);
  }
}

try {
  main();
} catch (err) {
  console.error(`package-npm: ${err.message}`);
  process.exit(1);
}

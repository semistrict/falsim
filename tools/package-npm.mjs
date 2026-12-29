#!/usr/bin/env node

// Stage the built Web UI, presets, and gRPC proto into npm/falsim/ui/ so
// `npm pack` / `npm publish` in npm/falsim/ ships the full CLI + Web UI package.
//
// Usage:
//   tools/package-npm.mjs [--skip-ui-build] [--allow-empty-checksums] [--binary-release-tag <tag>] [--no-dry-run]

import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const REQUIRED_ARCHIVES = [
  "falsim-aarch64-darwin.tar.gz",
  "falsim-aarch64-linux.tar.gz",
  "falsim-x86_64-linux.tar.gz",
];

const TS_PACKAGE_MANIFESTS = [
  "npm/falsim/package.json",
  "ui/package.json",
  "sdk/ts/guest/package.json",
  "sdk/ts/sdk/package.json",
];

const RELEASE_TAG_RE = /^v[0-9][A-Za-z0-9._+-]*$/;
const SEMVER_RE =
  /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;

function parseSemver(raw) {
  const m = SEMVER_RE.exec(raw.trim());
  if (!m) {
    return null;
  }
  return {
    major: Number(m[1]),
    minor: Number(m[2]),
    patch: Number(m[3]),
    prerelease: m[4] ? m[4].split(".") : [],
  };
}

export function compareSemver(aRaw, bRaw) {
  const a = parseSemver(aRaw);
  const b = parseSemver(bRaw);
  if (!a || !b) {
    throw new Error(
      `invalid semver comparison: ${JSON.stringify(aRaw)} vs ${JSON.stringify(bRaw)}`,
    );
  }
  for (const field of ["major", "minor", "patch"]) {
    if (a[field] !== b[field]) {
      return a[field] < b[field] ? -1 : 1;
    }
  }
  if (a.prerelease.length === 0 && b.prerelease.length === 0) {
    return 0;
  }
  if (a.prerelease.length === 0) {
    return 1;
  }
  if (b.prerelease.length === 0) {
    return -1;
  }
  const len = Math.max(a.prerelease.length, b.prerelease.length);
  for (let i = 0; i < len; i += 1) {
    const ai = a.prerelease[i];
    const bi = b.prerelease[i];
    if (ai === undefined) return -1;
    if (bi === undefined) return 1;
    const aNum = /^\d+$/.test(ai);
    const bNum = /^\d+$/.test(bi);
    if (aNum && bNum) {
      const diff = Number(ai) - Number(bi);
      if (diff !== 0) return diff < 0 ? -1 : 1;
    } else if (aNum !== bNum) {
      return aNum ? -1 : 1;
    } else if (ai !== bi) {
      return ai < bi ? -1 : 1;
    }
  }
  return 0;
}

function validateReleaseTagFormat(tag, label) {
  if (typeof tag !== "string" || !RELEASE_TAG_RE.test(tag) || tag.includes("..")) {
    throw new Error(`invalid ${label}: ${JSON.stringify(tag)}`);
  }
}

export function validateNpmPackageMetadata(
  repoRoot,
  { allowEmptyChecksums = false, binaryReleaseTag = "" } = {},
) {
  const nativeVersion = fs.readFileSync(path.join(repoRoot, "VERSION"), "utf8").trim();
  const npmDir = path.join(repoRoot, "npm", "falsim");
  const pkg = JSON.parse(fs.readFileSync(path.join(npmDir, "package.json"), "utf8"));
  const npmVersion = typeof pkg.version === "string" ? pkg.version.trim() : "";

  if (!npmVersion) {
    throw new Error("npm/falsim/package.json version must not be empty");
  }
  if (compareSemver(npmVersion, nativeVersion) < 0) {
    throw new Error(
      `npm/falsim/package.json version (${npmVersion}) is older than VERSION (${nativeVersion})`,
    );
  }

  for (const rel of TS_PACKAGE_MANIFESTS) {
    const manifestPath = path.join(repoRoot, rel);
    const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
    if (manifest.version !== npmVersion) {
      throw new Error(
        `${rel} version (${manifest.version}) != npm/falsim/package.json (${npmVersion})`,
      );
    }
  }

  const checksums = JSON.parse(fs.readFileSync(path.join(npmDir, "checksums.json"), "utf8"));
  let rawReleaseTag = "";
  if (
    Object.prototype.hasOwnProperty.call(checksums, "releaseTag") &&
    checksums.releaseTag !== undefined &&
    checksums.releaseTag !== null
  ) {
    if (typeof checksums.releaseTag !== "string") {
      throw new Error(`invalid checksums.json releaseTag: ${JSON.stringify(checksums.releaseTag)}`);
    }
    rawReleaseTag = checksums.releaseTag.trim();
    validateReleaseTagFormat(rawReleaseTag, "checksums.json releaseTag");
  }

  const expectedTag = binaryReleaseTag.trim();
  if (expectedTag) {
    validateReleaseTagFormat(expectedTag, "--binary-release-tag");
  }

  if (!allowEmptyChecksums) {
    const targetBinaryTag = expectedTag || `v${nativeVersion}`;
    if (npmVersion !== nativeVersion) {
      if (!rawReleaseTag) {
        throw new Error(
          `npm/falsim/checksums.json must specify releaseTag (${targetBinaryTag}) when npm version (${npmVersion}) differs from VERSION (${nativeVersion})`,
        );
      }
      if (rawReleaseTag !== targetBinaryTag) {
        throw new Error(
          `npm/falsim/checksums.json releaseTag (${rawReleaseTag}) != expected binary release tag (${targetBinaryTag})`,
        );
      }
    } else if (expectedTag) {
      const effectiveTag = rawReleaseTag || `v${npmVersion}`;
      if (effectiveTag !== expectedTag) {
        throw new Error(
          `npm/falsim/checksums.json releaseTag (${effectiveTag}) != expected binary release tag (${expectedTag})`,
        );
      }
    } else if (rawReleaseTag && rawReleaseTag !== targetBinaryTag) {
      throw new Error(
        `npm/falsim/checksums.json releaseTag (${rawReleaseTag}) != expected binary release tag (${targetBinaryTag})`,
      );
    }

    for (const key of REQUIRED_ARCHIVES) {
      const val = checksums[key] || "";
      if (!/^[0-9a-f]{64}$/.test(val)) {
        throw new Error(`missing valid SHA-256 checksum for ${key} in npm/falsim/checksums.json`);
      }
    }
  }

  return {
    nativeVersion,
    npmVersion,
    releaseTag: rawReleaseTag || `v${npmVersion}`,
  };
}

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
  let binaryReleaseTag = "";

  const argv = process.argv.slice(2);
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--skip-ui-build") {
      skipUiBuild = true;
    } else if (arg === "--allow-empty-checksums") {
      allowEmptyChecksums = true;
    } else if (arg === "--no-dry-run") {
      dryRun = false;
    } else if (arg === "--binary-release-tag") {
      const next = argv[++i];
      if (!next) {
        console.error("--binary-release-tag requires a value");
        process.exit(2);
      }
      binaryReleaseTag = next;
    } else if (arg.startsWith("--binary-release-tag=")) {
      binaryReleaseTag = arg.slice("--binary-release-tag=".length);
    } else {
      console.error(
        "usage: tools/package-npm.mjs [--skip-ui-build] [--allow-empty-checksums] [--binary-release-tag <tag>] [--no-dry-run]",
      );
      process.exit(2);
    }
  }

  const scriptDir = path.dirname(fileURLToPath(import.meta.url));
  const repoRoot = path.resolve(scriptDir, "..");
  const npmDir = path.join(repoRoot, "npm", "falsim");
  const uiDir = path.join(repoRoot, "ui");

  const meta = validateNpmPackageMetadata(repoRoot, {
    allowEmptyChecksums,
    binaryReleaseTag,
  });

  if (!skipUiBuild) {
    run("pnpm", ["install", "--frozen-lockfile"], repoRoot);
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

  // Stage compiled TypeScript SDK (`falsim` + `falsim/guest`).
  const hostDistIndex = path.join(repoRoot, "sdk", "ts", "sdk", "dist", "index.js");
  if (!skipUiBuild) {
    run("pnpm", ["run", "build:sdk"], repoRoot);
  } else if (fs.existsSync(hostDistIndex)) {
    run(process.execPath, [path.join(repoRoot, "tools", "stage-ts-sdk.mjs")], repoRoot);
  }

  console.log(
    `Staged Web UI and SDK assets into ${npmDir} (npm ${meta.npmVersion}, binaries ${meta.releaseTag})`,
  );
  if (dryRun) {
    run("npm", ["pack", "--dry-run"], npmDir);
  }
}

const isEntrypoint =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isEntrypoint) {
  try {
    main();
  } catch (err) {
    console.error(`package-npm: ${err.message}`);
    process.exit(1);
  }
}

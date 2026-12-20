#!/usr/bin/env node
"use strict";

const crypto = require("node:crypto");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const pkg = require("../package.json");
const checksums = require("../checksums.json");

const PLATFORMS = {
  "darwin-arm64": {
    archive: "falsum-aarch64-darwin.tar.gz",
    kernel: "Image",
  },
  "linux-x64": {
    archive: "falsum-x86_64-linux.tar.gz",
    kernel: "vmlinux",
  },
  "linux-arm64": {
    archive: "falsum-aarch64-linux.tar.gz",
    kernel: "Image",
  },
};

function cacheBaseDir() {
  if (process.env.FALSUM_CACHE_DIR) {
    return process.env.FALSUM_CACHE_DIR;
  }
  if (process.env.XDG_CACHE_HOME) {
    return path.join(process.env.XDG_CACHE_HOME, "falsum");
  }
  if (process.platform === "darwin") {
    return path.join(os.homedir(), "Library", "Caches", "falsum");
  }
  return path.join(os.homedir(), ".cache", "falsum");
}

async function downloadAndExtract(url, expectedSha256, destDir) {
  const parentDir = path.dirname(destDir);
  fs.mkdirSync(parentDir, { recursive: true });
  const stageDir = fs.mkdtempSync(path.join(parentDir, ".falsum-stage-"));
  const archivePath = path.join(stageDir, "release.tar.gz");
  const extractDir = path.join(stageDir, "unpacked");
  fs.mkdirSync(extractDir);

  try {
    process.stderr.write(`falsum: downloading ${url} ...\n`);
    const res = await fetch(url, { redirect: "follow" });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status} ${res.statusText} fetching ${url}`);
    }
    const buf = Buffer.from(await res.arrayBuffer());
    const actualSha256 = crypto.createHash("sha256").update(buf).digest("hex");
    if (expectedSha256 && actualSha256 !== expectedSha256) {
      throw new Error(
        `SHA-256 mismatch for ${url}: expected ${expectedSha256}, got ${actualSha256}`
      );
    }
    fs.writeFileSync(archivePath, buf);

    const tarRes = spawnSync("tar", ["-xzf", archivePath, "-C", extractDir], {
      stdio: "inherit",
    });
    if (tarRes.error) {
      throw new Error(`failed to run tar: ${tarRes.error.message}`);
    }
    if (tarRes.status !== 0) {
      throw new Error(`tar exited with status ${tarRes.status}`);
    }

    const binPath = path.join(extractDir, "bin", "falsum");
    if (!fs.existsSync(binPath)) {
      throw new Error(`downloaded archive did not contain bin/falsum`);
    }
    fs.chmodSync(binPath, 0o755);

    try {
      fs.renameSync(extractDir, destDir);
    } catch (err) {
      // Another concurrent invocation may have won the race to populate destDir.
      if (!fs.existsSync(path.join(destDir, "bin", "falsum"))) {
        throw err;
      }
    }
  } finally {
    fs.rmSync(stageDir, { recursive: true, force: true });
  }
}

async function main() {
  const key = `${process.platform}-${process.arch}`;
  const target = PLATFORMS[key];

  if (!target) {
    console.error(
      `falsum: unsupported platform ${process.platform}/${process.arch}.\n` +
        `Supported platforms: macOS Apple Silicon (darwin/arm64), Linux x86_64 (linux/x64), Linux ARM64 (linux/arm64).\n` +
        `You can also build from source with: cargo install falsum`
    );
    process.exit(1);
  }

  const version = pkg.version;
  const installDir = path.join(cacheBaseDir(), "releases", `v${version}`, key);
  const binPath = path.join(installDir, "bin", "falsum");

  if (!fs.existsSync(binPath)) {
    const baseUrl =
      process.env.FALSUM_RELEASE_BASE_URL ||
      `https://github.com/semistrict/falsum/releases/download/v${version}`;
    const url = `${baseUrl.replace(/\/+$/, "")}/${target.archive}`;
    const expectedSha256 = checksums[target.archive] || "";
    if (!expectedSha256 && !process.env.FALSUM_RELEASE_BASE_URL) {
      console.error(
        `falsum: missing SHA-256 checksum for ${target.archive} in package metadata`
      );
      process.exit(1);
    }
    try {
      await downloadAndExtract(url, expectedSha256, installDir);
    } catch (err) {
      console.error(`falsum: failed to install prebuilt binary: ${err.message}`);
      process.exit(1);
    }
  }

  const env = { ...process.env };
  const shareDir = path.join(installDir, "share", "falsum");
  const bundledKernel = path.join(shareDir, target.kernel);
  const bundledInitrd = path.join(shareDir, "initrd");
  if (!env.FALSUM_KERNEL && fs.existsSync(bundledKernel)) {
    env.FALSUM_KERNEL = bundledKernel;
  }
  if (!env.FALSUM_INITRD && fs.existsSync(bundledInitrd)) {
    env.FALSUM_INITRD = bundledInitrd;
  }

  const res = spawnSync(binPath, process.argv.slice(2), {
    stdio: "inherit",
    env,
  });

  if (res.error) {
    console.error(`falsum: failed to execute ${binPath}: ${res.error.message}`);
    process.exit(1);
  }
  if (res.signal) {
    process.kill(process.pid, res.signal);
  }
  process.exit(res.status ?? 1);
}

main();

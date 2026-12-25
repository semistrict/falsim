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
    archive: "falsim-aarch64-darwin.tar.gz",
    kernel: "Image",
  },
  "linux-x64": {
    archive: "falsim-x86_64-linux.tar.gz",
    kernel: "vmlinux",
  },
  "linux-arm64": {
    archive: "falsim-aarch64-linux.tar.gz",
    kernel: "Image",
  },
};

function cacheBaseDir() {
  if (process.env.FALSIM_CACHE_DIR) {
    return process.env.FALSIM_CACHE_DIR;
  }
  if (process.env.XDG_CACHE_HOME) {
    return path.join(process.env.XDG_CACHE_HOME, "falsim");
  }
  if (process.platform === "darwin") {
    return path.join(os.homedir(), "Library", "Caches", "falsim");
  }
  return path.join(os.homedir(), ".cache", "falsim");
}

async function downloadAndExtract(url, expectedSha256, destDir) {
  const parentDir = path.dirname(destDir);
  fs.mkdirSync(parentDir, { recursive: true });
  const stageDir = fs.mkdtempSync(path.join(parentDir, ".falsim-stage-"));
  const archivePath = path.join(stageDir, "release.tar.gz");
  const extractDir = path.join(stageDir, "unpacked");
  fs.mkdirSync(extractDir);

  try {
    process.stderr.write(`falsim: downloading ${url} ...\n`);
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

    const binPath = path.join(extractDir, "bin", "falsim");
    if (!fs.existsSync(binPath)) {
      throw new Error(`downloaded archive did not contain bin/falsim`);
    }
    fs.chmodSync(binPath, 0o755);

    try {
      fs.renameSync(extractDir, destDir);
    } catch (err) {
      // Another concurrent invocation may have won the race to populate destDir.
      if (!fs.existsSync(path.join(destDir, "bin", "falsim"))) {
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
      `falsim: unsupported platform ${process.platform}/${process.arch}.\n` +
        `Supported platforms: macOS Apple Silicon (darwin/arm64), Linux x86_64 (linux/x64), Linux ARM64 (linux/arm64).\n` +
        `You can also build from source: https://github.com/semistrict/falsim#develop`
    );
    process.exit(1);
  }

  const version = pkg.version;
  const installDir = path.join(cacheBaseDir(), "releases", `v${version}`, key);
  const binPath = path.join(installDir, "bin", "falsim");

  if (!fs.existsSync(binPath)) {
    const baseUrl =
      process.env.FALSIM_RELEASE_BASE_URL ||
      `https://github.com/semistrict/falsim/releases/download/v${version}`;
    const url = `${baseUrl.replace(/\/+$/, "")}/${target.archive}`;
    const expectedSha256 = checksums[target.archive] || "";
    if (!expectedSha256 && !process.env.FALSIM_RELEASE_BASE_URL) {
      console.error(
        `falsim: missing SHA-256 checksum for ${target.archive} in package metadata`
      );
      process.exit(1);
    }
    try {
      await downloadAndExtract(url, expectedSha256, installDir);
    } catch (err) {
      console.error(`falsim: failed to install prebuilt binary: ${err.message}`);
      process.exit(1);
    }
  }

  const env = { ...process.env };
  const shareDir = path.join(installDir, "share", "falsim");
  const bundledKernel = path.join(shareDir, target.kernel);
  const bundledInitrd = path.join(shareDir, "initrd");
  if (!env.FALSIM_KERNEL && fs.existsSync(bundledKernel)) {
    env.FALSIM_KERNEL = bundledKernel;
  }
  if (!env.FALSIM_INITRD && fs.existsSync(bundledInitrd)) {
    env.FALSIM_INITRD = bundledInitrd;
  }

  const res = spawnSync(binPath, process.argv.slice(2), {
    stdio: "inherit",
    env,
  });

  if (res.error) {
    console.error(`falsim: failed to execute ${binPath}: ${res.error.message}`);
    process.exit(1);
  }
  if (res.signal) {
    process.kill(process.pid, res.signal);
  }
  process.exit(res.status ?? 1);
}

main();

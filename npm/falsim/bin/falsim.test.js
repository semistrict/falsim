"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { afterEach, test } = require("node:test");

const {
  PLATFORMS,
  buildRuntimeEnv,
  cacheBaseDir,
  ensureExecutablePermissions,
  ensureReleaseInstalled,
  findExtractedRoot,
  isOffline,
  isWorkloadFileArg,
  parseUiArgs,
  resolveReleasePaths,
  resolveReleaseTag,
} = require("./falsim.js");

const tempDirs = [];

function makeTempDir(prefix) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop(), { recursive: true, force: true });
  }
});

test("findExtractedRoot supports nested release directory and flat layout", () => {
  const nested = makeTempDir("falsim-nested-");
  fs.mkdirSync(path.join(nested, "falsim-aarch64-darwin", "bin"), { recursive: true });
  fs.writeFileSync(path.join(nested, "falsim-aarch64-darwin", "bin", "falsim"), "#!/bin/sh\n");
  assert.equal(findExtractedRoot(nested), path.join(nested, "falsim-aarch64-darwin"));

  const flat = makeTempDir("falsim-flat-");
  fs.mkdirSync(path.join(flat, "bin"), { recursive: true });
  fs.writeFileSync(path.join(flat, "bin", "falsim"), "#!/bin/sh\n");
  assert.equal(findExtractedRoot(flat), flat);

  const empty = makeTempDir("falsim-empty-");
  assert.throws(() => findExtractedRoot(empty), /did not contain bin\/falsim/);
});

test("buildRuntimeEnv wires bundled kernel, initrd, and tools PATH without overriding user env", () => {
  const installDir = makeTempDir("falsim-install-");
  fs.mkdirSync(path.join(installDir, "share", "falsim"), { recursive: true });
  fs.mkdirSync(path.join(installDir, "libexec", "falsim-tools"), { recursive: true });
  fs.writeFileSync(path.join(installDir, "share", "falsim", "Image"), "k");
  fs.writeFileSync(path.join(installDir, "share", "falsim", "initrd"), "i");

  const env = buildRuntimeEnv(installDir, PLATFORMS["darwin-arm64"], {
    PATH: "/usr/bin:/bin",
  });
  assert.equal(env.FALSIM_KERNEL, path.join(installDir, "share", "falsim", "Image"));
  assert.equal(env.FALSIM_INITRD, path.join(installDir, "share", "falsim", "initrd"));
  assert.equal(env.PATH.split(path.delimiter)[0], path.join(installDir, "libexec", "falsim-tools"));

  const overridden = buildRuntimeEnv(installDir, PLATFORMS["darwin-arm64"], {
    PATH: "/usr/bin",
    FALSIM_KERNEL: "/custom/Image",
    FALSIM_INITRD: "/custom/initrd",
  });
  assert.equal(overridden.FALSIM_KERNEL, "/custom/Image");
  assert.equal(overridden.FALSIM_INITRD, "/custom/initrd");
});

test("ensureExecutablePermissions sets execute bits on bin, libexec, and tools", () => {
  const root = makeTempDir("falsim-chmod-");
  fs.mkdirSync(path.join(root, "bin"), { recursive: true });
  fs.mkdirSync(path.join(root, "libexec", "falsim-tools"), { recursive: true });
  const bin = path.join(root, "bin", "falsim");
  const libexec = path.join(root, "libexec", "falsim");
  const mkfs = path.join(root, "libexec", "falsim-tools", "mkfs.erofs");
  fs.writeFileSync(bin, "", { mode: 0o644 });
  fs.writeFileSync(libexec, "", { mode: 0o644 });
  fs.writeFileSync(mkfs, "", { mode: 0o644 });

  ensureExecutablePermissions(root);
  for (const f of [bin, libexec, mkfs]) {
    assert.equal(fs.statSync(f).mode & 0o111, 0o111);
  }
});

test("parseUiArgs parses flags and rejects invalid values", () => {
  assert.deepEqual(parseUiArgs([]), {
    host: "127.0.0.1",
    port: 3180,
    open: false,
    help: false,
  });
  assert.deepEqual(parseUiArgs(["--host", "localhost", "-p", "4100", "--open"]), {
    host: "localhost",
    port: 4100,
    open: true,
    help: false,
  });
  assert.deepEqual(parseUiArgs(["--host=127.0.0.1", "--port=8080", "--help"]), {
    host: "127.0.0.1",
    port: 8080,
    open: false,
    help: true,
  });
  assert.throws(() => parseUiArgs(["--port", "0"]), /invalid port/);
  assert.throws(() => parseUiArgs(["--bogus"]), /unknown option/);
});

test("cacheBaseDir respects env overrides and platform defaults", () => {
  assert.equal(cacheBaseDir({ FALSIM_CACHE_DIR: "/tmp/fc" }, "linux", "/home/u"), "/tmp/fc");
  assert.equal(
    cacheBaseDir({ XDG_CACHE_HOME: "/xdg" }, "linux", "/home/u"),
    path.join("/xdg", "falsim"),
  );
  assert.equal(
    cacheBaseDir({}, "darwin", "/Users/u"),
    path.join("/Users/u", "Library", "Caches", "falsim"),
  );
  assert.equal(cacheBaseDir({}, "linux", "/home/u"), path.join("/home/u", ".cache", "falsim"));
});

test("isWorkloadFileArg recognizes TypeScript and JavaScript workload files", () => {
  assert.equal(isWorkloadFileArg("examples/ping-pong/index.ts"), true);
  assert.equal(isWorkloadFileArg("./workload.mts"), true);
  assert.equal(isWorkloadFileArg("app.mjs"), true);
  assert.equal(isWorkloadFileArg("--image"), false);
  assert.equal(isWorkloadFileArg("compose.yaml"), false);
  assert.equal(isWorkloadFileArg(undefined), false);
});

test("resolveReleaseTag falls back to pkg version and validates checksums releaseTag", () => {
  assert.equal(resolveReleaseTag("0.3.0", {}), "v0.3.0");
  assert.equal(resolveReleaseTag("0.3.0", { releaseTag: null }), "v0.3.0");
  assert.equal(resolveReleaseTag("0.3.1", { releaseTag: "v0.3.0" }), "v0.3.0");
  assert.equal(resolveReleaseTag("0.3.1", { releaseTag: " v0.3.0-rc.1 " }), "v0.3.0-rc.1");

  for (const bad of ["", "  ", "../v0.3.0", "v0.3.0/../x", "sha-1234567890ab", "npm-v0.3.1", 123]) {
    assert.throws(
      () => resolveReleaseTag("0.3.1", { releaseTag: bad }),
      /invalid releaseTag/,
      `expected failure for ${JSON.stringify(bad)}`,
    );
  }
});

test("resolveReleasePaths reuses releaseTag for cache directory and download URL", () => {
  const sha = "a".repeat(64);
  const paths = resolveReleasePaths(PLATFORMS["darwin-arm64"], "darwin-arm64", {
    pkgVersion: "0.3.1",
    checksumMeta: {
      releaseTag: "v0.3.0",
      "falsim-aarch64-darwin.tar.gz": sha,
    },
    env: { FALSIM_CACHE_DIR: "/cache/falsim" },
  });
  assert.equal(paths.releaseTag, "v0.3.0");
  assert.equal(paths.installDir, path.join("/cache/falsim", "releases", "v0.3.0", "darwin-arm64"));
  assert.equal(
    paths.url,
    "https://github.com/semistrict/falsim/releases/download/v0.3.0/falsim-aarch64-darwin.tar.gz",
  );
  assert.equal(paths.expectedSha256, sha);

  const customUrl = resolveReleasePaths(PLATFORMS["linux-x64"], "linux-x64", {
    pkgVersion: "0.3.1",
    checksumMeta: { releaseTag: "v0.3.0" },
    env: {
      FALSIM_CACHE_DIR: "/cache/falsim",
      FALSIM_RELEASE_BASE_URL: "https://mirror.example/falsim/",
    },
  });
  assert.equal(customUrl.url, "https://mirror.example/falsim/falsim-x86_64-linux.tar.gz");
});

test("ensureReleaseInstalled honors FALSIM_OFFLINE on cache miss", async () => {
  assert.equal(isOffline({ FALSIM_OFFLINE: "1" }), true);
  assert.equal(isOffline({ FALSIM_OFFLINE: "true" }), true);
  assert.equal(isOffline({ FALSIM_OFFLINE: "0" }), false);
  assert.equal(isOffline({ FALSIM_OFFLINE: "false" }), false);
  assert.equal(isOffline({}), false);

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "falsim-npm-offline-"));
  try {
    await assert.rejects(
      ensureReleaseInstalled(PLATFORMS["linux-x64"], "linux-x64", {
        pkgVersion: "0.11.2",
        checksumMeta: { releaseTag: "v0.11.2", "falsim-x86_64-linux.tar.gz": "a".repeat(64) },
        env: { FALSIM_CACHE_DIR: tmp, FALSIM_OFFLINE: "1" },
      }),
      /FALSIM_OFFLINE/,
    );
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

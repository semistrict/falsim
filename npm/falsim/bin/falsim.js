#!/usr/bin/env node
"use strict";

const crypto = require("node:crypto");
const { spawn, spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const { pathToFileURL } = require("node:url");

const pkg = require("../package.json");
const checksums = require("../checksums.json");

const WORKLOAD_EXTENSIONS = new Set([".ts", ".mts", ".cts", ".js", ".mjs", ".cjs"]);

function isWorkloadFileArg(arg) {
  if (!arg || arg.startsWith("-")) return false;
  const ext = path.extname(arg).toLowerCase();
  return WORKLOAD_EXTENSIONS.has(ext);
}

function resolveRunnerModule() {
  const staged = path.resolve(__dirname, "..", "sdk", "host", "runner.js");
  if (fs.existsSync(staged)) return staged;
  const monorepoDist = path.resolve(
    __dirname,
    "..",
    "..",
    "..",
    "sdk",
    "ts",
    "sdk",
    "dist",
    "runner.js",
  );
  if (fs.existsSync(monorepoDist)) return monorepoDist;
  throw new Error(
    "TypeScript SDK runner not built yet; run `pnpm run build:sdk` from the repository root",
  );
}

function findLocalFalsimBinary(env = process.env) {
  if (env.FALSIM_BIN && fs.existsSync(env.FALSIM_BIN)) {
    return env.FALSIM_BIN;
  }
  const repoRoot = path.resolve(__dirname, "..", "..", "..");
  for (const rel of [
    path.join("target", "release", "falsim"),
    path.join("target", "debug", "falsim"),
  ]) {
    const candidate = path.join(repoRoot, rel);
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  return null;
}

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

function cacheBaseDir(env = process.env, platform = process.platform, homedir = os.homedir()) {
  if (env.FALSIM_CACHE_DIR) {
    return env.FALSIM_CACHE_DIR;
  }
  if (env.XDG_CACHE_HOME) {
    return path.join(env.XDG_CACHE_HOME, "falsim");
  }
  if (platform === "darwin") {
    return path.join(homedir, "Library", "Caches", "falsim");
  }
  return path.join(homedir, ".cache", "falsim");
}

function findExtractedRoot(extractDir) {
  if (fs.existsSync(path.join(extractDir, "bin", "falsim"))) {
    return extractDir;
  }
  const entries = fs.readdirSync(extractDir, { withFileTypes: true });
  const dirs = entries.filter((e) => e.isDirectory());
  if (dirs.length === 1) {
    const nested = path.join(extractDir, dirs[0].name);
    if (fs.existsSync(path.join(nested, "bin", "falsim"))) {
      return nested;
    }
  }
  throw new Error("downloaded archive did not contain bin/falsim");
}

function ensureExecutablePermissions(rootDir) {
  const candidates = [path.join(rootDir, "bin", "falsim"), path.join(rootDir, "libexec", "falsim")];
  for (const p of candidates) {
    if (fs.existsSync(p)) {
      fs.chmodSync(p, 0o755);
    }
  }
  const toolsDir = path.join(rootDir, "libexec", "falsim-tools");
  if (fs.existsSync(toolsDir)) {
    for (const entry of fs.readdirSync(toolsDir, { withFileTypes: true })) {
      if (entry.isFile()) {
        fs.chmodSync(path.join(toolsDir, entry.name), 0o755);
      }
    }
  }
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
        `SHA-256 mismatch for ${url}: expected ${expectedSha256}, got ${actualSha256}`,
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

    const rootDir = findExtractedRoot(extractDir);
    ensureExecutablePermissions(rootDir);

    try {
      fs.renameSync(rootDir, destDir);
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

function buildRuntimeEnv(installDir, target, baseEnv = process.env) {
  const env = { ...baseEnv };
  const shareDir = path.join(installDir, "share", "falsim");
  const bundledKernel = path.join(shareDir, target.kernel);
  const bundledInitrd = path.join(shareDir, "initrd");
  if (!env.FALSIM_KERNEL && fs.existsSync(bundledKernel)) {
    env.FALSIM_KERNEL = bundledKernel;
  }
  if (!env.FALSIM_INITRD && fs.existsSync(bundledInitrd)) {
    env.FALSIM_INITRD = bundledInitrd;
  }
  const toolsDir = path.join(installDir, "libexec", "falsim-tools");
  if (fs.existsSync(toolsDir)) {
    const parts = (env.PATH || "").split(path.delimiter).filter(Boolean);
    if (!parts.includes(toolsDir)) {
      env.PATH = [toolsDir, ...parts].join(path.delimiter);
    }
  }
  return env;
}

function parseUiArgs(args) {
  let host = "127.0.0.1";
  let port = 3180;
  let open = false;
  let help = false;

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === "-h" || arg === "--help") {
      help = true;
    } else if (arg === "--open") {
      open = true;
    } else if (arg === "--host") {
      const next = args[++i];
      if (!next) {
        throw new Error("--host requires a value");
      }
      host = next;
    } else if (arg.startsWith("--host=")) {
      host = arg.slice("--host=".length);
    } else if (arg === "--port" || arg === "-p") {
      const next = args[++i];
      if (!next) {
        throw new Error(`${arg} requires a value`);
      }
      port = Number(next);
    } else if (arg.startsWith("--port=")) {
      port = Number(arg.slice("--port=".length));
    } else {
      throw new Error(`unknown option for 'falsim ui': ${arg}`);
    }
  }

  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`invalid port: ${port}`);
  }
  if (!host.trim()) {
    throw new Error("host must not be empty");
  }

  return { host, port, open, help };
}

function printUiHelp() {
  process.stdout.write(
    [
      "Start the local Falsim web UI.",
      "",
      "Usage: falsim ui [OPTIONS]",
      "",
      "Options:",
      "  --host <ADDR>    Bind address (default: 127.0.0.1)",
      "  -p, --port <N>   Port to listen on (default: 3180)",
      "  --open           Open the UI URL in the default browser",
      "  -h, --help       Print this help message",
      "",
    ].join("\n"),
  );
}

function resolveSrvxBin() {
  let dir = path.dirname(require.resolve("srvx"));
  while (true) {
    const pkgPath = path.join(dir, "package.json");
    if (fs.existsSync(pkgPath)) {
      const srvxPkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
      if (srvxPkg.name === "srvx") {
        const binRel =
          typeof srvxPkg.bin === "string" ? srvxPkg.bin : srvxPkg.bin && srvxPkg.bin.srvx;
        if (!binRel) {
          throw new Error("could not locate srvx CLI entrypoint");
        }
        return path.resolve(dir, binRel);
      }
    }
    const parent = path.dirname(dir);
    if (parent === dir) {
      throw new Error("could not locate srvx package.json");
    }
    dir = parent;
  }
}

const RELEASE_TAG_RE = /^v[0-9][A-Za-z0-9._+-]*$/;

function resolveReleaseTag(pkgVersion, checksumMeta = checksums) {
  if (
    checksumMeta &&
    Object.prototype.hasOwnProperty.call(checksumMeta, "releaseTag") &&
    checksumMeta.releaseTag !== undefined &&
    checksumMeta.releaseTag !== null
  ) {
    if (typeof checksumMeta.releaseTag !== "string") {
      throw new Error(
        `invalid releaseTag in package metadata: ${JSON.stringify(checksumMeta.releaseTag)}`,
      );
    }
    const raw = checksumMeta.releaseTag.trim();
    if (!RELEASE_TAG_RE.test(raw) || raw.includes("..")) {
      throw new Error(`invalid releaseTag in package metadata: ${raw}`);
    }
    return raw;
  }
  return `v${pkgVersion}`;
}

function resolveReleasePaths(target, key, opts = {}) {
  const pkgVersion = opts.pkgVersion ?? pkg.version;
  const checksumMeta = opts.checksumMeta ?? checksums;
  const env = opts.env ?? process.env;
  const platform = opts.platform ?? process.platform;
  const homedir = opts.homedir ?? os.homedir();
  const releaseTag = resolveReleaseTag(pkgVersion, checksumMeta);
  const installDir = path.join(cacheBaseDir(env, platform, homedir), "releases", releaseTag, key);
  const binPath = path.join(installDir, "bin", "falsim");
  const baseUrl =
    env.FALSIM_RELEASE_BASE_URL ||
    `https://github.com/semistrict/falsim/releases/download/${releaseTag}`;
  const url = `${baseUrl.replace(/\/+$/, "")}/${target.archive}`;
  const expectedSha256 = (checksumMeta && checksumMeta[target.archive]) || "";
  return { releaseTag, installDir, binPath, url, expectedSha256 };
}

function isOffline(env = process.env) {
  const raw = env.FALSIM_OFFLINE;
  if (!raw) return false;
  const norm = String(raw).trim().toLowerCase();
  return !["", "0", "false", "no", "off"].includes(norm);
}

async function ensureReleaseInstalled(target, key, opts = {}) {
  const env = opts.env ?? process.env;
  const { installDir, binPath, url, expectedSha256 } = resolveReleasePaths(target, key, opts);

  if (!fs.existsSync(binPath)) {
    if (isOffline(env)) {
      throw new Error(`prebuilt binary is not cached at ${binPath} and FALSIM_OFFLINE is set`);
    }
    if (!expectedSha256 && !env.FALSIM_RELEASE_BASE_URL) {
      throw new Error(`missing SHA-256 checksum for ${target.archive} in package metadata`);
    }
    await downloadAndExtract(url, expectedSha256, installDir);
  }

  return { installDir, binPath };
}

function runUi(uiArgs, installDir, binPath, target) {
  const opts = parseUiArgs(uiArgs);
  const uiRoot = path.resolve(__dirname, "..", "ui");
  const serverEntry = path.join(uiRoot, "dist", "server", "server.js");
  const clientDir = path.join(uiRoot, "dist", "client");

  if (!fs.existsSync(serverEntry) || !fs.existsSync(clientDir)) {
    throw new Error(`bundled web UI assets were not found under ${uiRoot}`);
  }

  const srvxBin = resolveSrvxBin();
  const env = buildRuntimeEnv(installDir, target);
  env.FALSIM_BIN = binPath;
  env.FALSIM_UI_ASSETS_DIR = uiRoot;
  env.FALSIM_WORKDIR = process.cwd();
  if (!env.FALSIM_UI_URL) {
    env.FALSIM_UI_URL = `http://${opts.host}:${opts.port}`;
  }

  const url = `http://${opts.host}:${opts.port}`;
  process.stderr.write(`falsim: starting web UI at ${url}\n`);

  const child = spawn(
    process.execPath,
    [
      srvxBin,
      "--prod",
      "--host",
      opts.host,
      "--port",
      String(opts.port),
      "--static",
      "../client",
      "dist/server/server.js",
    ],
    {
      cwd: uiRoot,
      env,
      stdio: "inherit",
    },
  );

  if (opts.open) {
    const opener = process.platform === "darwin" ? "open" : "xdg-open";
    setTimeout(() => {
      const openProc = spawn(opener, [url], {
        stdio: "ignore",
        detached: true,
      });
      openProc.unref();
    }, 800);
  }

  for (const sig of ["SIGINT", "SIGTERM"]) {
    process.on(sig, () => {
      if (!child.killed) {
        child.kill(sig);
      }
    });
  }

  child.on("error", (err) => {
    console.error(`falsim: failed to start web UI: ${err.message}`);
    process.exit(1);
  });

  child.on("exit", (code, signal) => {
    if (signal) {
      process.kill(process.pid, signal);
    }
    process.exit(code ?? 0);
  });
}

async function main() {
  const args = process.argv.slice(2);

  if (args[0] === "codegen") {
    try {
      const runnerPath = resolveRunnerModule();
      const { runCli } = await import(pathToFileURL(runnerPath).href);
      await runCli("codegen", args.slice(1));
      return;
    } catch (err) {
      console.error(`falsim: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
  }

  if ((args[0] === "run" || args[0] === "explore") && isWorkloadFileArg(args[1])) {
    try {
      const localBin = findLocalFalsimBinary();
      if (localBin) {
        process.env.FALSIM_BIN = localBin;
      } else {
        const key = `${process.platform}-${process.arch}`;
        const target = PLATFORMS[key];
        if (target) {
          const installed = await ensureReleaseInstalled(target, key);
          const rtEnv = buildRuntimeEnv(installed.installDir, target);
          Object.assign(process.env, rtEnv);
          process.env.FALSIM_BIN = installed.binPath;
        }
      }
      const runnerPath = resolveRunnerModule();
      const { runCli } = await import(pathToFileURL(runnerPath).href);
      await runCli(args[0], args.slice(1));
      return;
    } catch (err) {
      console.error(`falsim: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    }
  }

  if (args[0] === "ui") {
    let parsed;
    try {
      parsed = parseUiArgs(args.slice(1));
    } catch (err) {
      console.error(`falsim: ${err.message}`);
      process.exit(2);
    }
    if (parsed.help) {
      printUiHelp();
      process.exit(0);
    }
  }

  const key = `${process.platform}-${process.arch}`;
  const target = PLATFORMS[key];

  if (!target) {
    console.error(
      `falsim: unsupported platform ${process.platform}/${process.arch}.\n` +
        `Supported platforms: macOS Apple Silicon (darwin/arm64), Linux x86_64 (linux/x64), Linux ARM64 (linux/arm64).\n` +
        `You can also build from source: https://github.com/semistrict/falsim#develop`,
    );
    process.exit(1);
  }

  let installed;
  try {
    installed = await ensureReleaseInstalled(target, key);
  } catch (err) {
    console.error(`falsim: failed to install prebuilt binary: ${err.message}`);
    process.exit(1);
  }

  if (args[0] === "ui") {
    try {
      runUi(args.slice(1), installed.installDir, installed.binPath, target);
    } catch (err) {
      console.error(`falsim: ${err.message}`);
      process.exit(1);
    }
    return;
  }

  const env = buildRuntimeEnv(installed.installDir, target);
  const res = spawnSync(installed.binPath, args, {
    stdio: "inherit",
    env,
  });

  if (res.error) {
    console.error(`falsim: failed to execute ${installed.binPath}: ${res.error.message}`);
    process.exit(1);
  }
  if (res.signal) {
    process.kill(process.pid, res.signal);
  }
  process.exit(res.status ?? 1);
}

if (require.main === module) {
  main();
}

module.exports = {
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
};

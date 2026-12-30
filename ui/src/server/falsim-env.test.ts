import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, test } from "node:test";
import { buildFalsimEnv, computeDiskBreakdown, getFalsimPaths } from "./falsim-env.ts";

const ENV_KEYS = [
  "FALSIM_BIN",
  "FALSIM_HOME",
  "FALSIM_INITRD",
  "FALSIM_KERNEL",
  "FALSIM_PROTO_PATH",
  "FALSIM_REPO_ROOT",
  "FALSIM_UI_ASSETS_DIR",
  "FALSIM_WORKDIR",
  "PATH",
] as const;

const savedEnv = new Map<string, string | undefined>();
const savedCwd = process.cwd();
const tempDirs: string[] = [];

function saveEnv(): void {
  for (const key of ENV_KEYS) {
    if (!savedEnv.has(key)) {
      savedEnv.set(key, process.env[key]);
    }
  }
}

function makeTempDir(prefix: string): string {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  process.chdir(savedCwd);
  for (const [key, val] of savedEnv.entries()) {
    if (val === undefined) {
      delete process.env[key];
    } else {
      process.env[key] = val;
    }
  }
  savedEnv.clear();
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("packaged mode resolves assets, release guest, and bundled tools outside a repo", () => {
  saveEnv();
  const root = makeTempDir("falsim-ui-pkg-");
  const workdir = path.join(root, "user-project");
  const assetsDir = path.join(root, "npm-pkg", "ui");
  const releaseDir = path.join(root, "release");
  const homeDir = path.join(root, "home");

  const kernelName = process.arch === "arm64" ? "Image" : "vmlinux";
  fs.mkdirSync(workdir, { recursive: true });
  fs.mkdirSync(path.join(assetsDir, "proto", "falsim", "cluster", "v1"), { recursive: true });
  fs.mkdirSync(path.join(assetsDir, "presets"), { recursive: true });
  fs.mkdirSync(path.join(releaseDir, "bin"), { recursive: true });
  fs.mkdirSync(path.join(releaseDir, "libexec", "falsim-tools"), { recursive: true });
  fs.mkdirSync(path.join(releaseDir, "share", "falsim"), { recursive: true });

  const protoFile = path.join(assetsDir, "proto", "falsim", "cluster", "v1", "cluster.proto");
  const falsimBin = path.join(releaseDir, "bin", "falsim");
  const kernelFile = path.join(releaseDir, "share", "falsim", kernelName);
  const initrdFile = path.join(releaseDir, "share", "falsim", "initrd");

  fs.writeFileSync(protoFile, "syntax = \"proto3\";\n");
  fs.writeFileSync(falsimBin, "#!/bin/sh\n");
  fs.writeFileSync(kernelFile, "kernel");
  fs.writeFileSync(initrdFile, "initrd");

  process.chdir(workdir);
  delete process.env.FALSIM_REPO_ROOT;
  delete process.env.FALSIM_KERNEL;
  delete process.env.FALSIM_INITRD;
  delete process.env.FALSIM_PROTO_PATH;
  process.env.FALSIM_WORKDIR = workdir;
  process.env.FALSIM_UI_ASSETS_DIR = assetsDir;
  process.env.FALSIM_BIN = falsimBin;
  process.env.FALSIM_HOME = homeDir;

  const paths = getFalsimPaths();
  assert.equal(paths.repoRoot, fs.realpathSync(workdir));
  assert.equal(paths.protoPath, protoFile);
  assert.equal(paths.storesDir, path.join(workdir, ".falsim"));
  assert.equal(paths.uiInfoPath, path.join(paths.storesDir, ".staging", "ui.json"));
  assert.ok(paths.uiSpecsDir.startsWith(paths.storesDir + path.sep));
  assert.ok(paths.uiTmpDir.startsWith(paths.storesDir + path.sep));
  assert.equal(fs.existsSync(homeDir), false);
  assert.equal(paths.presetsDir, path.join(assetsDir, "presets"));
  assert.equal(paths.falsimBin, falsimBin);
  assert.equal(paths.kernelPath, kernelFile);
  assert.equal(paths.initrdPath, initrdFile);

  const store = path.join(paths.storesDir, "app.ts-acbd");
  fs.mkdirSync(path.join(store, "chunks"), { recursive: true });
  fs.writeFileSync(path.join(store, "falsim.sqlite"), "recording");
  fs.writeFileSync(path.join(store, "chunks", "1.pack"), "pages");
  fs.mkdirSync(path.join(homeDir, "blobs", "sha256"), { recursive: true });
  fs.writeFileSync(path.join(homeDir, "blobs", "sha256", "1234"), "whole image");
  fs.writeFileSync(path.join(homeDir, "falsim.sqlite"), "catalog");
  const disk = computeDiskBreakdown(paths);
  assert.ok(disk.clustersBytes > 0 && disk.storeBytes > 0);
  assert.ok(disk.imagesBytes > 0 && disk.ociCacheBytes > 0);
  assert.equal(disk.stagingBytes, 0);
  assert.equal(disk.totalBytes, disk.clustersBytes + disk.storeBytes + disk.imagesBytes + disk.ociCacheBytes);

  const env = buildFalsimEnv(paths);
  const toolsDir = path.join(releaseDir, "libexec", "falsim-tools");
  assert.equal(env.PATH?.split(path.delimiter)[0], toolsDir);
  assert.equal(env.FALSIM_KERNEL, kernelFile);
  assert.equal(env.FALSIM_INITRD, initrdFile);
});

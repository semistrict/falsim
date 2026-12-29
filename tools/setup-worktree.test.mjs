import assert from "node:assert/strict";
import * as NodeChildProcess from "node:child_process";
import * as NodeFS from "node:fs";
import * as NodeOS from "node:os";
import * as NodePath from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  detectPnpmLayout,
  linkEnvFiles,
  parseStoreDirFromModulesYaml,
} from "./setup-worktree.mjs";

const SCRIPT_PATH = NodePath.join(
  NodePath.dirname(fileURLToPath(import.meta.url)),
  "setup-worktree.mjs",
);

describe("setup-worktree", () => {
  it("detects both standalone ui/ and root pnpm-workspace layouts", () => {
    const tmp = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "falsim-wt-layout-"));
    try {
      assert.equal(detectPnpmLayout(tmp), null);

      NodeFS.mkdirSync(NodePath.join(tmp, "ui"));
      NodeFS.writeFileSync(NodePath.join(tmp, "ui", "pnpm-lock.yaml"), "lockfileVersion: '9.0'\n");
      assert.deepEqual(detectPnpmLayout(tmp), {
        installDir: NodePath.join(tmp, "ui"),
        modulesDir: NodePath.join(tmp, "ui", "node_modules"),
      });

      // Adding root pnpm-workspace.yaml + pnpm-lock.yaml switches to root workspace layout.
      NodeFS.writeFileSync(NodePath.join(tmp, "pnpm-workspace.yaml"), "packages:\n  - ui\n");
      NodeFS.writeFileSync(NodePath.join(tmp, "pnpm-lock.yaml"), "lockfileVersion: '9.0'\n");
      assert.deepEqual(detectPnpmLayout(tmp), {
        installDir: tmp,
        modulesDir: NodePath.join(tmp, "node_modules"),
      });
    } finally {
      NodeFS.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("parses storeDir from YAML and JSON .modules.yaml formats", () => {
    assert.equal(
      parseStoreDirFromModulesYaml("hoistPattern:\n  - '*'\nstoreDir: '/Users/dev/.pnpm-store/v10'\n"),
      "/Users/dev/.pnpm-store/v10",
    );
    assert.equal(
      parseStoreDirFromModulesYaml("storeDir: /tmp/store\n"),
      "/tmp/store",
    );
    assert.equal(
      parseStoreDirFromModulesYaml('{"storeDir": "/var/pnpm/store"}'),
      "/var/pnpm/store",
    );
  });

  it("links .env files without overwriting real files or non-regular sources", () => {
    const tmp = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "falsim-wt-env-"));
    try {
      const root = NodePath.join(tmp, "root");
      const wt = NodePath.join(tmp, "wt");
      NodeFS.mkdirSync(NodePath.join(root, "ui"), { recursive: true });
      NodeFS.mkdirSync(NodePath.join(wt, "ui"), { recursive: true });

      NodeFS.writeFileSync(NodePath.join(root, ".env"), "ROOT_VAR=1\n");
      NodeFS.writeFileSync(NodePath.join(root, "ui", ".env"), "UI_VAR=2\n");
      // Existing real file in worktree must survive untouched.
      NodeFS.writeFileSync(NodePath.join(wt, "ui", ".env"), "LOCAL_OVERRIDE=3\n");

      const linked = linkEnvFiles(root, wt);
      assert.deepEqual(linked, [".env"]);
      assert.ok(NodeFS.lstatSync(NodePath.join(wt, ".env")).isSymbolicLink());
      assert.equal(NodeFS.readFileSync(NodePath.join(wt, ".env"), "utf8"), "ROOT_VAR=1\n");
      assert.equal(NodeFS.lstatSync(NodePath.join(wt, "ui", ".env")).isSymbolicLink(), false);
      assert.equal(NodeFS.readFileSync(NodePath.join(wt, "ui", ".env"), "utf8"), "LOCAL_OVERRIDE=3\n");
    } finally {
      NodeFS.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("writes setup-done marker on success and setup-failed when T3CODE_PROJECT_ROOT is missing", () => {
    const tmp = NodeFS.mkdtempSync(NodePath.join(NodeOS.tmpdir(), "falsim-wt-markers-"));
    try {
      const root = NodePath.join(tmp, "root");
      const wt = NodePath.join(tmp, "wt");
      NodeFS.mkdirSync(root, { recursive: true });
      NodeFS.mkdirSync(wt, { recursive: true });
      NodeFS.writeFileSync(NodePath.join(root, ".env"), "A=1\n");

      const ok = NodeChildProcess.spawnSync(process.execPath, [SCRIPT_PATH, "--skip-install"], {
        env: { ...process.env, T3CODE_PROJECT_ROOT: root, FALSIM_WORKTREE_DIR: wt },
        encoding: "utf8",
      });
      assert.equal(ok.status, 0, ok.stderr);
      assert.equal(NodeFS.existsSync(NodePath.join(wt, ".t3", "setup-done")), true);
      assert.equal(NodeFS.existsSync(NodePath.join(wt, ".t3", "setup-running")), false);
      assert.equal(NodeFS.existsSync(NodePath.join(wt, ".t3", "setup-failed")), false);

      const envWithoutRoot = { ...process.env, FALSIM_WORKTREE_DIR: wt };
      delete envWithoutRoot.T3CODE_PROJECT_ROOT;
      const fail = NodeChildProcess.spawnSync(process.execPath, [SCRIPT_PATH, "--skip-install"], {
        env: envWithoutRoot,
        encoding: "utf8",
      });
      assert.notEqual(fail.status, 0);
      assert.equal(NodeFS.existsSync(NodePath.join(wt, ".t3", "setup-failed")), true);
      assert.equal(NodeFS.existsSync(NodePath.join(wt, ".t3", "setup-done")), false);
      assert.equal(NodeFS.existsSync(NodePath.join(wt, ".t3", "setup-running")), false);
    } finally {
      NodeFS.rmSync(tmp, { recursive: true, force: true });
    }
  });
});

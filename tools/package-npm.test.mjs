import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, test } from "node:test";

import { compareSemver, validateNpmPackageMetadata } from "./package-npm.mjs";

const tempDirs = [];
const VALID_SHA = "0123456789abcdef".repeat(4);

function makeFakeRepo({
  nativeVersion = "0.3.0",
  npmVersion = "0.3.0",
  uiVersion = npmVersion,
  guestVersion = npmVersion,
  sdkVersion = npmVersion,
  checksums = {
    releaseTag: `v${nativeVersion}`,
    "falsim-aarch64-darwin.tar.gz": VALID_SHA,
    "falsim-aarch64-linux.tar.gz": VALID_SHA,
    "falsim-x86_64-linux.tar.gz": VALID_SHA,
  },
} = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "falsim-package-npm-test-"));
  tempDirs.push(root);

  fs.writeFileSync(path.join(root, "VERSION"), `${nativeVersion}\n`, "utf8");
  const manifests = [
    ["npm/falsim/package.json", npmVersion],
    ["ui/package.json", uiVersion],
    ["sdk/ts/guest/package.json", guestVersion],
    ["sdk/ts/sdk/package.json", sdkVersion],
  ];
  for (const [rel, version] of manifests) {
    const full = path.join(root, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, `${JSON.stringify({ name: rel, version }, null, 2)}\n`, "utf8");
  }
  fs.writeFileSync(
    path.join(root, "npm/falsim/checksums.json"),
    `${JSON.stringify(checksums, null, 2)}\n`,
    "utf8",
  );
  return root;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop(), { recursive: true, force: true });
  }
});

test("compareSemver orders stable and prerelease versions", () => {
  assert.equal(compareSemver("0.3.0", "0.3.0"), 0);
  assert.equal(compareSemver("0.3.1", "0.3.0"), 1);
  assert.equal(compareSemver("0.3.0", "0.3.1"), -1);
  assert.equal(compareSemver("0.3.1-rc.1", "0.3.1"), -1);
  assert.equal(compareSemver("0.3.1-rc.2", "0.3.1-rc.10"), -1);
  assert.equal(compareSemver("0.3.1-rc.1", "0.3.0"), 1);
  assert.throws(() => compareSemver("bad", "0.3.0"), /invalid semver/);
});

test("validateNpmPackageMetadata accepts full release with or without releaseTag", () => {
  const withTag = makeFakeRepo({ nativeVersion: "0.3.0", npmVersion: "0.3.0" });
  const metaWithTag = validateNpmPackageMetadata(withTag, { binaryReleaseTag: "v0.3.0" });
  assert.equal(metaWithTag.npmVersion, "0.3.0");
  assert.equal(metaWithTag.releaseTag, "v0.3.0");

  const legacy = makeFakeRepo({
    nativeVersion: "0.3.0",
    npmVersion: "0.3.0",
    checksums: {
      "falsim-aarch64-darwin.tar.gz": VALID_SHA,
      "falsim-aarch64-linux.tar.gz": VALID_SHA,
      "falsim-x86_64-linux.tar.gz": VALID_SHA,
    },
  });
  const metaLegacy = validateNpmPackageMetadata(legacy, { binaryReleaseTag: "v0.3.0" });
  assert.equal(metaLegacy.releaseTag, "v0.3.0");
});

test("validateNpmPackageMetadata accepts decoupled npm and Rust versions", () => {
  const npmAhead = makeFakeRepo({
    nativeVersion: "0.3.0",
    npmVersion: "0.3.1",
    checksums: {
      releaseTag: "v0.3.0",
      "falsim-aarch64-darwin.tar.gz": VALID_SHA,
      "falsim-aarch64-linux.tar.gz": VALID_SHA,
      "falsim-x86_64-linux.tar.gz": VALID_SHA,
    },
  });
  const metaAhead = validateNpmPackageMetadata(npmAhead, { binaryReleaseTag: "v0.3.0" });
  assert.equal(metaAhead.npmVersion, "0.3.1");
  assert.equal(metaAhead.releaseTag, "v0.3.0");

  const rustAhead = makeFakeRepo({
    nativeVersion: "0.5.0",
    npmVersion: "0.3.2",
    checksums: {
      releaseTag: "v0.5.0",
      "falsim-aarch64-darwin.tar.gz": VALID_SHA,
      "falsim-aarch64-linux.tar.gz": VALID_SHA,
      "falsim-x86_64-linux.tar.gz": VALID_SHA,
    },
  });
  const metaRustAhead = validateNpmPackageMetadata(rustAhead, { binaryReleaseTag: "v0.5.0" });
  assert.equal(metaRustAhead.npmVersion, "0.3.2");
  assert.equal(metaRustAhead.releaseTag, "v0.5.0");
});

test("validateNpmPackageMetadata fails closed on missing or mismatched releaseTag", () => {
  const missingTag = makeFakeRepo({
    nativeVersion: "0.3.0",
    npmVersion: "0.3.1",
    checksums: {
      "falsim-aarch64-darwin.tar.gz": VALID_SHA,
      "falsim-aarch64-linux.tar.gz": VALID_SHA,
      "falsim-x86_64-linux.tar.gz": VALID_SHA,
    },
  });
  assert.throws(
    () => validateNpmPackageMetadata(missingTag, { binaryReleaseTag: "v0.3.0" }),
    /must specify releaseTag \(v0\.3\.0\)/,
  );
  // CI PR dry-run mode still succeeds when --allow-empty-checksums is set.
  assert.equal(
    validateNpmPackageMetadata(missingTag, { allowEmptyChecksums: true }).npmVersion,
    "0.3.1",
  );

  const wrongTag = makeFakeRepo({
    nativeVersion: "0.3.0",
    npmVersion: "0.3.1",
    checksums: {
      releaseTag: "v0.2.0",
      "falsim-aarch64-darwin.tar.gz": VALID_SHA,
      "falsim-aarch64-linux.tar.gz": VALID_SHA,
      "falsim-x86_64-linux.tar.gz": VALID_SHA,
    },
  });
  assert.throws(
    () => validateNpmPackageMetadata(wrongTag, { binaryReleaseTag: "v0.3.0" }),
    /releaseTag \(v0\.2\.0\) != expected/,
  );
});

test("validateNpmPackageMetadata rejects invalid npm semver, manifest drift, and bad checksums", () => {
  const badVer = makeFakeRepo({ nativeVersion: "0.3.0", npmVersion: "not-semver" });
  assert.throws(
    () => validateNpmPackageMetadata(badVer, { allowEmptyChecksums: true }),
    /must be valid SemVer/,
  );

  const drifted = makeFakeRepo({
    nativeVersion: "0.3.0",
    npmVersion: "0.3.1",
    uiVersion: "0.3.0",
  });
  assert.throws(
    () => validateNpmPackageMetadata(drifted, { allowEmptyChecksums: true }),
    /ui\/package\.json version/,
  );

  const badReleaseTag = makeFakeRepo({
    nativeVersion: "0.3.0",
    npmVersion: "0.3.1",
    checksums: {
      releaseTag: "../v0.3.0",
      "falsim-aarch64-darwin.tar.gz": VALID_SHA,
      "falsim-aarch64-linux.tar.gz": VALID_SHA,
      "falsim-x86_64-linux.tar.gz": VALID_SHA,
    },
  });
  assert.throws(
    () => validateNpmPackageMetadata(badReleaseTag),
    /invalid checksums\.json releaseTag/,
  );

  const nonStringTag = makeFakeRepo({
    nativeVersion: "0.3.0",
    npmVersion: "0.3.1",
    checksums: {
      releaseTag: 123,
      "falsim-aarch64-darwin.tar.gz": VALID_SHA,
      "falsim-aarch64-linux.tar.gz": VALID_SHA,
      "falsim-x86_64-linux.tar.gz": VALID_SHA,
    },
  });
  assert.throws(
    () => validateNpmPackageMetadata(nonStringTag),
    /invalid checksums\.json releaseTag/,
  );

  const badSha = makeFakeRepo({
    nativeVersion: "0.3.0",
    npmVersion: "0.3.0",
    checksums: {
      releaseTag: "v0.3.0",
      "falsim-aarch64-darwin.tar.gz": "not-a-sha",
      "falsim-aarch64-linux.tar.gz": VALID_SHA,
      "falsim-x86_64-linux.tar.gz": VALID_SHA,
    },
  });
  assert.throws(() => validateNpmPackageMetadata(badSha), /missing valid SHA-256/);
});

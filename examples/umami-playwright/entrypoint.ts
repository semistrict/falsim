/**
 * In-VM driver entrypoint for `examples/umami-playwright`:
 *
 * 1. Stage 0 (`infra-ready`): launches local Chromium on `127.0.0.1:9222`
 *    while Postgres boots and `app` parks at `app-start` before reading app code.
 * 2. Stage 1 (`umami-logged-in`): releases `app`, waits for Umami, and logs in
 *    ONCE (`admin` / `umami`) without reading `/build/tests/*`.
 * 3. Stage 2 (`specs`): discovers `*.spec.ts` files via `fs.readdirSync("/build/tests")`
 *    (never opening spec contents pre-fork) and calls `sim.fork(specs)` to fan
 *    out one isolated CoW cluster per spec file in parallel.
 * 4. Runs `playwright test <specFile> --reporter=json` inside each fork,
 *    verifies every test case executed and passed fail-closed, reports the
 *    structured result via `sim.report(...)`, and exits.
 */

import { spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { setTimeout as delay } from "node:timers/promises";

import { chromium } from "@playwright/test";
import { sim } from "falsim/guest";

const CDP_PORT = 9222;
const CDP_URL = `http://127.0.0.1:${CDP_PORT}`;
const WAIT_URL = process.env.WAIT_URL || "http://app:3000/api/heartbeat";
const PW_CLI = "/build/node_modules/@playwright/test/cli.js";
const CHROME_UA =
  "Mozilla/5.0 (X11; Linux aarch64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36";

function findChromiumBinary(hasDisplay: boolean): string {
  const roots = ["/ms-playwright", "/root/.cache/ms-playwright"];
  if (!hasDisplay) {
    for (const root of roots) {
      if (!fs.existsSync(root)) continue;
      for (const entry of fs.readdirSync(root).sort()) {
        if (!entry.startsWith("chromium_headless_shell-")) continue;
        for (const rel of [
          "chrome-linux/headless_shell",
          "chrome-headless-shell-linux64/chrome-headless-shell",
        ]) {
          const full = path.join(root, entry, rel);
          if (fs.existsSync(full)) return full;
        }
      }
    }
  }
  for (const root of roots) {
    if (!fs.existsSync(root)) continue;
    for (const entry of fs.readdirSync(root).sort()) {
      if (!entry.startsWith("chromium-")) continue;
      const full = path.join(root, entry, "chrome-linux", "chrome");
      if (fs.existsSync(full)) return full;
    }
  }
  throw new Error("no Playwright Chromium binary found under /ms-playwright");
}

async function waitForHttp200(url: string, timeoutMs: number): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const resp = await fetch(url, { signal: AbortSignal.timeout(2_000) });
      if (resp.ok) return;
    } catch {
      // Service still booting.
    }
    await delay(150);
  }
  throw new Error(`timed out waiting for ${url}`);
}

async function startWaylandCompositor(): Promise<Record<string, string>> {
  const runtimeDir = "/tmp/xdg-runtime";
  fs.mkdirSync(runtimeDir, { recursive: true, mode: 0o700 });
  const env: Record<string, string> = {
    XDG_RUNTIME_DIR: runtimeDir,
    WLR_BACKENDS: "drm",
    WLR_RENDERER: "pixman",
    WLR_LIBINPUT_NO_DEVICES: "1",
    LIBSEAT_BACKEND: "seatd",
    SEATD_SOCK: "/tmp/seatd.sock",
  };
  spawn("seatd", ["-g", "root", "-l", "error", "-s", "/tmp/seatd.sock"], {
    stdio: "ignore",
    detached: true,
  }).unref();
  for (let i = 0; i < 40 && !fs.existsSync("/tmp/seatd.sock"); i += 1) {
    await delay(50);
  }
  spawn("labwc", [], {
    env: { ...process.env, ...env },
    stdio: "ignore",
    detached: true,
  }).unref();
  for (let i = 0; i < 80; i += 1) {
    try {
      const sock = fs
        .readdirSync(runtimeDir)
        .find((f) => f.startsWith("wayland-") && !f.endsWith(".lock"));
      if (sock) {
        return { ...env, WAYLAND_DISPLAY: sock };
      }
    } catch {
      // Not ready yet.
    }
    await delay(100);
  }
  throw new Error("labwc compositor did not create a Wayland socket");
}

async function launchLocalChromium(): Promise<ChildProcess> {
  const hasDisplay = fs.existsSync("/dev/dri/card0");
  const extraEnv = hasDisplay ? await startWaylandCompositor() : {};
  const bin = findChromiumBinary(hasDisplay);
  const args = [
    `--remote-debugging-port=${CDP_PORT}`,
    "--remote-debugging-address=127.0.0.1",
    "--no-sandbox",
    "--disable-dev-shm-usage",
    "--disable-gpu",
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-default-apps",
    "--disable-sync",
    "--no-first-run",
    "--window-size=1280,720",
    `--user-agent=${CHROME_UA}`,
    "--user-data-dir=/tmp/chrome-profile",
  ];
  if (hasDisplay) {
    args.push("--ozone-platform=wayland");
  } else if (!bin.includes("headless_shell")) {
    args.push("--headless=new");
  }
  args.push("about:blank");

  const proc = spawn(bin, args, {
    env: { ...process.env, ...extraEnv },
    stdio: "ignore",
  });
  await waitForHttp200(`${CDP_URL}/json/version`, 30_000);
  return proc;
}

export interface DiscoveredSpecFile {
  name: string;
  file: string;
}

/**
 * Discovers spec files strictly via `readdirSync("/build/tests")` without
 * reading any `.spec.ts` file contents before the `specs` fork point.
 *
 * That keeps Stage 2's FUSE read set limited to the directory listing so
 * editing a single spec file reuses Stage 2 directly and prunes every
 * untouched spec leaf via leaf-level read-set validation.
 */
function discoverPlaywrightSpecFiles(): DiscoveredSpecFile[] {
  const entries = fs
    .readdirSync("/build/tests")
    .filter((f) => f.endsWith(".spec.ts"))
    .sort();
  if (entries.length === 0) {
    throw new Error("Playwright discovered zero *.spec.ts files in /build/tests");
  }
  return entries.map((entry) => ({
    name: entry.replace(/\.spec\.ts$/, ""),
    file: `tests/${entry}`,
  }));
}

function normalizeSpecFile(rawFile: string): string {
  return !rawFile.startsWith("tests/") && fs.existsSync(path.join("/build/tests", rawFile))
    ? `tests/${rawFile}`
    : rawFile;
}

interface PlaywrightJsonTestResult {
  status?: string;
}

interface PlaywrightJsonTest {
  expectedStatus?: string;
  status?: string;
  results?: PlaywrightJsonTestResult[];
}

interface PlaywrightJsonSpecEntry {
  title?: string;
  file?: string;
  line?: number;
  column?: number;
  ok?: boolean;
  tests?: PlaywrightJsonTest[];
}

interface PlaywrightJsonReport {
  suites?: Array<{
    file?: string;
    specs?: PlaywrightJsonSpecEntry[];
    suites?: PlaywrightJsonReport["suites"];
  }>;
  stats?: {
    expected?: number;
    unexpected?: number;
    skipped?: number;
    flaky?: number;
  };
}

function collectExecutedSpecs(
  suites: PlaywrightJsonReport["suites"],
  parentFile?: string,
): Array<{
  title: string;
  file: string;
  line: number;
  column: number;
  ok: boolean;
  tests: PlaywrightJsonTest[];
}> {
  const out: Array<{
    title: string;
    file: string;
    line: number;
    column: number;
    ok: boolean;
    tests: PlaywrightJsonTest[];
  }> = [];
  if (!suites) return out;
  for (const s of suites) {
    const suiteFile = s.file || parentFile;
    for (const sp of s.specs ?? []) {
      const rawFile = sp.file || suiteFile;
      if (sp.title && rawFile && typeof sp.line === "number") {
        const col = typeof sp.column === "number" ? sp.column : 1;
        out.push({
          title: sp.title,
          file: normalizeSpecFile(rawFile),
          line: sp.line,
          column: col,
          ok: sp.ok === true,
          tests: Array.isArray(sp.tests) ? sp.tests : [],
        });
      }
    }
    out.push(...collectExecutedSpecs(s.suites, suiteFile));
  }
  return out;
}

function verifySpecFileReport(report: unknown, expected: DiscoveredSpecFile): string | null {
  try {
    const src = fs.readFileSync(path.join("/build", expected.file), "utf8");
    if (/\b(?:test|describe)\.only\s*\(/.test(src)) {
      return `Spec file ${expected.file} contains .only(), which omits sibling tests`;
    }
  } catch (err) {
    return `Failed to read spec file ${expected.file} for verification: ${String(err)}`;
  }
  if (!report || typeof report !== "object") {
    return "Playwright produced empty or non-JSON reporter output";
  }
  const parsed = report as PlaywrightJsonReport;
  const stats = parsed.stats;
  if (!stats || typeof stats !== "object") {
    return "Playwright JSON report is missing stats";
  }
  const expectedCount = stats.expected ?? 0;
  if (
    expectedCount < 1 ||
    (stats.unexpected ?? 0) !== 0 ||
    (stats.skipped ?? 0) !== 0 ||
    (stats.flaky ?? 0) !== 0
  ) {
    return `Playwright executed unexpected test counts for ${expected.file}: ${JSON.stringify(stats)}`;
  }
  const executed = collectExecutedSpecs(parsed.suites);
  if (executed.length === 0) {
    return `Playwright report contained zero executed specs for ${expected.file}`;
  }
  let verifiedTestCases = 0;
  for (const actual of executed) {
    if (!actual.ok || actual.file !== expected.file) {
      return `Playwright executed ${actual.file}:${actual.line}:${actual.column} (${actual.title}, ok=${String(actual.ok)}) instead of passing ${expected.file}`;
    }
    if (actual.tests.length === 0) {
      return `Playwright spec ${actual.file}:${actual.line} (${actual.title}) had zero test entries`;
    }
    for (const t of actual.tests) {
      if (t.expectedStatus !== "passed" || t.status !== "expected") {
        return `Playwright test ${actual.file}:${actual.line} (${actual.title}) did not pass cleanly (expectedStatus=${String(t.expectedStatus)}, status=${String(t.status)})`;
      }
      const results = Array.isArray(t.results) ? t.results : [];
      if (results.length === 0) {
        return `Playwright test ${actual.file}:${actual.line} (${actual.title}) had zero execution results`;
      }
      const lastResult = results[results.length - 1];
      if (lastResult?.status !== "passed") {
        return `Playwright test ${actual.file}:${actual.line} (${actual.title}) finished with result status=${String(lastResult?.status)}`;
      }
      verifiedTestCases += 1;
    }
  }
  if (verifiedTestCases !== expectedCount) {
    return `Playwright report contained ${verifiedTestCases} verified test cases vs stats.expected=${expectedCount} (${expected.file})`;
  }
  return null;
}

async function runPlaywrightSpecFile(spec: DiscoveredSpecFile): Promise<{
  exitCode: number;
  report: unknown;
  stderr: string;
}> {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [PW_CLI, "test", spec.file, "--reporter=json"], {
      cwd: "/build",
      env: { ...process.env, CDP_URL },
      stdio: ["ignore", "pipe", "pipe"],
    });
    const outChunks: Buffer[] = [];
    const errChunks: Buffer[] = [];
    child.stdout.on("data", (c: Buffer) => outChunks.push(c));
    child.stderr.on("data", (c: Buffer) => errChunks.push(c));
    child.on("close", (code) => {
      const stdout = Buffer.concat(outChunks).toString("utf8");
      let stderr = Buffer.concat(errChunks).toString("utf8");
      let report: unknown = null;
      let exitCode = code ?? 1;
      if (stdout.trim()) {
        try {
          report = JSON.parse(stdout);
        } catch {
          report = { rawStdout: stdout };
        }
      }
      // Fail closed unless the JSON report proves every spec in this file ran and passed.
      if (exitCode === 0) {
        const verifyErr = verifySpecFileReport(report, spec);
        if (verifyErr) {
          exitCode = 1;
          stderr = stderr ? `${stderr}\n${verifyErr}` : verifyErr;
        }
      }
      resolve({ exitCode, report, stderr });
    });
  });
}

async function waitForAppBarrier(timeoutMs: number): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const res = await sim.signals();
    const signals = Array.isArray(res.signals)
      ? (res.signals as Array<{ node?: string; name?: string; barrier?: boolean }>)
      : [];
    if (signals.some((s) => s.node === "app" && s.name === "app-start" && s.barrier === true)) {
      return;
    }
    await delay(50);
  }
  throw new Error("timed out waiting for app node to reach app-start barrier");
}

async function main(): Promise<void> {
  // Stage 0 (`infra-ready`): boot Postgres + launch Chromium while `app` waits
  // at `app-start` before reading `/build/app/*`. Editing app code resumes here
  // directly without rebooting Postgres or Chromium.
  const [chrome] = await Promise.all([launchLocalChromium(), waitForAppBarrier(60_000)]);
  await sim.fork(["stage1"], { name: "infra-ready", stage: true });

  // Stage 1 (`umami-logged-in`): release `app` to read `/build/app/start.sh`
  // and boot Umami, then log in ONCE via `/build/setup/login.ts` without ever
  // touching `/build/tests/*`. Editing test specs resumes here directly.
  await sim.release("app-start", { node: "app" });
  await waitForHttp200(WAIT_URL, 180_000);

  const { loginToUmami } = await import("./setup/login.ts");
  const browser = await chromium.connectOverCDP(CDP_URL);
  try {
    const context = browser.contexts()[0] ?? (await browser.newContext());
    const page = context.pages()[0] ?? (await context.newPage());
    await loginToUmami(page);
  } finally {
    await browser.close();
  }
  await sim.fork(["stage2"], { name: "umami-logged-in", stage: true });

  // Stage 2 (`specs`): discover vanilla `@playwright/test` spec files via
  // `readdirSync("/build/tests")` without reading any spec contents pre-fork,
  // then fan out one isolated CoW cluster per spec file in parallel.
  const specs = discoverPlaywrightSpecFiles();
  console.log(`[setup] logged in and discovered ${specs.length} Playwright spec files`);

  const forked = await sim.fork(specs, { name: "specs" });
  const spec = forked.branch;

  const { exitCode, report, stderr } = await runPlaywrightSpecFile(spec);
  await sim.report({
    name: spec.name,
    file: spec.file,
    index: forked.index,
    total: forked.total,
    ok: exitCode === 0,
    playwright: report,
    stderr: stderr.trim() || undefined,
  });

  if (exitCode !== 0) {
    console.error(
      `[FAIL] ${spec.name} (${spec.file})\n${stderr || JSON.stringify(report, null, 2)}`,
    );
  } else {
    console.log(`[PASS] ${spec.name} (${spec.file})`);
  }

  chrome.kill("SIGKILL");
  process.exit(exitCode);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});

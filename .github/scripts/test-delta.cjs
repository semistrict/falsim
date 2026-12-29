// Counts test cases added and removed by a pull request from a zero-context
// unified diff (`git diff -U0 base...head`), covering Rust, Python, JS/TS, and
// Go tests across Falsim.
const MARKER = "<!-- falsim-pr-size-test-delta -->";
const NET_CASES_TO_REPORT = 8;
const NET_LINES_TO_REPORT = 150;

const RUST_TEST_FILE = /^crates\/.+\/tests\/.*\.rs$|^crates\/.+\/src\/.*_tests?\.rs$/;
const PYTHON_TEST_FILE = /^(?:sdk\/python\/tests\/test_.*\.py|tools\/test_.*\.py)$/;
const JS_TS_TEST_FILE = /\.(?:test|spec|story)\.[cm]?[jt]sx?$/;
const GO_TEST_FILE = /^sdk\/go\/.*_test\.go$/;

const RUST_TEST_CASE = /^\s*#\[\s*(?:[\w:]+::)?test(?:\s*\(|\s*\])/;
const PYTHON_TEST_CASE = /^\s*(?:async\s+)?def\s+test_\w+\s*\(/;
const JS_TS_TEST_CASE = /^\s*(?:it|test)(?:\.\w+)*\s*[(<]/;
const GO_TEST_CASE = /^\s*func\s+Test\w+\s*\(/;

function isTestFile(filePath) {
  return (
    RUST_TEST_FILE.test(filePath) ||
    PYTHON_TEST_FILE.test(filePath) ||
    JS_TS_TEST_FILE.test(filePath) ||
    GO_TEST_FILE.test(filePath)
  );
}

function kindOf(filePath) {
  if (filePath.endsWith(".rs")) return "rust";
  if (filePath.endsWith(".py")) return "python";
  if (filePath.endsWith(".go")) return "go";
  return "ts";
}

function isTestCaseLine(filePath, line) {
  if (filePath.endsWith(".rs")) return RUST_TEST_CASE.test(line);
  if (filePath.endsWith(".py")) return PYTHON_TEST_CASE.test(line);
  if (filePath.endsWith(".go")) return GO_TEST_CASE.test(line);
  return JS_TS_TEST_CASE.test(line);
}

/** @param {string} diff output of `git diff -U0 base...head` */
function countTestDelta(diff) {
  const kinds = { rust: 0, python: 0, ts: 0, go: 0 };
  const newTestFiles = [];
  let netLines = 0;
  let activePath = null;
  let activeIsTestFile = false;
  let file = null;

  const flush = () => {
    if (!file) return;
    if (file.isNewTest && isTestFile(file.target)) {
      newTestFiles.push(file.target);
    }
  };

  for (const line of diff.split("\n")) {
    if (line.startsWith("diff --git ")) {
      flush();
      activePath = null;
      activeIsTestFile = false;
      file = {
        target: line.replace(/^diff --git a\/\S+ b\//, ""),
        isNewTest: false,
      };
      continue;
    }
    if (line.startsWith("new file mode") && file) {
      file.isNewTest = true;
      continue;
    }
    if (line.startsWith("rename from ") && file) {
      const source = line.slice(12);
      file.isNewTest = !isTestFile(source);
      continue;
    }
    if (line.startsWith("--- ")) {
      const source = line.slice(4).replace(/^a\//, "");
      if (source !== "/dev/null") {
        activePath = source;
        activeIsTestFile = isTestFile(source);
      }
      continue;
    }
    if (line.startsWith("+++ ")) {
      const target = line.slice(4).replace(/^b\//, "");
      if (target !== "/dev/null") {
        activePath = target;
        activeIsTestFile = isTestFile(target);
      }
      continue;
    }
    if (!activePath) continue;
    const sign = line[0] === "+" ? 1 : line[0] === "-" ? -1 : 0;
    if (sign === 0) continue;

    const text = line.slice(1);
    if (activeIsTestFile) {
      netLines += sign;
    }
    // Count Rust #[test] declarations in inline #[cfg(test)] modules too.
    if (activeIsTestFile || activePath.endsWith(".rs")) {
      if (isTestCaseLine(activePath, text)) {
        kinds[kindOf(activePath)] += sign;
      }
    }
  }
  flush();

  return {
    kinds,
    net: kinds.rust + kinds.python + kinds.ts + kinds.go,
    netLines,
    newTestFiles,
  };
}

/** Returns Markdown comment body, or null when below reporting threshold. */
function render(delta) {
  if (
    delta.net < NET_CASES_TO_REPORT &&
    delta.netLines < NET_LINES_TO_REPORT &&
    delta.newTestFiles.length === 0
  ) {
    return null;
  }
  const signed = (n) => (n > 0 ? `+${n}` : String(n));
  const lines = [
    MARKER,
    `This PR changes the test suite by **${signed(delta.net)} test cases** ` +
      `(rust ${signed(delta.kinds.rust)}, python ${signed(delta.kinds.python)}, ` +
      `ts ${signed(delta.kinds.ts)}, go ${signed(delta.kinds.go)}; ` +
      `${signed(delta.netLines)} test-file lines).`,
  ];
  if (delta.newTestFiles.length > 0) {
    lines.push(
      "",
      `New test files: ${delta.newTestFiles.map((f) => `\`${f}\``).join(", ")}.`,
      "Prefer extending an existing suite file unless adding a distinct subsystem suite.",
    );
  }
  return lines.join("\n");
}

module.exports = { MARKER, countTestDelta, isTestFile, render };

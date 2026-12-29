const assert = require("node:assert/strict");
const { describe, it } = require("node:test");
const { MARKER, countTestDelta, render } = require("./test-delta.cjs");

describe("test-delta", () => {
  it("counts Rust, Python, and TS test cases and new test files", () => {
    const diff = [
      "diff --git a/crates/falsim-core/src/foo.rs b/crates/falsim-core/src/foo.rs",
      "--- a/crates/falsim-core/src/foo.rs",
      "+++ b/crates/falsim-core/src/foo.rs",
      "@@ -1,0 +1,4 @@",
      "+#[test]",
      "+fn checks_foo() {}",
      "+#[tokio::test]",
      "+async fn checks_bar() {}",
      "diff --git a/sdk/python/tests/test_new_parity.py b/sdk/python/tests/test_new_parity.py",
      "new file mode 100644",
      "--- /dev/null",
      "+++ b/sdk/python/tests/test_new_parity.py",
      "@@ -0,0 +1,4 @@",
      "+def test_one():",
      "+    assert True",
      "+async def test_two():",
      "+    assert True",
      "diff --git a/ui/src/server/local-only.test.ts b/ui/src/server/local-only.test.ts",
      "--- a/ui/src/server/local-only.test.ts",
      "+++ b/ui/src/server/local-only.test.ts",
      "@@ -10,1 +10,2 @@",
      "-it('old', () => {});",
      "+it('new_a', () => {});",
      "+test('new_b', () => {});",
    ].join("\n");

    const delta = countTestDelta(diff);
    assert.deepEqual(delta.kinds, { rust: 2, python: 2, ts: 1, go: 0 });
    assert.equal(delta.net, 5);
    assert.equal(delta.netLines, 5);
    assert.deepEqual(delta.newTestFiles, ["sdk/python/tests/test_new_parity.py"]);

    const body = render(delta);
    assert.ok(body && body.startsWith(MARKER));
    assert.match(body, /\+5 test cases/);
    assert.match(body, /test_new_parity\.py/);
  });

  it("returns null below reporting threshold with no new test files", () => {
    const diff = [
      "diff --git a/crates/falsim-core/src/foo.rs b/crates/falsim-core/src/foo.rs",
      "--- a/crates/falsim-core/src/foo.rs",
      "+++ b/crates/falsim-core/src/foo.rs",
      "@@ -1,0 +1,2 @@",
      "+#[test]",
      "+fn small_test() {}",
    ].join("\n");

    const delta = countTestDelta(diff);
    assert.equal(delta.net, 1);
    assert.equal(render(delta), null);
  });
});

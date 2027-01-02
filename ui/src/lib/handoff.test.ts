import assert from "node:assert/strict";
import test from "node:test";
import { exportJournalAsTypeScriptSdk, type SessionJournalEntry } from "./handoff.ts";

test("exportJournalAsTypeScriptSdk loads JSON specs via applySpec with baseDir", () => {
  const entries: SessionJournalEntry[] = [
    {
      id: "1",
      atNs: 500_000_000,
      wallAt: 1,
      actor: "human",
      summary: "Advance +500ms",
      sdkLine: "await c.advance({ ms: 500 })",
    },
    {
      id: "2",
      atNs: 600_000_000,
      wallAt: 2,
      actor: "human",
      summary: "Crash node a",
      sdkLine: 'await c.node("a").crash()',
    },
  ];
  const out = exportJournalAsTypeScriptSdk(entries, "examples/demo/cluster.json");
  assert.match(out, /import \{ Cluster, type ClusterSpecFile \} from "falsim";/);
  assert.match(out, /c\.applySpec\(spec, \{ baseDir: path\.dirname\(path\.resolve\(specPath\)\) \}\);/);
  assert.doesNotMatch(out, /new Cluster\(\{\s*specPath/);
  assert.match(out, /await c\.start\(\);/);
  assert.match(out, /await c\.advance\(\{ ms: 500 \}\);/);
  assert.match(out, /await c\.node\("a"\)\.crash\(\);/);
  assert.match(out, /const result = await c\.finish\(\);/);
});

test("exportJournalAsTypeScriptSdk loads Compose files via loadCompose", () => {
  const out = exportJournalAsTypeScriptSdk([], "examples/demo/compose.yaml");
  assert.match(out, /import \{ Cluster \} from "falsim";/);
  assert.match(out, /await c\.loadCompose\("examples\/demo\/compose\.yaml"\);/);
  assert.match(out, /await c\.advance\(\{ ms: 500 \}\);/);
  assert.doesNotMatch(out, /applySpec/);
});

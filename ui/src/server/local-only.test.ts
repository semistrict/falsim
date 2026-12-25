import assert from "node:assert/strict";
import { afterEach, test } from "node:test";
import { fromThisMachine } from "./local-only.ts";

function request(headers: Record<string, string>): Request {
  return new Request("http://127.0.0.1:3180/", { headers });
}

afterEach(() => {
  delete process.env.FALSIM_UI_URL;
});

test("pages this machine served pass", () => {
  for (const host of ["127.0.0.1:3180", "localhost:3180", "[::1]:3180"]) {
    assert.ok(fromThisMachine(request({ host })));
    assert.ok(fromThisMachine(request({ host, origin: `http://${host}` })));
  }
});

test("a name made to resolve to this machine does not pass", () => {
  assert.ok(!fromThisMachine(request({ host: "evil.example:3180" })));
  assert.ok(!fromThisMachine(request({ host: "127.0.0.1.evil.example" })));
  assert.ok(!fromThisMachine(request({})));
});

test("another site's page does not pass", () => {
  for (const origin of ["https://evil.example", "null"]) {
    assert.ok(!fromThisMachine(request({ host: "127.0.0.1:3180", origin })));
  }
});

test("the advertised address passes", () => {
  process.env.FALSIM_UI_URL = "https://mac.tailnet.example";
  const host = "mac.tailnet.example";
  assert.ok(fromThisMachine(request({ host, origin: `https://${host}` })));
  assert.ok(!fromThisMachine(request({ host: "evil.example" })));
});

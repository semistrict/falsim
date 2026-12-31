import assert from "node:assert/strict";

export default async function checkResponse(page) {
  assert.match(await page.locator("body").innerText(), /^(alice|bob) v[12]\s*$/);
}

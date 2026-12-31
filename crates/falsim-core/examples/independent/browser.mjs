import { chromium } from "playwright";
import { readFile, readdir } from "node:fs/promises";

async function post(path, body = {}) {
  const response = await fetch(`http://falsim/${path}`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!response.ok) throw new Error(`${path} failed: ${response.status}`);
  return response.json();
}

const browser = await chromium.launch({
  args: [
    "--disable-background-networking",
    "--disable-component-update",
    "--disable-domain-reliability",
    "--disable-sync",
    "--disable-features=MediaRouter,DialMediaRouteProvider,OptimizationHints",
    "--no-first-run",
  ],
});
try {
  const page = await browser.newPage();
  await post("signal/browser-ready");
  const setup = (await readFile("/src/setup", "utf8")).trim();
  for (const action of ["register", "login"]) {
    const response = await page.request.post(`http://app:8080/${action}`, {
      params: { user: setup },
    });
    if (!response.ok()) throw new Error(`${action} failed`);
  }
  await post("signal/logged-in");
  const names = (await readdir("/src/tests")).sort();
  const { branch } = await post("fork", { branches: ["first", ...names] });
  const response = await page.goto("http://app:8080");
  if (!response?.ok()) throw new Error("fork lost the login session");
  if (branch !== "first") {
    const check = await import(`/src/tests/${branch}`);
    await check.default(page);
  }
  console.log("RESULT", (await page.locator("body").innerText()).trim());
} finally {
  await browser.close();
}

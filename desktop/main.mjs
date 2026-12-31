import { app, BrowserWindow, dialog, session } from "electron";
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { createServer } from "node:http";
import { join } from "node:path";
import { toNodeHandler } from "srvx/node";
import { staticMiddleware } from "srvx/static";

let broker;
let window;
let quitting = false;

function fail(error) {
  if (quitting) return;
  quitting = true;
  dialog.showErrorBox("Falsim could not run", error.message);
  app.quit();
}

async function start() {
  const root = process.resourcesPath;
  const bin = join(root, "bin/falsim");
  Object.assign(process.env, {
    NODE_ENV: "production",
    FALSIM_BIN: bin,
    FALSIM_WORKDIR: process.env.FALSIM_WORKDIR || app.getPath("home"),
    FALSIM_UI_ASSETS_DIR: root,
    FALSIM_DESKTOP: "1",
  });
  broker = spawn(bin, ["--desktop-server"], { stdio: ["pipe", "pipe", "pipe"] });
  let errors = "";
  broker.stderr.setEncoding("utf8").on("data", (text) => {
    errors = (errors + text).slice(-4096);
  });
  broker.on("error", fail);
  broker.on("exit", () => fail(new Error(errors || "The VM server stopped.")));
  await once(broker.stdout, "data");

  const { default: studio } = await import("./dist/server/server.js");
  const assets = staticMiddleware({ dir: join(import.meta.dirname, "dist/client") });
  const handle = toNodeHandler((request) => assets(request, () => studio.fetch(request)));
  // Only the app's renderer can call Studio, even on a shared Mac.
  const token = randomUUID();
  const server = createServer((request, response) => {
    if (request.headers["x-falsim-app"] !== token) {
      response.writeHead(403).end();
      return;
    }
    handle(request, response);
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const origin = "http://127.0.0.1:" + server.address().port;
  process.env.FALSIM_UI_URL = origin;
  session.defaultSession.webRequest.onBeforeSendHeaders((details, done) => {
    if (new URL(details.url).origin === origin) details.requestHeaders["X-Falsim-App"] = token;
    done({ requestHeaders: details.requestHeaders });
  });
  session.defaultSession.setPermissionRequestHandler((_, __, done) => done(false));

  function show() {
    if (window) {
      window.show();
      return;
    }
    window = new BrowserWindow({
      width: 1380,
      height: 920,
      titleBarStyle: "hidden",
      trafficLightPosition: { x: 14, y: 17 },
      backgroundColor: "#0e1015",
      minWidth: 840,
      minHeight: 520,
      webPreferences: { sandbox: true, contextIsolation: true, nodeIntegration: false },
    });
    window.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
    window.webContents.on("will-navigate", (event, url) => {
      if (new URL(url).origin !== origin) event.preventDefault();
    });
    window.on("closed", () => {
      window = undefined;
    });
    window.loadURL(origin).catch(fail);
  }
  app.on("activate", show);
  app.on("second-instance", show);
  show();
}

app.on("window-all-closed", () => {
  // Keep the VM server available to terminals until the user quits.
});
process.on("SIGTERM", () => app.quit());
process.on("SIGINT", () => app.quit());
app.on("before-quit", () => {
  quitting = true;
  broker?.stdin.end();
});
if (app.requestSingleInstanceLock()) app.whenReady().then(start).catch(fail);
else app.quit();

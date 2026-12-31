import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { resolve } from "node:path";
import { createServer } from "vite";

const secret = randomUUID();
const server = await createServer({
  server: { host: "127.0.0.1", port: 3181, strictPort: true },
  plugins: [{
    name: "desktop-only",
    configureServer(vite) {
      vite.middlewares.use((req, res, next) => {
        if (req.headers["x-falsim-app"] !== secret) return res.writeHead(403).end();
        delete req.headers["x-falsim-app"];
        next();
      });
    },
  }],
});
try {
  await server.listen();
  const electron = resolve("../target/electron-dev/Electron.app/Contents/MacOS/Electron");
  const child = spawn(electron, [resolve("../desktop")], {
    stdio: "inherit",
    env: { ...process.env, FALSIM_DEV_TOKEN: secret, FALSIM_UI_URL: server.resolvedUrls.local[0] },
  });
  const [status] = await once(child, "exit");
  process.exitCode = status ?? 1;
} finally {
  await server.close();
}

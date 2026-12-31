import fs from "node:fs/promises";
import http from "node:http";
import path from "node:path";
import { probe } from "falsim/guest";

const DATA_DIR = "/data";
const WAL_PATH = path.join(DATA_DIR, "wal.log");

async function readRecords(): Promise<string[]> {
  try {
    const raw = await fs.readFile(WAL_PATH, "utf8");
    return raw.split("\n").filter((line) => line.length > 0);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      return [];
    }
    throw err;
  }
}

async function appendDurable(value: string): Promise<void> {
  const handle = await fs.open(WAL_PATH, "a");
  try {
    await handle.write(`${value}\n`, null, "utf8");
    await handle.sync();
  } finally {
    await handle.close();
  }
}

async function writeDirectProbe(name: string, payload: string): Promise<void> {
  const filePath = path.join(DATA_DIR, name);
  const handle = await fs.open(filePath, "w");
  try {
    await handle.write(payload, 0, "utf8");
    await handle.sync();
  } finally {
    await handle.close();
  }
}

const server = http.createServer(async (req, res) => {
  res.setHeader("Connection", "close");
  const url = req.url ?? "/";
  try {
    if (req.method === "GET" && url === "/health") {
      const records = await readRecords();
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, count: records.length }));
      return;
    }

    if (req.method === "GET" && url === "/records") {
      const records = await readRecords();
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, records }));
      return;
    }

    if (req.method === "POST" && url === "/append") {
      const chunks: Buffer[] = [];
      for await (const chunk of req) {
        chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
      }
      const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8")) as {
        value: string;
        file?: string;
      };
      try {
        if (parsed.file) {
          await writeDirectProbe(parsed.file, `${parsed.value}\n`);
        } else {
          await appendDurable(parsed.value);
        }
        probe("store.append_ok");
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true, value: parsed.value }));
      } catch (err) {
        probe("store.append_io_error");
        const message = err instanceof Error ? err.message : String(err);
        const code = (err as NodeJS.ErrnoException)?.code ?? null;
        res.writeHead(500, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: false, code, error: message }));
      }
      return;
    }

    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ ok: false, error: "not found" }));
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    res.writeHead(500, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ ok: false, error: message }));
  }
});

server.listen(8080, "0.0.0.0", () => {
  probe("store.ready");
});

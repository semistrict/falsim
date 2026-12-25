import { createFileRoute } from "@tanstack/react-router";

export const Route = createFileRoute("/api/artifact")({
  server: {
    handlers: {
      GET: async ({ request }) => {
        const fs = await import("node:fs");
        const path = await import("node:path");
        const { getFalsumPaths, isPathWithin } = await import("@/server/falsum-env");

        const url = new URL(request.url);
        const target = url.searchParams.get("path");
        const download = url.searchParams.get("download") === "1";

        if (!target) {
          return new Response("Missing path query parameter", { status: 400 });
        }

        const paths = getFalsumPaths();
        const resolved = path.resolve(target);
        const allowed = [
          paths.uiExportsDir,
          paths.uiCampaignsDir,
          paths.uiSpecsDir,
          path.join(paths.falsumHome, "clusters"),
        ];

        if (!isPathWithin(resolved, allowed)) {
          return new Response("Access denied for requested artifact path", { status: 403 });
        }
        if (!fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) {
          return new Response("Artifact not found", { status: 404 });
        }

        const ext = path.extname(resolved).toLowerCase();
        const contentTypeMap: Record<string, string> = {
          ".png": "image/png",
          ".webp": "image/webp",
          ".gif": "image/gif",
          ".mp4": "video/mp4",
          ".webm": "video/webm",
          ".pcap": "application/vnd.tcpdump.pcap",
          ".json": "application/json; charset=utf-8",
          ".html": "text/html; charset=utf-8",
          ".txt": "text/plain; charset=utf-8",
        };
        const contentType = contentTypeMap[ext] ?? "application/octet-stream";
        const body = fs.readFileSync(resolved);
        const headers: Record<string, string> = {
          "Content-Type": contentType,
          "Cache-Control": "no-store",
        };
        if (download) {
          headers["Content-Disposition"] = `attachment; filename="${path.basename(resolved)}"`;
        }
        return new Response(body, { status: 200, headers });
      },
    },
  },
});

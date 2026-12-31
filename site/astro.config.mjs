import { defineConfig } from "astro/config";
import cloudflare from "./cloudflare.config.ts";

export default defineConfig({
  site: `https://${cloudflare.worker.domains[0]}`,
  build: { inlineStylesheets: "always" },
});

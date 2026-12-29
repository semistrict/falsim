// Auto-generated from ./compose.yaml by `falsim codegen`. Do not edit by hand.
import type { ComposeSchema } from "falsim";

export const services = {
  db: { role: "service", image: "postgres:18-alpine" },
  app: { role: "service", image: "ghcr.io/umami-software/umami:postgresql-latest" },
  browser: { role: "driver" },
} as const;

export type ServiceName = keyof typeof services;

export const compose = {
  path: new URL("./compose.yaml", import.meta.url),
  name: "umami-nextjs-playwright-3vm",
  services,
} as const satisfies ComposeSchema;

export default compose;

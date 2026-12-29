// Auto-generated from ./compose.yaml by `falsim codegen`. Do not edit by hand.
import type { ComposeSchema } from "falsim";

export const services = {
  db: { ip: "10.0.0.1", role: "service", image: "postgres:18-alpine" },
  app: { ip: "10.0.0.2", role: "service", image: "ghcr.io/umami-software/umami:postgresql-latest" },
  desktop: { ip: "10.0.0.3", role: "driver" },
} as const;

export type ServiceName = keyof typeof services;

export const compose = {
  path: new URL("./compose.yaml", import.meta.url),
  name: "umami-wayland-hid-3vm",
  services,
} as const satisfies ComposeSchema;

export default compose;

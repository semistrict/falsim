// Auto-generated from ./compose.yaml by `falsim codegen`. Do not edit by hand.
import type { ComposeSchema } from "falsim";

export const services = {
  fdb1: { ip: "10.0.0.1", role: "service" },
  fdb2: { ip: "10.0.0.2", role: "service" },
  fdb3: { ip: "10.0.0.3", role: "service" },
  fdb4: { ip: "10.0.0.4", role: "service" },
  fdb5: { ip: "10.0.0.5", role: "service" },
  fdb6: { ip: "10.0.0.6", role: "service" },
  client: { ip: "10.0.0.10", role: "driver" },
} as const;

export type ServiceName = keyof typeof services;

export const compose = {
  path: new URL("./compose.yaml", import.meta.url),
  name: "fdb-stale-peer",
  services,
} as const satisfies ComposeSchema;

export default compose;

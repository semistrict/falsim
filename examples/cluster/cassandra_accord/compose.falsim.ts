// Auto-generated from ./compose.yaml by `falsim codegen`. Do not edit by hand.
import type { ComposeSchema } from "falsim";

export const services = {
  node1: { ip: "10.0.0.1", role: "service" },
  node2: { ip: "10.0.0.2", role: "service" },
  node3: { ip: "10.0.0.3", role: "service" },
  client: { ip: "10.0.0.4", role: "driver", image: "python:3.13-alpine" },
} as const;

export type ServiceName = keyof typeof services;

export const compose = {
  path: new URL("./compose.yaml", import.meta.url),
  name: "cassandra6-accord-3node",
  services,
} as const satisfies ComposeSchema;

export default compose;

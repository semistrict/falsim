// Auto-generated from ./compose.yaml by `falsim codegen`. Do not edit by hand.
import type { ComposeSchema } from "falsim";

export const services = {
  s1: { ip: "10.0.0.1", role: "service", image: "python:3.13-alpine" },
  s2: { ip: "10.0.0.2", role: "service", image: "python:3.13-alpine" },
  client: { ip: "10.0.0.10", role: "driver", image: "python:3.13-alpine" },
} as const;

export type ServiceName = keyof typeof services;

export const compose = {
  path: new URL("./compose.yaml", import.meta.url),
  name: "probe-maze",
  services,
} as const satisfies ComposeSchema;

export default compose;

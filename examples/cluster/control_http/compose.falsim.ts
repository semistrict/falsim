// Auto-generated from ./compose.yaml by `falsim codegen`. Do not edit by hand.
import type { ComposeSchema } from "falsim";

export const services = {
  n1: { ip: "10.0.0.1", role: "driver", image: "python:3.13-alpine" },
  n2: { ip: "10.0.0.2", role: "driver", image: "python:3.13-alpine" },
  n3: { ip: "10.0.0.3", role: "driver", image: "python:3.13-alpine" },
} as const;

export type ServiceName = keyof typeof services;

export const compose = {
  path: new URL("./compose.yaml", import.meta.url),
  name: "control-http-demo",
  services,
} as const satisfies ComposeSchema;

export default compose;

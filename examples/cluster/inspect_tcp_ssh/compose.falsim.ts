// Auto-generated from ./compose.yaml by `falsim codegen`. Do not edit by hand.
import type { ComposeSchema } from "falsim";

export const services = {
  svc: { ip: "10.0.0.1", role: "driver", image: "python:3.13-alpine" },
} as const;

export type ServiceName = keyof typeof services;

export const compose = {
  path: new URL("./compose.yaml", import.meta.url),
  name: "forward-protocol-demo",
  services,
} as const satisfies ComposeSchema;

export default compose;

// Auto-generated from ./compose.yaml by `falsim codegen`. Do not edit by hand.
import type { ComposeSchema } from "falsim";

export const services = {
  n1: { ip: "10.0.0.1", role: "service", image: "nats:2.12.1-alpine" },
  n2: { ip: "10.0.0.2", role: "service", image: "nats:2.12.1-alpine" },
  n3: { ip: "10.0.0.3", role: "service", image: "nats:2.12.1-alpine" },
  control: { ip: "10.0.0.10", role: "driver" },
} as const;

export type ServiceName = keyof typeof services;

export const compose = {
  path: new URL("./compose.yaml", import.meta.url),
  name: "jepsen-nats-2.12.1",
  services,
} as const satisfies ComposeSchema;

export default compose;

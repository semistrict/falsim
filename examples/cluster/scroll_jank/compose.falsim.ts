// Auto-generated from ./compose.yaml by `falsim codegen`. Do not edit by hand.
import type { ComposeSchema } from "falsim";

export const services = {
  server: { ip: "10.0.0.1", role: "service" },
  client: { ip: "10.0.0.2", role: "driver" },
} as const;

export type ServiceName = keyof typeof services;

export const compose = {
  path: new URL("./compose.yaml", import.meta.url),
  name: "markdown-scroll-jank-video-2vm",
  services,
} as const satisfies ComposeSchema;

export default compose;

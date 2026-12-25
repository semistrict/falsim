import { createMiddleware, createStart } from "@tanstack/react-start";
import { fromThisMachine } from "@/server/local-only";

// The UI runs commands and reads files as the user, so it answers only pages
// it served itself.
const localOnly = createMiddleware().server(({ request, next }) => {
  if (!fromThisMachine(request)) {
    return new Response("Falsum's UI answers only requests made to this machine", { status: 403 });
  }
  return next();
});

export const startInstance = createStart(() => ({
  requestMiddleware: [localOnly],
}));

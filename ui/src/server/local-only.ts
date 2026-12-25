const LOOPBACK = new Set(["127.0.0.1", "localhost", "[::1]"]);

function hostnameOf(url: string): string | null {
  try {
    return new URL(url).hostname;
  } catch {
    return null;
  }
}

/**
 * Whether a request names this machine and comes from a page it served. A
 * website whose name was made to resolve to 127.0.0.1 still sends its own name
 * as the host, and any other website sends its own as the origin. The host of
 * FALSIM_UI_URL, where a proxy such as Tailscale Serve puts the UI, passes too.
 */
export function fromThisMachine(request: Request): boolean {
  const advertised = hostnameOf(process.env.FALSIM_UI_URL ?? "");
  const allowed = (url: string) => {
    const hostname = hostnameOf(url);
    return hostname !== null && (LOOPBACK.has(hostname) || hostname === advertised);
  };
  const host = request.headers.get("host");
  const origin = request.headers.get("origin");
  return host !== null && allowed(`http://${host}`) && (origin === null || allowed(origin));
}

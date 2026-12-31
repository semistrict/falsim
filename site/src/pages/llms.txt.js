import { navigation, pages } from "../docs";

/** @type {import("astro").APIRoute} */
export const GET = ({ site }) => {
  const lines = [
    "# falsim",
    "",
    "> Deterministic cluster simulation for finding bugs in distributed systems.",
    "",
  ];
  for (const { label, url } of navigation) {
    const page = pages.find((candidate) => candidate.url === url);
    if (!page) throw new Error(`Unknown documentation page: ${url}`);
    lines.push(`- [${label}](${new URL(page.raw, site)})`);
  }
  return new Response(lines.join("\n") + "\n");
};

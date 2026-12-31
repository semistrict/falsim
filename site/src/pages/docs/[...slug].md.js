import { pages } from "../../docs";

export function getStaticPaths() {
  return pages.map(({ slug, markdown }) => ({ params: { slug }, props: { markdown } }));
}

/** @type {import("astro").APIRoute} */
export const GET = ({ props }) =>
  new Response(props.markdown, { headers: { "Content-Type": "text/markdown; charset=utf-8" } });

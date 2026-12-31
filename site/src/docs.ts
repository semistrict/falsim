import { posix as path } from "node:path";
import GithubSlugger from "github-slugger";
import MarkdownIt from "markdown-it";
import { repo } from "./links";

const md = new MarkdownIt();
const sources = import.meta.glob<string>(["../../docs/**/*.md", "../../sdk/README.md"], {
  eager: true,
  query: "?raw",
  import: "default",
});

function route(source: string) {
  const slug = source === "sdk/README.md" ? "sdk" : source.slice("docs/".length, -3);
  return { slug, url: slug === "index" ? "/docs/" : `/docs/${slug}/`, raw: `/docs/${slug}.md` };
}

// Resolve both outputs against the source tree, including links out to examples.
function resolveLink(source: string, href: string) {
  const [file, fragment] = href.split("#");
  const target = file ? path.join(path.dirname(source), file) : source;
  const suffix = fragment ? "#" + fragment : "";
  if (target === "sdk/README.md" || (target.startsWith("docs/") && target.endsWith(".md"))) {
    const { url, raw } = route(target);
    return { url: url + suffix, raw: raw + suffix };
  }
  const url = `${repo}/${path.extname(target) ? "blob" : "tree"}/main/${target}${suffix}`;
  return { url, raw: url };
}

type Group = { name: string; items: { label: string; url: string }[] };

function render(source: string, markdown: string) {
  const slugs = new GithubSlugger();
  const sections: { id: string; title: string }[] = [];
  const groups: Group[] = [];
  const headings = new Set<string>();
  const links: string[] = [];
  const lines = markdown.split("\n");
  const tokens = md.parse(markdown, {});
  if (tokens[0]?.tag !== "h1") throw new Error(`Missing title in ${source}`);
  const title = tokens[1].content;
  let description = "";
  let range = null;
  for (const [i, token] of tokens.entries()) {
    // Table cells share the enclosing row's source range.
    if (token.map) range = token.map;
    if (token.type !== "inline") continue;
    const parent = tokens[i - 1];
    const children = token.children ?? [];
    const text = children
      .map((child) => (child.type === "softbreak" ? " " : child.content))
      .join("");
    if (parent.type === "heading_open") {
      const id = slugs.slug(text);
      parent.attrSet("id", id);
      headings.add(id);
      if (parent.tag === "h2") {
        sections.push({ id, title: text });
        if (source === "docs/index.md") groups.push({ name: text, items: [] });
      }
    }
    if (!description && parent.type === "paragraph_open") description = text.slice(0, 180);

    for (const child of children) {
      const href = child.attrGet("href");
      if (!href || /^(?:[a-z]+:|\/)/i.test(href)) continue;
      const { url, raw } = resolveLink(source, href);
      child.attrSet("href", url);
      links.push(url);
      if (range) {
        const [start, end] = range;
        for (let line = start; line < end; line++) {
          lines[line] = lines[line].replaceAll(`](${href})`, `](${raw})`);
        }
      }
      // The first link in each list item of the index is a navigation entry.
      if (groups.length && tokens[i - 2]?.type === "list_item_open" && child === children[0]) {
        groups.at(-1)!.items.push({ label: children[1].content, url });
      }
    }
  }
  const html = md.renderer.render(tokens, md.options, {});
  return {
    ...route(source),
    source,
    title,
    description,
    sections,
    groups,
    headings,
    links,
    markdown: lines.join("\n"),
    html,
  };
}

export const pages = Object.entries(sources).map(([file, body]) =>
  render(file.slice("../../".length), body),
);
const byUrl = new Map(pages.map((page) => [page.url, page]));
export const groups = byUrl.get("/docs/")!.groups;
groups[0].items.unshift({ label: "Overview", url: "/docs/" });
export const navigation = groups.flatMap((group) =>
  group.items.map((item) => ({ ...item, group: group.name })),
);

for (const page of pages) {
  if (!navigation.some((item) => item.url === page.url))
    throw new Error(`Add ${page.source} to docs/index.md`);
  for (const link of page.links) {
    if (!link.startsWith("/docs/")) continue;
    const [url, anchor] = link.split("#");
    const dest = byUrl.get(url);
    if (!dest || (anchor && !dest.headings.has(anchor))) {
      throw new Error(`Broken link in ${page.source}: ${link}`);
    }
  }
}

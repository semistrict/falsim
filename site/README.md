# falsim project site

Use Node 24 and the repository's pinned pnpm. From the repository root,
run `pnpm install --frozen-lockfile` and `pnpm --filter falsim-site dev`.

## Production build

Run `pnpm --filter falsim-site build` to generate the static site in
`site/dist/`. Use `pnpm --filter falsim-site preview` to serve it locally.

## Documentation

Edit the Markdown in [docs](../docs/) or the [SDK guide](../sdk/README.md).
Add each new guide to [the index](../docs/index.md). Its level-two headings
define the sidebar groups. Start each list item with a link to the guide.
The build checks navigation coverage, relative guide links and heading IDs.

Each guide has an HTML page under `/docs/` and a Markdown version for agents.
The site lists the Markdown URLs in `/llms.txt`.

## Cloudflare

The [Deploy site workflow](../.github/workflows/site.yml) publishes
`falsim.semistrict.com` when a push to `main` changes the site, docs, SDK guide, icon,
the workspace manifests, the lockfile or the workflow. To redeploy, run
**Deploy site** from GitHub Actions with `main` selected.

The `site-production` GitHub environment allows only the `main` branch.
It holds the `CLOUDFLARE_ACCOUNT_ID` variable and the
`CLOUDFLARE_API_TOKEN` secret. Only the publish step receives them.

To check the built assets and Worker configuration locally, run
`pnpm exec cf deploy dist --dry-run` from `site/`.

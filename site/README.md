# falsim project site

Use Node 24 and the repository's pinned pnpm. From the repository root,
run `pnpm install --frozen-lockfile` and `pnpm --filter falsim-site dev`.

## Production build

Run `pnpm --filter falsim-site build` to generate the static site in
`site/dist/`. Use `pnpm --filter falsim-site preview` to serve it locally.

## Cloudflare

From `site/`, run `cf deploy dist --dry-run` to check the static assets
and Worker configuration. Run `cf deploy dist` to publish the site to
`falsim.semistrict.com`.

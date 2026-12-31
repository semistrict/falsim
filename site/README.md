# Falsim project site

Use Node 24 and the repository's pinned pnpm. From the repository root,
run `pnpm install --frozen-lockfile` and `pnpm --filter falsim-site dev`.
Compare Stack at `/`, Signal at `/signal/` and Sprint at `/sprint/`.
The command `pnpm --filter falsim-site options` builds all three in
`site/options/` for private comparison.

## Production build

Run `pnpm --filter falsim-site build` to emit a single home page in
`site/dist/`. Stack is the default. To build another design, set
`FALSIM_SITE_DESIGN` to `signal` or `sprint` for that command.
Use `pnpm --filter falsim-site preview` to serve that build locally.

## Cloudflare

From `site/`, run `cf deploy dist --dry-run` to check the static assets
and Worker configuration. After choosing the design and building it,
`cf deploy dist` publishes the site to `falsim.semistrict.com`.

# Falsim web UI

A local web app over the `falsim` CLI and its cluster gRPC server.
Build a cluster and run it, step a live one, start and follow explorations, and take a failed run apart.

| Page | What it is for |
|---|---|
| Host (`/`) | Whether this machine can record, what is on disk, cached images |
| Cluster setup (`/studio`) | Write a cluster spec, import a Compose file, run it once |
| Live (`/live`) | Advance a running cluster, open consoles, inject faults, rewind |
| Explore (`/explore`) | Start explorations and follow them, including ones started from the CLI |
| Forensics (`/forensics`) | Logs, packets, processes, files, replay and comparison of recorded runs |

## Run it

It needs Node 24, pnpm, and a `falsim` that can record (`falsim doctor`).

```console
$ cargo build -p falsim
$ cd ui
$ pnpm install
$ pnpm build && pnpm start
```

Then open <http://127.0.0.1:3180>.
`pnpm dev` serves the same pages and reloads them as you edit.

The UI takes `falsim` from `FALSIM_BIN`, then this checkout's `target/`, then `PATH`, and the guest kernel and initramfs from `FALSIM_KERNEL` and `FALSIM_INITRD` or the release `falsim` came in.
It keeps its files in `FALSIM_HOME`, beside the recordings.

## With the CLI

While the UI runs, commands that record a cluster print a link to its page.
`falsim explore` writes its progress to `campaigns/` in the home, so an exploration started in a terminal shows on the Explore page.

## Access

The server listens on 127.0.0.1 and has no login: whoever can reach it can run `falsim` as you.
It refuses requests that name another host or come from another site's page.
To put it behind a proxy such as Tailscale Serve, set `FALSIM_UI_URL` to the address the proxy gives it.

## Mac development

On Apple Silicon, install workspace dependencies with `pnpm install --frozen-lockfile`
from the repository root. Put the ARM64 kernel and initrd in
`target/hvf-test-artifacts/{Image,initrd}` or set `FALSIM_KERNEL` and
`FALSIM_INITRD`. Quit any running Falsim app to free the local server socket.

Run `desktop/dev.sh` from the repository root. It builds and signs the debug
CLI unless `FALSIM_BIN` points to an already entitled executable. Set
`FALSIM_DEV_SPEC` to an absolute JSON or Compose path to open it on launch.

The Electron window connects to Vite on loopback port 3181. Renderer edits
hot reload. Quit with ⌘Q and rerun the script after main process, preload,
or Rust changes. Closing the window leaves the local VM server running.

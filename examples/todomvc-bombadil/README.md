# TodoMVC + Bombadil

A 2-VM Falsim cluster running [Bombadil](https://github.com/antithesishq/bombadil) against the official `tastejs/todomvc` JavaScript ES6 app (`app/`), checking 15 LTL properties in [`spec/todomvc.ts`](spec/todomvc.ts).

## What this demonstrates

- **Native Antithesis `libvoidstar.so` integration**: Bombadil dynamically loads Falsim's injected `/usr/lib/libvoidstar.so` (`init_coverage_module`, `notify_coverage`, `fuzz_getchar`, `fuzz_get_random`, `fuzz_json_data`).
- **Browser JS coverage-guided exploration**: Bombadil instruments `app.bundle.js` and `base.js` on the fly via CDP and feeds basic-block edges into `/dev/falsim-cov`, guiding `falsim explore --mode guided --sancov all`.
- **LTL properties in Falsim verdicts**: Every exported Bombadil property reports directly into Falsim's assertion catalog.
- **Bit-exact deterministic replay**: Every run (including Chromium, Bombadil, and the virtual network between `browser` and `app`) replays identically with `falsim replay <id> --machine every`.

## Run

Single deterministic run:

```console
$ falsim run examples/todomvc-bombadil/compose.yaml
$ falsim replay @ --machine every
```

Coverage-guided branching exploration (warm-booting until `app-ready` and scoring browser JS edges):

```console
$ falsim explore examples/todomvc-bombadil/compose.yaml \
    --mode guided \
    --sancov all \
    --warm-until-signal app-ready \
    --jobs 2 \
    --branches 8
```

## Expected finding

On the unmodified `tastejs/todomvc` ES6 app, Bombadil quickly catches a real UI bug: clicking a filter link (`All` / `Active` / `Completed`) while text is typed in `.new-todo` blurs the input, which triggers TodoMVC's `change` handler and simultaneously creates a todo while switching filters (failing `filterChangeDoesNotCreateItems`, `addingItemPreservesFilter`, and `filterChangePreservesPendingText`).

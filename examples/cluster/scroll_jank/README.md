# GitHub Markdown Scroll Jank Video Comparison (2-VM Falsim Cluster)

This example runs both the server and a real Playwright-driven Chromium client
inside one deterministic Falsim cluster and detects scroll jank via lossless
video pixel-comparison and motion-compensated temporal analysis.

## Topology

- `server` (`10.0.0.1`): serves a GitHub-style Markdown page (`QUALIFICATION.md`
  with a sticky sidebar, sticky file header bar, and horizontally overflowing
  wide tables), handles `POST /api/scroll` sync updates, and runs a stock
  Chromium instance via Playwright on `/reference` to capture ground-truth
  lossless reference frames for every `(pred_y, srv_y)` offset.
- `client` (`10.0.0.2`): runs a normal Chromium instance via Playwright (headed
  on Wayland `seatd` + `labwc` when display is enabled, or headless with
  `--no-display`), opens `http://10.0.0.1:8000/client` across Falsim's
  deterministic virtual L2 switch (`--latency-ms 120`, 240 ms RTT), drives real
  wheel scrolling on a fixed virtual tick cadence, freezes composed state across
  each lossless capture, and records `(expected_y, pred_y, srv_y)` telemetry.

## Workflow

1. Boot both VMs and launch both Chromium instances once, then capture a single
   whole-cluster snapshot (`ready`).
2. Run the `buggy` branch under real virtual network RTT, reproducing three
   scroll-jank bug classes:
   - horizontally overflowing tables lagging at stale server scroll offsets with
     stale viewport clipping;
   - sticky sidebar and file bar evaluating stale server scroll thresholds
     (detaching and snapping back);
   - scroll-chaining stalls when the pointer hovers over a horizontal-only table.
3. Roll back both VMs in place to `ready` (`c.restore("ready")`) with zero
   reboot or browser restart.
4. Run the `fixed` branch (ancestor-decomposed lockstep table scroll,
   client-side piecewise-linear sticky clamping, and vertical scroll chaining)
   under the exact same network and wheel inputs.

## Running

The cluster topology lives in [`compose.yaml`](compose.yaml), reusing the
multi-arch Playwright and Wayland browser Dockerfile (works on Linux KVM and
macOS Apple Silicon HVF with no Nix or manual EROFS builds):

```sh
npx falsim run examples/cluster/scroll_jank_video.ts
```

Useful flags:

- `--mode buggy|fixed|both` (default: `both`)
- `--latency-ms 120` (one-way switch latency; RTT is `2x`)
- `--frames 36 --fps 10 --delta-y 36`
- `--no-display` (run client Chromium headless instead of Wayland `/dev/fb0`)
- `--no-video` (skip `comparison.mp4` / `comparison_slowmo.mp4` encoding)

## Outputs

Each mode writes into `target/scroll-jank-video/<mode>/`:

- `report.json`: per-frame and summary spatial SSIM, MAE, PSNR, localized 32x32
  tile error, motion-compensated temporal churn, stale-scroll ghost percentage,
  and stutter count.
- `worst_frames.png`: 3-panel triptych contact sheet (`[Server Ref | Client |
  Amplified Diff + BBox]`) of the worst frames.
- `comparison.mp4` and `comparison_slowmo.mp4`: full triptych videos (when
  `ffmpeg` is available).

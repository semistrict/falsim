#!/usr/bin/env python3
"""CLI wrapper around video_metrics.py invoked by examples/scroll-jank/index.ts."""

from __future__ import annotations

import argparse
import json
import shutil
import tarfile
from pathlib import Path
from typing import Any

from video_metrics import analyze_frame, emit_comparison_outputs, load_rgb


def extract_tar(tar_path: Path, dst_dir: Path) -> None:
    if dst_dir.exists():
        shutil.rmtree(dst_dir)
    dst_dir.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tar_path, "r") as tf:
        for member in tf.getmembers():
            if not member.isfile():
                continue
            target = (dst_dir / Path(member.name).name).resolve()
            if dst_dir.resolve() not in target.parents:
                continue
            src = tf.extractfile(member)
            if src is not None:
                target.write_bytes(src.read())


def effective_fps(trace: list[dict[str, Any]], nominal_fps: int) -> float:
    if len(trace) < 2:
        return float(max(1, nominal_fps))
    dt_ms = float(trace[-1]["t_ms"]) - float(trace[0]["t_ms"])
    if dt_ms <= 0.0:
        return float(max(1, nominal_fps))
    return (len(trace) - 1) * 1000.0 / dt_ms


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--branch-dir", type=Path, required=True)
    p.add_argument("--meta-json", type=Path, required=True)
    args = p.parse_args()

    cfg = json.loads(args.meta_json.read_text(encoding="utf-8"))
    branch_dir = args.branch_dir
    mode = cfg["mode"]
    expected_frames = int(cfg["expected_frames"])
    fps = int(cfg["fps"])
    latency_ms = int(cfg["latency_ms"])
    jitter_us = int(cfg["jitter_us"])
    panel_scale = int(cfg["panel_scale"])
    write_video = bool(cfg["write_video"])
    sync_info = cfg["sync_info"]
    server_info = cfg["server_info"]

    cand_dir = branch_dir / "cand"
    ref_dir = branch_dir / "ref"
    extract_tar(branch_dir / "client_frames.tar", cand_dir)
    extract_tar(branch_dir / "server_frames.tar", ref_dir)

    trace = json.loads((cand_dir / "trace.json").read_text(encoding="utf-8"))
    if len(trace) != expected_frames:
        raise ValueError(f"{mode}: expected {expected_frames} frames in trace, got {len(trace)}")
    for idx, item in enumerate(trace):
        if int(item["index"]) != idx:
            raise ValueError(f"{mode}: non-contiguous trace index at {idx}: {item['index']!r}")

    ref_cache: dict[tuple[int, int], Any] = {}

    def get_ref(ox: int, oy: int) -> Any:
        key = (ox, oy)
        if key not in ref_cache:
            ref_cache[key] = load_rgb(ref_dir / f"ref_{ox}_{oy}.png")
        return ref_cache[key]

    ref_frames = []
    cand_frames = []
    analyses = []
    for i, item in enumerate(trace):
        ex, ey = int(item["expected_x"]), int(item["expected_y"])
        px, py = int(item["pred_x"]), int(item["pred_y"])
        sx, sy = int(item["srv_x"]), int(item["srv_y"])
        ref_img = get_ref(ex, ey)
        srv_img = get_ref(sx, sy)
        cand_img = load_rgb(cand_dir / str(item["file"]))
        prev = None
        if i > 0:
            prev = (
                ref_frames[i - 1],
                cand_frames[i - 1],
                float(trace[i - 1]["expected_x"]),
                float(trace[i - 1]["expected_y"]),
            )
        analyses.append(
            analyze_frame(
                index=int(item["index"]),
                t_ms=float(item["t_ms"]),
                expected_x=float(ex),
                expected_y=float(ey),
                pred_x=float(px),
                pred_y=float(py),
                srv_x=float(sx),
                srv_y=float(sy),
                frame_seq=int(item["frame_seq"]),
                layer_count=int(item["layer_count"]),
                reference=ref_img,
                candidate=cand_img,
                prev=prev,
                stale_srv_ref=srv_img,
            )
        )
        ref_frames.append(ref_img)
        cand_frames.append(cand_img)

    actual_fps = effective_fps(trace, fps)
    extra_meta = {
        "mode": mode,
        "nominal_fps": fps,
        "actual_fps": round(actual_fps, 2),
        "latency_ms": latency_ms,
        "rtt_ms": latency_ms * 2,
        "jitter_us": jitter_us,
        "frames": len(trace),
        "sync": sync_info,
        "server_sync": {
            "server_seq": server_info.get("server_seq"),
            "server_scroll_y": server_info.get("server_scroll_y"),
        },
    }
    summary, report = emit_comparison_outputs(
        branch_dir,
        ref_frames,
        cand_frames,
        analyses,
        fps=actual_fps,
        panel_scale=panel_scale,
        write_video=write_video,
        extra_meta=extra_meta,
    )
    print(
        json.dumps(
            {
                "summary": {
                    "frame_count": summary.frame_count,
                    "mean_ssim": summary.mean_ssim,
                    "p05_ssim": summary.p05_ssim,
                    "min_ssim": summary.min_ssim,
                    "max_mae": summary.max_mae,
                    "max_diff32_pct": summary.max_diff32_pct,
                    "max_tile_mae": summary.max_tile_mae,
                    "max_tile_diff32_pct": summary.max_tile_diff32_pct,
                    "max_temporal_pct": summary.max_temporal_pct,
                    "max_tile_temporal_pct": summary.max_tile_temporal_pct,
                    "max_stale_ghost_pct": summary.max_stale_ghost_pct,
                    "stutter_frames": summary.stutter_frames,
                    "artifact_frames": summary.artifact_frames,
                    "worst_frame_index": summary.worst_frame_index,
                    "worst_temporal_frame_index": summary.worst_temporal_frame_index,
                },
                "report": report,
            }
        )
    )


if __name__ == "__main__":
    main()

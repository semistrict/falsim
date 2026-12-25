import * as React from "react";
import type { GrowthPoint } from "@/lib/types";
import { formatMs } from "@/lib/utils";

export function CoverageChart({ growth }: { growth: GrowthPoint[] }) {
  const [hoverIdx, setHoverIdx] = React.useState<number | null>(null);

  if (!growth || growth.length === 0) {
    return (
      <div className="flex h-48 items-center justify-center rounded-md border border-border bg-[#090b10] font-mono text-xs text-muted-foreground">
        No coverage growth samples recorded yet.
      </div>
    );
  }

  const width = 700;
  const height = 225;
  const padL = 52;
  const padR = 48;
  const padT = 18;
  const padB = 30;
  const innerW = width - padL - padR;
  const innerH = height - padT - padB;

  const maxMs = Math.max(1, ...growth.map((g) => g.at_ms));
  const maxFeatures = Math.max(1, ...growth.map((g) => Math.max(g.features, g.points)));
  const maxCorpus = Math.max(1, ...growth.map((g) => g.corpus));

  const xFor = (ms: number) => padL + (ms / maxMs) * innerW;
  const yForFeat = (v: number) => padT + innerH - (v / maxFeatures) * innerH;
  const yForCorpus = (v: number) => padT + innerH - (v / maxCorpus) * innerH;

  const featurePoints = growth.map((g) => `${xFor(g.at_ms)},${yForFeat(g.features)}`).join(" ");
  const pointPoints = growth.map((g) => `${xFor(g.at_ms)},${yForFeat(g.points)}`).join(" ");
  const corpusPoints = growth.map((g) => `${xFor(g.at_ms)},${yForCorpus(g.corpus)}`).join(" ");

  const firstX = xFor(growth[0]!.at_ms);
  const lastX = xFor(growth[growth.length - 1]!.at_ms);
  const areaPath = `M ${firstX} ${padT + innerH} L ${growth
    .map((g) => `${xFor(g.at_ms)} ${yForFeat(g.features)}`)
    .join(" L ")} L ${lastX} ${padT + innerH} Z`;

  const yTicks = [0, 0.25, 0.5, 0.75, 1];
  const hovered = hoverIdx != null ? growth[hoverIdx] : null;
  const latest = growth[growth.length - 1]!;

  return (
    <div className="space-y-2">
      <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px]">
        <div className="flex flex-wrap items-center gap-4">
          <span className="flex items-center gap-1.5 text-[#ff7847]">
            <span className="h-2 w-2 rounded-full bg-[#ff5627]" />
            Features (L-axis): {latest.features}
          </span>
          <span className="flex items-center gap-1.5 text-sky-400">
            <span className="h-2 w-2 rounded-full bg-sky-400" />
            Points (L-axis): {latest.points}
          </span>
          <span className="flex items-center gap-1.5 text-emerald-400">
            <span className="h-2 w-2 rounded-full bg-emerald-400" />
            Corpus (R-axis): {latest.corpus}
          </span>
        </div>
        <span className="text-muted-foreground tabular-nums">
          {hovered
            ? `@ ${formatMs(hovered.at_ms)}: br=${hovered.branches} feat=${hovered.features} pts=${hovered.points} corpus=${hovered.corpus}`
            : `${growth.length} samples | ${formatMs(maxMs)} (hover points to inspect)`}
        </span>
      </div>

      <svg
        viewBox={`0 0 ${width} ${height}`}
        className="w-full h-56 rounded-md border border-border bg-[#090b10]"
        onMouseLeave={() => setHoverIdx(null)}
      >
        <defs>
          <linearGradient id="featFill" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#ff5627" stopOpacity="0.24" />
            <stop offset="100%" stopColor="#ff5627" stopOpacity="0.01" />
          </linearGradient>
        </defs>

        {/* Left & Right Y-axes grid */}
        {yTicks.map((t) => {
          const y = padT + innerH * (1 - t);
          const leftVal = Math.round(maxFeatures * t);
          const rightVal = Math.round(maxCorpus * t);
          return (
            <g key={t}>
              <line
                x1={padL}
                y1={y}
                x2={width - padR}
                y2={y}
                stroke="#1e2433"
                strokeWidth="1"
              />
              <text
                x={padL - 8}
                y={y + 3}
                textAnchor="end"
                fill="#8a97ab"
                fontSize="10"
                fontFamily="JetBrains Mono, monospace"
              >
                {leftVal}
              </text>
              <text
                x={width - padR + 8}
                y={y + 3}
                textAnchor="start"
                fill="#34d399"
                fontSize="10"
                fontFamily="JetBrains Mono, monospace"
              >
                {rightVal}
              </text>
            </g>
          );
        })}

        <path d={areaPath} fill="url(#featFill)" />

        {/* Features (solid vermilion) */}
        <polyline fill="none" stroke="#ff5627" strokeWidth="2.4" points={featurePoints} />

        {/* Points (dashed sky on top so even identical values remain clearly visible) */}
        <polyline
          fill="none"
          stroke="#38bdf8"
          strokeWidth="1.8"
          strokeDasharray="5 4"
          points={pointPoints}
        />

        {/* Corpus (right axis emerald) */}
        <polyline
          fill="none"
          stroke="#10b981"
          strokeWidth="1.8"
          strokeOpacity="0.9"
          points={corpusPoints}
        />

        {/* Hover crosshair + interactive sample targets */}
        {hovered ? (
          <line
            x1={xFor(hovered.at_ms)}
            y1={padT}
            x2={xFor(hovered.at_ms)}
            y2={padT + innerH}
            stroke="#475569"
            strokeDasharray="2 2"
            strokeWidth="1"
          />
        ) : null}

        {growth.map((g, idx) => (
          <g key={`${g.at_ms}-${idx}`}>
            <circle
              cx={xFor(g.at_ms)}
              cy={yForFeat(g.features)}
              r={hoverIdx === idx ? 4.5 : 2.5}
              fill="#ff5627"
            />
            <circle
              cx={xFor(g.at_ms)}
              cy={yForCorpus(g.corpus)}
              r={hoverIdx === idx ? 4 : 2.2}
              fill="#10b981"
            />
            <rect
              x={xFor(g.at_ms) - 10}
              y={padT}
              width={20}
              height={innerH}
              fill="transparent"
              className="cursor-crosshair"
              onMouseEnter={() => setHoverIdx(idx)}
            />
          </g>
        ))}

        {/* X axis labels */}
        {[0, 0.5, 1].map((frac) => {
          const ms = maxMs * frac;
          const x = padL + innerW * frac;
          return (
            <text
              key={frac}
              x={x}
              y={height - 8}
              textAnchor={frac === 0 ? "start" : frac === 1 ? "end" : "middle"}
              fill="#8a97ab"
              fontSize="10"
              fontFamily="JetBrains Mono, monospace"
            >
              {formatMs(ms)}
            </text>
          );
        })}
      </svg>
    </div>
  );
}

import * as React from "react";
import { ArrowUp, Folder } from "lucide-react";
import { Button } from "@/components/ui/button";

const QUICK_DIRS = ["/", "/tmp", "/data", "/etc"];

export function GuestPathBar({
  path,
  onNavigate,
  disabled,
}: {
  path: string;
  onNavigate: (nextPath: string) => void;
  disabled?: boolean;
}) {
  const normalized = path.trim() ? (path.startsWith("/") ? path : `/${path}`) : "/";
  const segments = normalized.split("/").filter(Boolean);
  const parentPath = segments.length <= 1 ? "/" : `/${segments.slice(0, -1).join("/")}`;

  return (
    <div className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-border/80 bg-[#0b0d13] px-2.5 py-1.5 font-mono text-[11px]">
      <div className="flex flex-wrap items-center gap-1 min-w-0">
        <Button
          size="xs"
          variant="ghost"
          className="h-6 px-1.5"
          disabled={disabled || normalized === "/"}
          title={`Up to ${parentPath}`}
          aria-label="Parent directory"
          onClick={() => onNavigate(parentPath)}
        >
          <ArrowUp className="h-3 w-3" />
        </Button>
        <button
          type="button"
          disabled={disabled}
          onClick={() => onNavigate("/")}
          className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-muted-foreground hover:bg-secondary hover:text-foreground cursor-pointer disabled:opacity-50"
        >
          <Folder className="h-3 w-3 text-[#ff7847]" />/
        </button>
        {segments.map((seg, i) => {
          const target = `/${segments.slice(0, i + 1).join("/")}`;
          const isLast = i === segments.length - 1;
          return (
            <React.Fragment key={target}>
              <span className="text-slate-600">/</span>
              <button
                type="button"
                disabled={disabled}
                onClick={() => onNavigate(target)}
                className={`rounded px-1.5 py-0.5 cursor-pointer disabled:opacity-50 ${
                  isLast
                    ? "bg-secondary/80 font-semibold text-foreground"
                    : "text-muted-foreground hover:bg-secondary hover:text-foreground"
                }`}
              >
                {seg}
              </button>
            </React.Fragment>
          );
        })}
      </div>

      <div className="flex items-center gap-1">
        {QUICK_DIRS.map((dir) => (
          <button
            key={dir}
            type="button"
            disabled={disabled}
            onClick={() => onNavigate(dir)}
            className={`rounded border px-1.5 py-0.5 text-[10px] transition-colors cursor-pointer disabled:opacity-50 ${
              normalized === dir
                ? "border-primary/50 bg-primary/15 text-foreground"
                : "border-border/70 bg-[#090b10] text-muted-foreground hover:text-foreground"
            }`}
          >
            {dir}
          </button>
        ))}
      </div>
    </div>
  );
}

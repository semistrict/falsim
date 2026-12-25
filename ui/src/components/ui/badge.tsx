import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

const badgeVariants = cva(
  "inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded px-1.5 py-0.5 text-[10px] font-mono font-semibold uppercase tracking-wider border",
  {
    variants: {
      variant: {
        default: "bg-primary/15 text-[#ff8657] border-primary/35",
        secondary: "bg-secondary text-secondary-foreground border-border",
        outline: "bg-transparent text-muted-foreground border-border",
        pass: "bg-emerald-500/12 text-emerald-400 border-emerald-500/30",
        fail: "bg-red-500/15 text-red-400 border-red-500/35",
        warn: "bg-amber-500/15 text-amber-300 border-amber-500/35",
        info: "bg-sky-500/15 text-sky-300 border-sky-500/35",
      },
    },
    defaultVariants: {
      variant: "secondary",
    },
  },
);

export interface BadgeProps
  extends React.HTMLAttributes<HTMLSpanElement>,
    VariantProps<typeof badgeVariants> {}

export function Badge({ className, variant, ...props }: BadgeProps) {
  return <span className={cn(badgeVariants({ variant }), className)} {...props} />;
}

import * as React from "react";
import { Switch as BaseSwitch } from "@base-ui/react/switch";
import { cn } from "@/lib/utils";

export interface SwitchProps
  extends React.ComponentPropsWithoutRef<typeof BaseSwitch.Root> {
  label?: string;
}

export function Switch({ className, label, disabled, ...props }: SwitchProps) {
  return (
    <label
      className={cn(
        "inline-flex items-center gap-2 select-none",
        disabled ? "cursor-not-allowed opacity-55" : "cursor-pointer",
      )}
    >
      <BaseSwitch.Root
        disabled={disabled}
        className={cn(
          "relative inline-flex h-4 w-8 shrink-0 items-center rounded-full border border-border bg-[#0c0e14] transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/70 data-[checked]:border-primary/60 data-[checked]:bg-primary/90",
          className,
        )}
        {...props}
      >
        <BaseSwitch.Thumb className="pointer-events-none block h-3 w-3 translate-x-0.5 rounded-full bg-slate-300 shadow transition-transform data-[checked]:translate-x-4 data-[checked]:bg-white" />
      </BaseSwitch.Root>
      {label ? <span className="text-xs text-foreground">{label}</span> : null}
    </label>
  );
}

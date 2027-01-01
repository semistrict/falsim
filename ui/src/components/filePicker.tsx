import { FolderOpen } from "lucide-react";
import { choose, desktop, type FileKind } from "@/lib/desktop";
import { Button } from "@/components/ui/button";

export function Browse({ kind, onPick, label = "Choose…" }: {
  kind: FileKind;
  onPick: (path: string) => void;
  label?: string;
}) {
  if (!desktop) return null;
  return (
    <Button type="button" size="xs" variant="secondary" onClick={() => void choose(kind, onPick)}>
      <FolderOpen className="size-3.5" /> {label}
    </Button>
  );
}

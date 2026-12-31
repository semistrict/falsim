export const desktop = import.meta.env.VITE_FALSIM_DESKTOP === "1";
export type FileKind = "spec" | "compose" | "mount" | "root" | "report" | "snapshot" | "saveSnapshot";

declare global {
  interface Window {
    falsimDesktop: {
      choose(kind: FileKind): Promise<string | undefined>;
      saveSpec(name: string, content: string): Promise<string | undefined>;
      onCommand(callback: (command: string) => void): () => void;
    };
  }
}

export async function choose(kind: FileKind, accept: (path: string) => void) {
  const path = await window.falsimDesktop.choose(kind);
  if (path) accept(path);
}

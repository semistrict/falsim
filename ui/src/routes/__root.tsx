import * as React from "react";
import {
  HeadContent,
  Link,
  Outlet,
  Scripts,
  createRootRoute,
  useRouterState,
} from "@tanstack/react-router";
import {
  Activity,
  Compass,
  Cpu,
  History,
  Layers,
  Radio,
  Search,
} from "lucide-react";
import appCss from "@/styles/app.css?url";
import { CommandPalette } from "@/components/CommandPalette";
import { cn } from "@/lib/utils";
import { getLiveStatusFn, listCampaignsFn } from "@/server/functions";

export const Route = createRootRoute({
  head: () => ({
    meta: [
      { charSet: "utf-8" },
      { name: "viewport", content: "width=device-width, initial-scale=1" },
      { title: "Falsum - Deterministic Simulation Workbench" },
    ],
    links: [
      { rel: "stylesheet", href: appCss },
      { rel: "icon", type: "image/svg+xml", href: "/icon.svg" },
      {
        rel: "stylesheet",
        href: "https://fonts.googleapis.com/css2?family=Instrument+Sans:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600;700&display=swap",
      },
    ],
  }),
  component: RootLayout,
});

const NAV_ITEMS = [
  {
    to: "/",
    label: "Host & Store",
    desc: "Doctor, HVF/KVM, GC",
    icon: Cpu,
    exact: true,
  },
  {
    to: "/studio",
    label: "Specs & OCI",
    desc: "JSON, Compose, Pull",
    icon: Layers,
    exact: false,
  },
  {
    to: "/live",
    label: "Live Cluster",
    desc: "Control, Faults, Rewind",
    icon: Radio,
    exact: false,
  },
  {
    to: "/explore",
    label: "Explore",
    desc: "Campaigns & Scorecard",
    icon: Compass,
    exact: false,
  },
  {
    to: "/forensics",
    label: "Forensics",
    desc: "Replay, Net, PCAP, Fork",
    icon: History,
    exact: false,
  },
] as const;

function RootLayout() {
  const pathname = useRouterState({ select: (s) => s.location.pathname });
  const [liveActive, setLiveActive] = React.useState(false);
  const [liveClusterName, setLiveClusterName] = React.useState<string | null>(null);
  const [runningCampaigns, setRunningCampaigns] = React.useState(0);
  const [paletteOpen, setPaletteOpen] = React.useState(false);

  React.useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((prev) => !prev);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  React.useEffect(() => {
    let mounted = true;
    const poll = async () => {
      try {
        const [live, campaigns] = await Promise.all([
          getLiveStatusFn(),
          listCampaignsFn(),
        ]);
        if (!mounted) return;
        setLiveActive(live.active);
        setLiveClusterName(live.active ? live.name ?? "active" : null);
        setRunningCampaigns(campaigns.filter((c) => c.status === "running").length);
      } catch {
        // Ignore transient poll errors.
      }
    };
    void poll();
    const onStatusChanged = () => {
      void poll();
    };
    window.addEventListener("falsum:status-changed", onStatusChanged);
    const id = setInterval(poll, 4000);
    return () => {
      mounted = false;
      window.removeEventListener("falsum:status-changed", onStatusChanged);
      clearInterval(id);
    };
  }, []);

  return (
    <html lang="en" className="dark">
      <head>
        <HeadContent />
      </head>
      <body className="min-h-screen bg-background text-foreground antialiased">
        <div className="flex min-h-screen">
          {/* Persistent Obsidian Rail */}
          <aside className="sticky top-0 flex h-screen w-56 shrink-0 flex-col border-r border-border bg-[#0b0d13]">
            <div className="h-0.5 w-full falsum-glow-bar" />
            <div className="flex items-center gap-2.5 border-b border-border px-3.5 py-3">
              <img
                src="/icon.svg"
                alt="Falsum"
                className="h-8 w-8 rounded-md shadow-md shadow-primary/20"
              />
              <div className="min-w-0">
                <div className="flex items-center gap-1.5">
                  <span className="text-sm font-bold tracking-tight text-foreground">
                    FALSUM
                  </span>
                  <span className="rounded bg-primary/15 px-1 py-0.5 font-mono text-[9px] font-semibold text-[#ff8657]">
                    SIM
                  </span>
                </div>
                <p className="truncate font-mono text-[10px] text-muted-foreground">
                  Deterministic VM Lab
                </p>
              </div>
            </div>

            <div className="px-2.5 pt-2.5">
              <button
                type="button"
                onClick={() => setPaletteOpen(true)}
                className="flex w-full items-center justify-between gap-2 rounded-md border border-border bg-[#0f121a] px-2.5 py-1.5 font-mono text-[11px] text-muted-foreground transition-colors hover:border-primary/40 hover:text-foreground cursor-pointer"
              >
                <span className="flex items-center gap-1.5">
                  <Search className="h-3.5 w-3.5" />
                  Quick Jump...
                </span>
                <kbd className="rounded border border-border bg-[#090b10] px-1 py-0.5 text-[9px] text-slate-400">
                  Cmd+K
                </kbd>
              </button>
            </div>

            <nav className="flex-1 space-y-1 p-2.5">
              {NAV_ITEMS.map((item) => {
                const active = item.exact
                  ? pathname === item.to
                  : pathname === item.to || pathname.startsWith(`${item.to}/`);
                const Icon = item.icon;
                return (
                  <Link
                    key={item.to}
                    to={item.to}
                    className={cn(
                      "group flex items-center gap-2.5 rounded-md border px-2.5 py-2 transition-all",
                      active
                        ? "border-primary/40 bg-primary/12 text-foreground shadow-xs"
                        : "border-transparent text-muted-foreground hover:border-border hover:bg-secondary/70 hover:text-foreground",
                    )}
                  >
                    <Icon
                      className={cn(
                        "h-4 w-4 shrink-0",
                        active ? "text-[#ff7040]" : "text-muted-foreground group-hover:text-foreground",
                      )}
                    />
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center justify-between gap-1">
                        <span className="text-xs font-semibold leading-none">{item.label}</span>
                        {item.to === "/live" && liveActive ? (
                          <span className="h-2 w-2 rounded-full bg-emerald-400 shadow-xs shadow-emerald-400" />
                        ) : null}
                        {item.to === "/explore" && runningCampaigns > 0 ? (
                          <span className="rounded bg-primary px-1.5 py-0.2 font-mono text-[9px] font-bold text-white">
                            {runningCampaigns}
                          </span>
                        ) : null}
                      </div>
                      <p className="mt-1 truncate font-mono text-[10px] text-muted-foreground">
                        {item.desc}
                      </p>
                    </div>
                  </Link>
                );
              })}
            </nav>

            <div className="border-t border-border p-3 space-y-2 text-[11px] font-mono">
              <Link
                to="/live"
                className="flex items-center justify-between gap-2 rounded px-1 py-0.5 text-muted-foreground hover:bg-secondary/60 hover:text-foreground transition-colors"
              >
                <span className="flex shrink-0 items-center gap-1.5">
                  <Activity className="h-3.5 w-3.5 text-[#ff632e]" />
                  Live Session
                </span>
                <span
                  title={liveActive && liveClusterName ? liveClusterName : "idle"}
                  className={cn(
                    "truncate text-right",
                    liveActive ? "text-emerald-400 font-semibold" : "text-slate-500",
                  )}
                >
                  {liveActive ? liveClusterName : "idle"}
                </span>
              </Link>
              <Link
                to="/explore"
                className="flex items-center justify-between gap-2 rounded px-1 py-0.5 text-muted-foreground hover:bg-secondary/60 hover:text-foreground transition-colors"
              >
                <span>Campaigns</span>
                <span className={runningCampaigns > 0 ? "text-amber-300 font-semibold" : "text-slate-500"}>
                  {runningCampaigns > 0 ? `${runningCampaigns} running` : "0 active"}
                </span>
              </Link>
            </div>
          </aside>

          <CommandPalette open={paletteOpen} onOpenChange={setPaletteOpen} />

          {/* Main Workspace */}
          <main className="flex-1 min-w-0 falsum-grid-bg">
            <div className="mx-auto max-w-[1520px] px-5 py-5">
              <Outlet />
            </div>
          </main>
        </div>
        <Scripts />
      </body>
    </html>
  );
}

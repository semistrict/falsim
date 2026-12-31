import * as React from "react";
import {
  HeadContent,
  Link,
  Outlet,
  Scripts,
  createRootRoute,
  useRouterState,
  useNavigate,
} from "@tanstack/react-router";
import {
  PanelLeft,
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

import { desktop, choose } from "@/lib/desktop";

export const Route = createRootRoute({
  head: () => ({
    meta: [
      { charSet: "utf-8" },
      { name: "viewport", content: "width=device-width, initial-scale=1" },
      { title: "Falsim - Deterministic Simulation Workbench" },
    ],
    links: [
      { rel: "stylesheet", href: appCss },
      { rel: "icon", type: "image/svg+xml", href: "/icon.svg" },
      ...(desktop ? [] : [{
        rel: "stylesheet",
        href: "https://fonts.googleapis.com/css2?family=Instrument+Sans:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600;700&display=swap",
      }]),
    ],
  }),
  component: RootLayout,
});

const NAV_ITEMS = [
  {
    to: "/",
    label: "Host & storage",
    desc: "Doctor, HVF/KVM, GC",
    icon: Cpu,
    exact: true,
  },
  {
    to: "/studio",
    label: "Cluster setup",
    desc: "JSON, Compose, Pull",
    icon: Layers,
    exact: false,
  },
  {
    to: "/live",
    label: "Live cluster",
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
  const [compact, setCompact] = React.useState(false);
  const [paletteOpen, setPaletteOpen] = React.useState(false);

  const navigate = useNavigate();
  React.useEffect(() => {
    if (!desktop) return;
    return window.falsimDesktop.onCommand((command) => {
      if (command === "back") window.history.back();
      if (command === "forward") window.history.forward();
      if (command === "sidebar") setCompact((value) => !value);
      if (command === "search") setPaletteOpen((value) => !value);
      if (command === "open" && pathname !== "/studio") {
        void choose("spec", (specPath) => void navigate({ to: "/studio", search: { specPath } }));
      }
    });
  }, [navigate, pathname]);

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
    window.addEventListener("falsim:status-changed", onStatusChanged);
    const id = setInterval(poll, 4000);
    return () => {
      mounted = false;
      window.removeEventListener("falsim:status-changed", onStatusChanged);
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
          <aside
            className={cn("workspace-sidebar", desktop && "desktop", compact && "compact")}
          >
            <div className="sidebar-header">
              {!desktop && !compact && <strong>Falsim</strong>}
              <button
                type="button"
                title={compact ? "Expand sidebar" : "Collapse sidebar"}
                aria-label={compact ? "Expand sidebar" : "Collapse sidebar"}
                aria-expanded={!compact}
                onClick={() => setCompact((value) => !value)}
              >
                <PanelLeft />
              </button>
            </div>
            <button
              type="button"
              aria-label="Quick jump"
              title="Quick jump"
              className="sidebar-search"
              onClick={() => setPaletteOpen(true)}
            >
              <Search />
              {!compact && <>Quick jump<kbd>{desktop ? "⌘ K" : "Ctrl K"}</kbd></>}
            </button>
            <nav aria-label="Workspace">
              {NAV_ITEMS.map(({ to, label, desc, exact, icon: Icon }) => {
                const active = pathname === to || (!exact && pathname.startsWith(to + "/"));
                return (
                  <Link
                    key={to}
                    to={to}
                    title={compact ? label : desc}
                    aria-label={label}
                    aria-current={active ? "page" : undefined}
                    data-current={active}
                  >
                    <Icon />
                    {!compact && label}
                    {to === "/live" && liveActive && (
                      <span className="sidebar-live" title={liveClusterName ?? "Active"} />
                    )}
                    {to === "/explore" && runningCampaigns > 0 && (
                      <span className="sidebar-count" title="Running campaigns">{runningCampaigns}</span>
                    )}
                  </Link>
                );
              })}
            </nav>
            {desktop && (
              <div className="sidebar-brand">
                <img src="/icon.svg" alt="" width="24" height="24" />
                {!compact && "Falsim"}
              </div>
            )}
          </aside>

          <CommandPalette open={paletteOpen} onOpenChange={setPaletteOpen} />

          {/* Main Workspace */}
          <main className="flex-1 min-w-0 falsim-grid-bg">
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

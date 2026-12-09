import { KeyRound, LayoutDashboard, ListClock, RotateCw, ScanSearch, Server, Settings } from "lucide-react";
import type { LucideIcon } from "lucide-react";
import { useData } from "../lib/data";
import { useRouter } from "../lib/router";
import type { Page } from "../lib/router";

const NAV: { page: Page; label: string; icon: LucideIcon }[] = [
  { page: "overview", label: "Overview", icon: LayoutDashboard },
  { page: "rotate", label: "Rotate", icon: RotateCw },
  { page: "audit", label: "Audit", icon: ScanSearch },
  { page: "history", label: "History", icon: ListClock },
  { page: "hosts", label: "Hosts", icon: Server },
  { page: "settings", label: "Settings", icon: Settings },
];

export function Sidebar() {
  const { route, navigate } = useRouter();
  const { demo, resumable } = useData();

  return (
    <aside className="flex w-56 shrink-0 flex-col border-r border-zinc-200/80 bg-zinc-100/60 dark:border-zinc-800/80 dark:bg-zinc-900/40">
      <div className="flex h-16 items-center gap-2.5 px-5">
        <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-gradient-to-br from-accent-500 to-accent-700 text-white shadow-sm shadow-accent-900/20">
          <KeyRound size={16} strokeWidth={2.25} aria-hidden />
        </div>
        <span className="font-mono text-[17px] font-semibold tracking-tight text-zinc-900 dark:text-zinc-50">rossh</span>
      </div>

      <nav className="mt-2 flex flex-col gap-0.5 px-3" aria-label="Main">
        {NAV.map(({ page, label, icon: Icon }) => {
          const active = route.page === page;
          return (
            <button
              key={page}
              type="button"
              onClick={() => navigate({ page })}
              aria-current={active ? "page" : undefined}
              className={`group flex h-9 items-center gap-2.5 rounded-lg px-2.5 text-[13.5px] font-medium transition-colors ${
                active
                  ? "bg-white text-zinc-900 shadow-[0_1px_2px_rgba(0,0,0,0.06)] ring-1 ring-zinc-200/80 dark:bg-zinc-800 dark:text-zinc-50 dark:ring-zinc-700/60"
                  : "text-zinc-600 hover:bg-zinc-200/50 hover:text-zinc-900 dark:text-zinc-400 dark:hover:bg-zinc-800/60 dark:hover:text-zinc-100"
              }`}
            >
              <Icon
                size={16}
                strokeWidth={2}
                aria-hidden
                className={active ? "text-accent-600 dark:text-accent-400" : "text-zinc-400 group-hover:text-zinc-600 dark:text-zinc-500 dark:group-hover:text-zinc-300"}
              />
              <span className="flex-1 text-left">{label}</span>
              {page === "history" && resumable.length > 0 && (
                <span className="h-1.5 w-1.5 rounded-full bg-amber-500" aria-label="Interrupted job" />
              )}
            </button>
          );
        })}
      </nav>

      <div className="mt-auto space-y-3 px-5 pb-5">
        {demo && (
          <div className="rounded-lg border border-dashed border-accent-300 bg-accent-50/60 px-3 py-2 text-[12px] leading-snug text-accent-900 dark:border-accent-500/30 dark:bg-accent-500/10 dark:text-accent-200">
            <div className="font-semibold">Demo mode</div>
            <div className="text-accent-900/70 dark:text-accent-200/70">Simulated keys and servers. No real changes are made.</div>
          </div>
        )}
        <p className="text-[11.5px] text-zinc-400 dark:text-zinc-500">Rotate SSH keys safely across your servers.</p>
      </div>
    </aside>
  );
}

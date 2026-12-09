import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { KeyboardEvent, ReactNode, SyntheticEvent } from "react";
import { CornerDownRight, Search, StickyNote } from "lucide-react";
import type { CloudRef, Host, HostResult, LocalKey } from "../lib/api";
import { providerInfo } from "../lib/accounts";
import { useData } from "../lib/data";
import { keyName, loginLabel } from "../lib/format";
import { isConnectionFailure, probeView } from "../lib/status";
import { HostDrawer } from "./HostDrawer";
import { OpenTerminalButton } from "./OpenTerminalButton";
import { NoteHint, ProbeStatus } from "./ProbeStatus";

/**
 * Column presets: "access" (Overview) shows how each host can be reached
 * and which of your keys it trusts; "management" (Hosts) shows where each
 * host comes from and how rossh logs in.
 */
export type HostTablePreset = "access" | "management";

/**
 * HostTable lists the inventory hosts with a filter. Clicking a row (or
 * pressing Enter on it) opens the host's detail drawer; ArrowUp and
 * ArrowDown then move through the rows in the order shown.
 */
export function HostTable({ preset }: { preset: HostTablePreset }) {
  const { hosts, results, keys, probing, notes } = useData();
  const [query, setQuery] = useState("");
  const [openId, setOpenId] = useState<string | null>(null);
  const rows = useRef(new Map<string, HTMLTableRowElement>());

  const shown = useMemo(() => filterHosts(hosts, notes, query), [hosts, notes, query]);
  const openHost = openId ? hosts.find((h) => h.id === openId) : undefined;
  const aliasOf = useCallback((id: string) => hosts.find((h) => h.id === id)?.alias ?? id, [hosts]);

  // A deleted host closes its drawer.
  useEffect(() => {
    if (openId && !hosts.some((h) => h.id === openId)) setOpenId(null);
  }, [hosts, openId]);

  const openRef = useRef<string | null>(null);
  openRef.current = openId;
  const close = useCallback(() => {
    const id = openRef.current;
    setOpenId(null);
    if (id) rows.current.get(id)?.focus();
  }, []);

  const toggle = (id: string) => {
    if (openId === id) close();
    else setOpenId(id);
  };

  const move = useCallback(
    (delta: number) => {
      if (shown.length === 0) return;
      const i = shown.findIndex((h) => h.id === openId);
      const next = i < 0 ? shown[0] : shown[Math.min(shown.length - 1, Math.max(0, i + delta))];
      if (next.id === openId) return;
      setOpenId(next.id);
      const row = rows.current.get(next.id);
      row?.scrollIntoView({ block: "nearest" });
      // Keep keyboard focus on the table if that is where it was.
      if (row && document.activeElement instanceof HTMLTableRowElement && [...rows.current.values()].includes(document.activeElement)) {
        row.focus();
      }
    },
    [shown, openId],
  );

  const onRowKey = (e: KeyboardEvent<HTMLTableRowElement>, id: string) => {
    if (e.target !== e.currentTarget) return;
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      toggle(id);
    }
  };

  const access = preset === "access";

  return (
    <>
      <div className="mb-3 flex items-center gap-3">
        <div className="relative">
          <Search size={13} className="pointer-events-none absolute top-1/2 left-2.5 -translate-y-1/2 text-zinc-400" aria-hidden />
          <input
            className="field-input h-8 w-64 pl-7 text-[13px]"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter by alias, address, user or note"
            aria-label="Filter hosts"
            spellCheck={false}
          />
        </div>
        <span className="text-[12.5px] text-zinc-500 tabular-nums dark:text-zinc-400">
          {query.trim() ? `${shown.length} of ${hosts.length}` : `${hosts.length} host${hosts.length === 1 ? "" : "s"}`}
        </span>
      </div>

      <div className="card overflow-hidden">
        <table className="w-full table-fixed border-collapse text-left">
          <colgroup>
            {access ? (
              <>
                <col className="w-[34%]" />
                <col className="w-[26%]" />
                <col className="w-[17%]" />
                <col className="w-[23%]" />
              </>
            ) : (
              <>
                <col className="w-[26%]" />
                <col className="w-[12%]" />
                <col className="w-[34%]" />
                <col className="w-[28%]" />
              </>
            )}
            <col className="w-12" />
          </colgroup>
          <thead>
            <tr className="border-b border-zinc-200/80 bg-zinc-50/70 text-[12px] font-medium text-zinc-500 dark:border-zinc-800 dark:bg-zinc-900 dark:text-zinc-400">
              <th className="px-5 py-2.5 font-medium">Host</th>
              {access ? (
                <>
                  <th className="px-3 py-2.5 font-medium">Status</th>
                  <th className="px-3 py-2.5 font-medium">Signed in with</th>
                  <th className="px-3 py-2.5 font-medium">Your keys on host</th>
                </>
              ) : (
                <>
                  <th className="px-3 py-2.5 font-medium">Source</th>
                  <th className="px-3 py-2.5 font-medium">Login</th>
                  <th className="px-3 py-2.5 font-medium">Note</th>
                </>
              )}
              <th className="px-2 py-2.5">
                <span className="sr-only">Actions</span>
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/70">
            {shown.map((h) => {
              const r = results[h.id];
              const note = notes[h.id] ?? "";
              const open = h.id === openId;
              return (
                <tr
                  key={h.id}
                  ref={(el) => {
                    if (el) rows.current.set(h.id, el);
                    else rows.current.delete(h.id);
                  }}
                  tabIndex={0}
                  aria-selected={open}
                  onClick={() => toggle(h.id)}
                  onKeyDown={(e) => onRowKey(e, h.id)}
                  className={`cursor-pointer align-top transition-colors outline-none focus-visible:bg-accent-50/50 dark:focus-visible:bg-accent-500/[0.06] ${
                    open ? "bg-accent-50/70 dark:bg-accent-500/[0.08]" : "hover:bg-zinc-50/70 dark:hover:bg-zinc-800/30"
                  }`}
                >
                  <td className="px-5 py-3">
                    <HostCell host={h} result={r} probing={probing} note={note} access={access} aliasOf={aliasOf} />
                  </td>
                  {access ? (
                    <>
                      <td className="px-3 py-3">
                        <ProbeStatus result={r} probing={probing} note={note} lines={2} tooltips={false} />
                      </td>
                      <td className="px-3 py-3">
                        {r?.authedWith ? (
                          <span className="chip max-w-full truncate">
                            {keyName(r.authedWith, keys)}
                          </span>
                        ) : (
                          <Dash />
                        )}
                      </td>
                      <td className="px-3 py-3">
                        <YourKeys result={r} keys={keys} />
                      </td>
                    </>
                  ) : (
                    <>
                      <td className="px-3 py-3">
                        <SourceChip source={h.source} cloud={h.cloud} />
                      </td>
                      <td className="px-3 py-3">
                        <div className="selectable truncate font-mono text-[12.5px] text-zinc-700 dark:text-zinc-300">{loginLabel(h.config)}</div>
                        <JumpLine host={h} />
                      </td>
                      <td className="px-3 py-3">
                        {note ? <div className="truncate text-[12.5px] text-zinc-700 dark:text-zinc-300">{note}</div> : <Dash />}
                      </td>
                    </>
                  )}
                  <td className="px-2 py-2.5 text-right" onClick={stop} onKeyDown={stop}>
                    <OpenTerminalButton hostId={h.id} alias={h.alias} className="h-7 w-7" />
                  </td>
                </tr>
              );
            })}
            {shown.length === 0 && (
              <tr>
                <td colSpan={5} className="px-5 py-8 text-center text-[13px] text-zinc-500 dark:text-zinc-400">
                  No hosts match &ldquo;{query.trim()}&rdquo;.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {openHost && <HostDrawer host={openHost} onClose={close} onMove={move} />}
    </>
  );
}

function stop(e: SyntheticEvent) {
  e.stopPropagation();
}

/** filterHosts keeps the hosts whose alias, address, user or note contain the query. */
function filterHosts(hosts: Host[], notes: Record<string, string>, query: string): Host[] {
  const q = query.trim().toLowerCase();
  if (!q) return hosts;
  return hosts.filter((h) =>
    [h.alias, h.config.HostName, h.config.User, loginLabel(h.config), notes[h.id] ?? ""].some((s) => (s ?? "").toLowerCase().includes(q)),
  );
}

function HostCell({
  host: h,
  result: r,
  probing,
  note,
  access,
  aliasOf,
}: {
  host: Host;
  result?: HostResult;
  probing: boolean;
  note: string;
  access: boolean;
  aliasOf: (id: string) => string;
}) {
  const view = probeView(r, probing);
  return (
    <>
      <div className="flex min-w-0 items-center gap-1.5">
        {!access && (
          <span className={`h-2 w-2 shrink-0 rounded-full ${dotColor(view.tone)}`} role="img" aria-label={view.label} />
        )}
        <span className="min-w-0 truncate font-medium text-zinc-900 dark:text-zinc-100">{h.alias}</span>
        {access && note && (
          <StickyNote size={12} className="shrink-0 text-zinc-400 dark:text-zinc-500" role="img" aria-label={`Note: ${note}`} />
        )}
      </div>
      {access && (
        <>
          <div className="selectable truncate font-mono text-[12px] text-zinc-500 dark:text-zinc-400">{loginLabel(h.config)}</div>
          <JumpLine host={h} />
        </>
      )}
      {h.duplicateOf && (
        <div className="mt-0.5 truncate text-[12px] text-zinc-400 dark:text-zinc-500">
          Same server as <span className="font-mono">{aliasOf(h.duplicateOf)}</span>
        </div>
      )}
      <AlsoIn refs={h.alsoIn} />
      {access && note && !isConnectionFailure(r) && <NoteHint note={note} tooltip={false} className="mt-0.5" />}
    </>
  );
}

function JumpLine({ host }: { host: Host }) {
  const jump = host.config.ProxyJump?.filter(Boolean) ?? [];
  if (jump.length === 0) return null;
  return (
    <div className="mt-0.5 flex min-w-0 items-center gap-1 text-[12px] text-zinc-400 dark:text-zinc-500">
      <CornerDownRight size={11} className="shrink-0" aria-hidden />
      <span className="truncate">via {jump.join(", ")}</span>
    </div>
  );
}

function YourKeys({ result: r, keys }: { result?: HostResult; keys: LocalKey[] }) {
  if (!r) return <Dash />;
  const trusted = r.trustedLocal ?? [];
  return (
    <div className="flex flex-wrap gap-1">
      {trusted.map((fp) => (
        <span key={fp} className="chip">
          {keyName(fp, keys)}
        </span>
      ))}
      {r.unknownKeys > 0 && (
        <span className="inline-flex h-6 items-center rounded-md px-1.5 text-[11.5px] text-zinc-500 dark:text-zinc-400">+{r.unknownKeys} other</span>
      )}
      {trusted.length === 0 && r.unknownKeys === 0 && <Dash />}
    </div>
  );
}

/** sourceLabel names where a host comes from. */
export function sourceLabel(source: string): string {
  switch (source) {
    case "config":
      return "config";
    case "manual":
      return "manual";
    case "cloud":
      return "cloud";
    default:
      return source || "unknown";
  }
}

/** SourceChip shows where a host comes from; a cloud host also shows its provider. */
export function SourceChip({ source, cloud }: { source: string; cloud?: CloudRef | null }): ReactNode {
  if (source === "cloud" && cloud) {
    return (
      <span className="chip max-w-full truncate text-[11.5px]" title={`${providerInfo(cloud.provider).label}: ${cloud.accountName}`}>
        <span className="font-mono">cloud</span>
        <span className="ml-1 text-zinc-500 dark:text-zinc-400">{providerInfo(cloud.provider).label}</span>
      </span>
    );
  }
  return <span className="chip font-mono text-[11.5px]">{sourceLabel(source)}</span>;
}

/** AlsoIn tags a config or manual host with the cloud accounts that list the same VM. */
export function AlsoIn({ refs }: { refs?: CloudRef[] | null }) {
  const list = (refs ?? []).filter(Boolean);
  if (list.length === 0) return null;
  const names = [...new Set(list.map((r) => r.accountName || providerInfo(r.provider).label))];
  return (
    <div className="mt-1 flex flex-wrap gap-1">
      {names.map((n) => (
        <span
          key={n}
          className="inline-flex h-5 max-w-full items-center truncate rounded-md bg-zinc-100 px-1.5 text-[11px] text-zinc-600 ring-1 ring-zinc-200 dark:bg-zinc-800 dark:text-zinc-300 dark:ring-zinc-700"
          title={list
            .filter((r) => (r.accountName || providerInfo(r.provider).label) === n)
            .map((r) => `${providerInfo(r.provider).label} VM ${r.vmName}${r.region ? ` (${r.region})` : ""}`)
            .join("\n")}
        >
          also in {n}
        </span>
      ))}
    </div>
  );
}

function dotColor(tone: string): string {
  switch (tone) {
    case "ok":
      return "bg-emerald-500";
    case "error":
      return "bg-rose-500";
    case "warn":
      return "bg-amber-500";
    case "progress":
      return "bg-accent-500 animate-pulse";
    default:
      return "bg-zinc-300 dark:bg-zinc-600";
  }
}

export function Dash() {
  return <span className="text-zinc-300 dark:text-zinc-600">—</span>;
}

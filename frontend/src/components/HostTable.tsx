import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { KeyboardEvent, ReactNode, SyntheticEvent } from "react";
import { CornerDownRight, Search, StickyNote } from "lucide-react";
import type { AccountKeyList, AccountView, CloudRef, Host, HostResult, LocalKey } from "../lib/api";
import { accountHost, holderLabel, isCloud, providerInfo } from "../lib/accounts";
import { useData } from "../lib/data";
import { keyName, loginLabel, plural } from "../lib/format";
import { GROUP_LABELS, groupHosts, targetsLabel } from "../lib/groups";
import { useRouter } from "../lib/router";
import { isConnectionFailure, probeView } from "../lib/status";
import type { StateView } from "../lib/status";
import { AccountDrawer } from "./AccountDrawer";
import { TokenBadge } from "./AccountKeyPanel";
import { HostDrawer } from "./HostDrawer";
import { OpenTerminalButton } from "./OpenTerminalButton";
import { NoteHint, ProbeStatus } from "./ProbeStatus";
import { StatusBadge } from "./StatusBadge";
import { AccountName, GroupHeaderRow, ManageAccountsButton } from "./TargetGroups";

/**
 * Column presets: "access" (Overview) shows how each host can be reached
 * and which of your keys it trusts; "management" (Hosts) shows where each
 * host comes from and how rossh logs in. Both list the same groups.
 */
export type HostTablePreset = "access" | "management";

/** A row's key: "h:<host ID>" or "a:<account ID>". */
type RowKey = string;

const hostKey = (id: string): RowKey => `h:${id}`;
const accountKey = (id: string): RowKey => `a:${id}`;

/**
 * HostTable lists the inventory hosts and the Git hosting and cloud accounts
 * in one table with a filter, grouped into servers (from ~/.ssh/config and
 * added in rossh), cloud servers (discovered from cloud accounts) and
 * accounts, each group under a header row; empty groups are hidden. Clicking
 * a row (or pressing Enter on it) opens its detail drawer; ArrowUp and
 * ArrowDown then move through the rows in the order shown, across groups.
 */
export function HostTable({ preset }: { preset: HostTablePreset }) {
  const { hosts, results, keys, probing, notes, accounts, accountKeys, accountKeysLoading, accountsError } = useData();
  const { navigate } = useRouter();
  const [query, setQuery] = useState("");
  const [openKey, setOpenKey] = useState<RowKey | null>(null);
  const rows = useRef(new Map<RowKey, HTMLTableRowElement>());
  const access = preset === "access";

  const shownHosts = useMemo(() => filterHosts(hosts, notes, query), [hosts, notes, query]);
  const shownAccounts = useMemo(() => filterAccounts(accounts, query), [accounts, query]);
  const groups = useMemo(() => groupHosts(shownHosts, (h) => h.id), [shownHosts]);
  // Every row in the order shown, for ArrowUp and ArrowDown.
  const order = useMemo<RowKey[]>(
    () => [...groups.flatMap((g) => g.items.map((h) => hostKey(h.id))), ...shownAccounts.map((v) => accountKey(v.account.id))],
    [groups, shownAccounts],
  );

  const openHost = openKey?.startsWith("h:") ? hosts.find((h) => hostKey(h.id) === openKey) : undefined;
  const openAccount = openKey?.startsWith("a:") ? accounts.find((v) => accountKey(v.account.id) === openKey) : undefined;
  const aliasOf = useCallback((id: string) => hosts.find((h) => h.id === id)?.alias ?? id, [hosts]);

  // A deleted host or account closes its drawer.
  useEffect(() => {
    if (openKey && !openHost && !openAccount) setOpenKey(null);
  }, [openKey, openHost, openAccount]);

  const openRef = useRef<RowKey | null>(null);
  openRef.current = openKey;
  const close = useCallback(() => {
    const key = openRef.current;
    setOpenKey(null);
    if (key) rows.current.get(key)?.focus();
  }, []);

  const toggle = (key: RowKey) => {
    if (openKey === key) close();
    else setOpenKey(key);
  };

  const move = useCallback(
    (delta: number) => {
      if (order.length === 0) return;
      const i = openKey ? order.indexOf(openKey) : -1;
      const next = i < 0 ? order[0] : order[Math.min(order.length - 1, Math.max(0, i + delta))];
      if (next === openKey) return;
      setOpenKey(next);
      const row = rows.current.get(next);
      row?.scrollIntoView({ block: "nearest" });
      // Keep keyboard focus on the table if that is where it was.
      if (row && document.activeElement instanceof HTMLTableRowElement && [...rows.current.values()].includes(document.activeElement)) {
        row.focus();
      }
    },
    [order, openKey],
  );

  const rowProps = (key: RowKey) => ({
    ref: (el: HTMLTableRowElement | null) => {
      if (el) rows.current.set(key, el);
      else rows.current.delete(key);
    },
    tabIndex: 0,
    "aria-selected": key === openKey,
    onClick: () => toggle(key),
    onKeyDown: (e: KeyboardEvent<HTMLTableRowElement>) => {
      if (e.target !== e.currentTarget) return;
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        toggle(key);
      }
    },
    className: `cursor-pointer align-top transition-colors outline-none focus-visible:bg-accent-50/50 dark:focus-visible:bg-accent-500/[0.06] ${
      key === openKey ? "bg-accent-50/70 dark:bg-accent-500/[0.08]" : "hover:bg-zinc-50/70 dark:hover:bg-zinc-800/30"
    }`,
  });

  const filtering = query.trim() !== "";
  const total = hosts.length + accounts.length;
  const shownTotal = shownHosts.length + shownAccounts.length;
  // An unreadable account list is said in the Accounts group, so it shows
  // even without accounts.
  const showAccounts = shownAccounts.length > 0 || (!!accountsError && !filtering);
  const COLS = 5;

  return (
    <>
      <div className="mb-3 flex items-center gap-3">
        <div className="relative">
          <Search size={13} className="pointer-events-none absolute top-1/2 left-2.5 -translate-y-1/2 text-zinc-400" aria-hidden />
          <input
            className="field-input h-8 w-72 pl-7 text-[13px]"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter by alias, address, user, note or account"
            aria-label="Filter hosts and accounts"
            spellCheck={false}
          />
        </div>
        <span className="text-[12.5px] text-zinc-500 tabular-nums dark:text-zinc-400">
          {filtering ? `${shownTotal} of ${total}` : targetsLabel(hosts.length, accounts.length)}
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
              <th className="px-5 py-2.5 font-medium">{accounts.length > 0 ? "Name" : "Host"}</th>
              {access ? (
                <>
                  <th className="px-3 py-2.5 font-medium">Status</th>
                  <th className="px-3 py-2.5 font-medium">Signed in with</th>
                  <th className="px-3 py-2.5 font-medium">{accounts.length > 0 ? "Your keys there" : "Your keys on host"}</th>
                </>
              ) : (
                <>
                  <th className="px-3 py-2.5 font-medium">Source</th>
                  <th className="px-3 py-2.5 font-medium">{accounts.length > 0 ? "Login or address" : "Login"}</th>
                  <th className="px-3 py-2.5 font-medium">{accounts.length > 0 ? "Note or SSH keys" : "Note"}</th>
                </>
              )}
              <th className="px-2 py-2.5">
                <span className="sr-only">Actions</span>
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/70">
            {groups.map((g) => (
              <Fragment key={g.group}>
                <GroupHeaderRow label={GROUP_LABELS[g.group]} count={g.items.length} cols={COLS} />
                {g.items.map((h) => {
                  const r = results[h.id];
                  const note = notes[h.id] ?? "";
                  return (
                    <tr key={h.id} {...rowProps(hostKey(h.id))}>
                      <td className="px-5 py-3">
                        <HostCell host={h} result={r} probing={probing} note={note} access={access} aliasOf={aliasOf} />
                      </td>
                      {access ? (
                        <>
                          <td className="px-3 py-3">
                            <ProbeStatus result={r} probing={probing} note={note} lines={2} tooltips={false} />
                          </td>
                          <td className="px-3 py-3">
                            {r?.authedWith ? <span className="chip max-w-full truncate">{keyName(r.authedWith, keys)}</span> : <Dash />}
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
              </Fragment>
            ))}
            {showAccounts && (
              <>
                <GroupHeaderRow
                  label={GROUP_LABELS.accounts}
                  count={shownAccounts.length}
                  cols={COLS}
                  aside={<ManageAccountsButton onClick={() => navigate({ page: "settings" })} />}
                />
                {accountsError && (
                  <tr>
                    <td colSpan={COLS} className="selectable px-5 py-3 text-[12.5px] break-words text-rose-700 dark:text-rose-400">
                      Could not read your accounts: {accountsError}
                    </td>
                  </tr>
                )}
                {shownAccounts.map((v) => (
                  <tr key={v.account.id} {...rowProps(accountKey(v.account.id))}>
                    <AccountCells view={v} list={accountKeys[v.account.id]} loading={accountKeysLoading} access={access} keys={keys} />
                  </tr>
                ))}
              </>
            )}
            {shownTotal === 0 && (
              <tr>
                <td colSpan={COLS} className="px-5 py-8 text-center text-[13px] text-zinc-500 dark:text-zinc-400">
                  {filtering ? <>No hosts or accounts match &ldquo;{query.trim()}&rdquo;.</> : "No hosts yet."}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {openHost && <HostDrawer host={openHost} onClose={close} onMove={move} />}
      {openAccount && <AccountDrawer view={openAccount} onClose={close} onMove={move} />}
    </>
  );
}

/**
 * accountListView is the status of an account's key listing, for the
 * access columns: whether rossh can see its keys.
 */
function accountListView(v: AccountView, list: AccountKeyList | undefined, loading: boolean): StateView {
  if (v.token === "none") return { label: "Token needed", tone: "warn", icon: "key" };
  if (list?.error) return { label: "List failed", tone: "error", icon: "x" };
  if (list) return { label: "Listed", tone: "ok", icon: "check" };
  return loading ? { label: "Listing", tone: "progress", icon: "spinner" } : { label: "Not listed", tone: "muted", icon: "dot" };
}

/**
 * AccountCells are the cells of an account row, in the columns of the
 * preset. Management: provider and name, kind, address, then the SSH keys
 * (or why they could not be listed) and the token state. Access: provider
 * and name with the address, the listing status, and which of your keys
 * the account holds.
 */
function AccountCells({
  view: v,
  list,
  loading,
  access,
  keys,
}: {
  view: AccountView;
  list?: AccountKeyList;
  loading: boolean;
  access: boolean;
  keys: LocalKey[];
}) {
  const a = v.account;
  const noToken = v.token === "none";
  const address = (
    <div className={`selectable truncate text-[12.5px] text-zinc-500 dark:text-zinc-400 ${a.provider === "aws" ? "" : "font-mono"}`} title={accountHost(a)}>
      {accountHost(a)}
    </div>
  );
  const listError = list?.error && !noToken && (
    <div className="mt-0.5 line-clamp-2 text-[12px] break-words text-rose-700 dark:text-rose-400" title={list.error}>
      Could not list its keys: {list.error}
    </div>
  );

  if (access) {
    const local = list && !list.error ? list.keys.filter((k) => keys.some((l) => l.fingerprint === k.fingerprint)) : [];
    const others = list && !list.error ? list.keys.length - local.length : 0;
    return (
      <>
        <td className="px-5 py-3">
          <AccountName provider={a.provider} name={a.name} />
          {address}
        </td>
        <td className="px-3 py-3">
          <StatusBadge view={accountListView(v, list, loading)} />
          {listError}
        </td>
        <td className="px-3 py-3">
          <Dash />
        </td>
        <td className="px-3 py-3">
          {list && !list.error && (local.length > 0 || others > 0) ? (
            <div className="flex flex-wrap gap-1">
              {local.map((k) => (
                <span key={k.id} className="chip">
                  {keyName(k.fingerprint, keys)}
                </span>
              ))}
              {others > 0 && (
                <span className="inline-flex h-6 items-center rounded-md px-1.5 text-[11.5px] text-zinc-500 dark:text-zinc-400">+{others} other</span>
              )}
            </div>
          ) : (
            <Dash />
          )}
        </td>
        <td className="px-2 py-2.5" />
      </>
    );
  }

  return (
    <>
      <td className="px-5 py-3">
        <AccountName provider={a.provider} name={a.name} />
      </td>
      <td className="px-3 py-3">
        <span className="chip font-mono text-[11.5px]">{isCloud(a.provider) ? "cloud" : "git"}</span>
      </td>
      <td className="px-3 py-3">{address}</td>
      <td className="px-3 py-3 text-[12.5px]">
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
          {noToken ? null : list?.error ? null : list ? (
            <span className="text-zinc-700 dark:text-zinc-300">{plural(list.keys.length, "SSH key")}</span>
          ) : (
            <span className="text-zinc-400 dark:text-zinc-500">{loading ? "Listing…" : "Not listed yet"}</span>
          )}
          <TokenBadge view={v} />
        </div>
        {listError}
      </td>
      <td className="px-2 py-2.5" />
    </>
  );
}

/** filterAccounts keeps the accounts whose name, provider or address contain the query. */
function filterAccounts(accounts: AccountView[], query: string): AccountView[] {
  const q = query.trim().toLowerCase();
  if (!q) return accounts;
  return accounts.filter((v) =>
    [holderLabel(v.account), providerInfo(v.account.provider).label, accountHost(v.account), v.sshEndpoint, v.account.username].some((s) =>
      (s ?? "").toLowerCase().includes(q),
    ),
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

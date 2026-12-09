import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { FormEvent } from "react";
import { ChevronDown, CircleExclamationPoint, Clock, Info, KeyRound, LoaderCircle, RefreshCw, ScanSearch, Search, ShieldX, Trash, UserPlus } from "lucide-react";
import * as api from "../lib/api";
import type { AuditHost, AuditKey, AuditReport, Job } from "../lib/api";
import { classView, filterAndSort, normalizeFingerprint, skipHint } from "../lib/audit";
import type { AuditFilter, AuditSort } from "../lib/audit";
import { useData } from "../lib/data";
import { formatTime, keyTypeLabel, plural, shortFingerprint, tildePath } from "../lib/format";
import { useRouter } from "../lib/router";
import { EmptyState } from "../components/EmptyState";
import { Checkbox } from "../components/HostPicker";
import { Banner } from "../components/JobDetail";
import { ExpiryChip } from "../components/ExpiryChip";
import { CopyButton } from "../components/KeyCard";
import { PageHeader } from "../components/Layout";
import { RemoveDialog } from "../components/RemoveDialog";
import { StatusBadge } from "../components/StatusBadge";

interface Removal {
  key: AuditKey;
  hostIds: string[];
  everywhere: boolean;
}

/**
 * Audit lists every key found in authorized_keys by the latest scan, grouped
 * by key, with whose key it is. Keys can be removed from selected hosts or
 * revoked everywhere; the job then shows in History.
 */
export function Audit() {
  const data = useData();
  const { navigate } = useRouter();
  const [report, setReport] = useState<AuditReport | null>(null);
  const [error, setError] = useState("");
  const [filter, setFilter] = useState<AuditFilter>("all");
  const [sort, setSort] = useState<AuditSort>("most");
  const [query, setQuery] = useState("");
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [selection, setSelection] = useState<Record<string, string[]>>({});
  const [removal, setRemoval] = useState<Removal | null>(null);
  const [paste, setPaste] = useState("");
  const [pasteError, setPasteError] = useState("");

  const load = useCallback(async () => {
    try {
      setReport(await api.audit());
      setError("");
    } catch (err) {
      setError(api.errorMessage(err));
    }
  }, []);

  // The report is built from the probe results, so follow them.
  useEffect(() => {
    void load();
  }, [load, data.results, data.probing, data.keys]);

  // A removal or grant changes the hosts' files: scan again when one ends.
  const running = useRef<Set<string>>(new Set());
  const { rescan } = data;
  useEffect(
    () =>
      api.onEvent<Job | null>(api.EVENTS.jobUpdate, (j) => {
        if (!j || (j.kind !== "remove" && j.kind !== "grant")) return;
        if (j.state === "running") {
          running.current.add(j.id);
        } else if (running.current.delete(j.id)) {
          void rescan();
        }
      }),
    [rescan],
  );

  const keys = useMemo(() => report?.keys ?? [], [report]);
  const shown = useMemo(() => filterAndSort(keys, filter, sort, query), [keys, filter, sort, query]);
  const unknownCount = keys.filter((k) => k.class === "unknown").length;
  const unread = report?.unread ?? [];
  const checking = data.probing || !!report?.probing;

  const toggleExpanded = (fp: string) =>
    setExpanded((s) => {
      const next = new Set(s);
      if (next.has(fp)) next.delete(fp);
      else next.add(fp);
      return next;
    });
  const toggleHost = (fp: string, id: string) =>
    setSelection((s) => {
      const cur = s[fp] ?? [];
      return { ...s, [fp]: cur.includes(id) ? cur.filter((x) => x !== id) : [...cur, id] };
    });

  const revoke = (k: AuditKey) => setRemoval({ key: k, hostIds: k.hosts.map((h) => h.hostId), everywhere: true });

  const findPasted = (e: FormEvent) => {
    e.preventDefault();
    setPasteError("");
    const fp = normalizeFingerprint(paste);
    if (!fp) {
      setPasteError("Paste a SHA256 fingerprint, such as the output of ssh-keygen -lf key.pub.");
      return;
    }
    const k = keys.find((x) => x.fingerprint === fp);
    if (!k) {
      setPasteError(
        checking
          ? `No host checked so far has ${shortFingerprint(fp)}. The scan is still running.`
          : `No scanned host has ${shortFingerprint(fp)} in its authorized_keys.${unread.length > 0 ? ` ${plural(unread.length, "host")} could not be checked.` : ""}`,
      );
      return;
    }
    setPaste("");
    revoke(k);
  };

  return (
    <>
      <PageHeader
        title="Audit"
        subtitle="Every key in authorized_keys on your servers, grouped by key."
        actions={
          <>
            <button type="button" className="btn-secondary" onClick={() => void data.rescan()} disabled={checking}>
              {checking ? <LoaderCircle size={14} className="animate-spin" aria-hidden /> : <RefreshCw size={14} aria-hidden />}
              {checking ? "Scanning" : "Rescan"}
            </button>
            <button type="button" className="btn-primary" onClick={() => navigate({ page: "grant" })}>
              <UserPlus size={14} aria-hidden />
              Grant access
            </button>
          </>
        }
      />

      {error && (
        <div className="mb-5">
          <Banner tone="error" icon={<CircleExclamationPoint size={18} aria-hidden />} title="Could not build the audit">
            {error}
          </Banner>
        </div>
      )}

      <form className="card mb-5 p-5" onSubmit={findPasted}>
        <div className="flex items-start gap-3">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-rose-50 text-rose-600 ring-1 ring-rose-200 dark:bg-rose-500/10 dark:text-rose-400 dark:ring-rose-400/20">
            <ShieldX size={17} aria-hidden />
          </div>
          <div className="min-w-0 flex-1">
            <h2 className="font-semibold text-zinc-900 dark:text-zinc-100">Revoke a key everywhere</h2>
            <p className="mt-0.5 text-[12.5px] text-zinc-500 dark:text-zinc-400">
              Paste a key&apos;s fingerprint to select every host that trusts it. You confirm the hosts before anything changes.
            </p>
            <div className="mt-3 flex gap-2">
              <input
                className="field-input font-mono text-[13px]"
                value={paste}
                onChange={(e) => {
                  setPaste(e.target.value);
                  setPasteError("");
                }}
                placeholder="SHA256:…"
                spellCheck={false}
                aria-label="Key fingerprint"
              />
              <button type="submit" className="btn-primary h-9" disabled={paste.trim() === ""}>
                <Search size={14} aria-hidden />
                Find hosts
              </button>
            </div>
            {pasteError && <p className="mt-2 text-[12.5px] text-rose-700 dark:text-rose-400">{pasteError}</p>}
          </div>
        </div>
      </form>

      <div className="mb-3 flex flex-wrap items-center gap-3">
        <div className="inline-flex rounded-lg bg-zinc-100 p-0.5 ring-1 ring-zinc-200/80 dark:bg-zinc-800/60 dark:ring-zinc-700/60" role="tablist">
          {(
            [
              ["all", `All keys (${keys.length})`],
              ["unknown", `Unknown only (${unknownCount})`],
            ] as const
          ).map(([f, label]) => (
            <button
              key={f}
              type="button"
              role="tab"
              aria-selected={filter === f}
              onClick={() => setFilter(f)}
              className={`h-7 rounded-md px-2.5 text-[12.5px] font-medium transition-colors ${
                filter === f
                  ? "bg-white text-zinc-900 shadow-[0_1px_2px_rgba(0,0,0,0.06)] dark:bg-zinc-700 dark:text-zinc-50"
                  : "text-zinc-600 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-100"
              }`}
            >
              {label}
            </button>
          ))}
        </div>
        <input
          className="field-input h-8 w-56 text-[13px]"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Filter by comment, host or fingerprint"
          aria-label="Filter keys"
        />
        <select className="field-input h-8 w-auto text-[13px]" value={sort} onChange={(e) => setSort(e.target.value as AuditSort)} aria-label="Sort">
          <option value="most">Most hosts first</option>
          <option value="fewest">Fewest hosts first</option>
        </select>
        <span className="ml-auto text-[12.5px] text-zinc-500 dark:text-zinc-400">
          {checking ? (
            <span className="inline-flex items-center gap-1.5">
              <LoaderCircle size={12} className="animate-spin" aria-hidden /> Checking hosts
            </span>
          ) : report ? (
            <>
              {plural(report.scanned, "host")} scanned
              {data.lastProbe && <> at {formatTime(data.lastProbe)}</>}
            </>
          ) : null}
        </span>
      </div>

      {unread.length > 0 && !checking && (
        <div className="mb-4 flex items-start gap-2.5 rounded-lg border border-zinc-200 bg-zinc-50 px-4 py-2.5 text-[12.5px] text-zinc-600 dark:border-zinc-800 dark:bg-zinc-900/60 dark:text-zinc-400">
          <Info size={14} className="mt-0.5 shrink-0" aria-hidden />
          <span>
            {plural(unread.length, "host")} could not be checked, so {unread.length === 1 ? "its" : "their"} keys are not listed:{" "}
            {unread.map((u, i) => (
              <span key={u.hostId} title={u.reason || undefined}>
                <span className="font-medium text-zinc-800 dark:text-zinc-200">{u.alias}</span>
                {i < unread.length - 1 ? ", " : ""}
              </span>
            ))}
            .
          </span>
        </div>
      )}

      {report === null ? (
        <div className="card flex items-center justify-center gap-2 py-16 text-[13px] text-zinc-500 dark:text-zinc-400">
          <LoaderCircle size={15} className="animate-spin" aria-hidden /> Loading…
        </div>
      ) : shown.length === 0 ? (
        <div className="card">
          <EmptyState icon={ScanSearch} title={keys.length === 0 ? (checking ? "Checking hosts" : "No keys found") : "No matching keys"}>
            {keys.length === 0
              ? checking
                ? "Keys appear here as each host is checked."
                : "No host that rossh could check has keys in authorized_keys."
              : filter === "unknown" && !query
                ? "Every key on your hosts is one of yours."
                : "Try another filter."}
          </EmptyState>
        </div>
      ) : (
        <div className="space-y-3">
          {shown.map((k) => (
            <KeyGroup
              key={k.fingerprint}
              auditKey={k}
              open={expanded.has(k.fingerprint)}
              selected={selection[k.fingerprint] ?? []}
              onToggleOpen={() => toggleExpanded(k.fingerprint)}
              onToggleHost={(id) => toggleHost(k.fingerprint, id)}
              onSelectAll={(ids) => setSelection((s) => ({ ...s, [k.fingerprint]: ids }))}
              onRemoveSelected={() => setRemoval({ key: k, hostIds: selection[k.fingerprint] ?? [], everywhere: false })}
              onRemoveExpired={() => setRemoval({ key: k, hostIds: k.hosts.filter((h) => h.expired).map((h) => h.hostId), everywhere: false })}
              onRevoke={() => revoke(k)}
              onOpenJob={(id) => navigate({ page: "history", jobId: id })}
            />
          ))}
        </div>
      )}

      {removal && (
        <RemoveDialog
          auditKey={removal.key}
          initialSelected={removal.hostIds}
          everywhere={removal.everywhere}
          localKey={data.keys.find((lk) => lk.fingerprint === removal.key.fingerprint)}
          onRotateInstead={(keyPath) => navigate({ page: "rotate", keyPath })}
          onStarted={(id) => navigate({ page: "history", jobId: id })}
          onClose={() => setRemoval(null)}
        />
      )}
    </>
  );
}

function KeyGroup({
  auditKey: k,
  open,
  selected,
  onToggleOpen,
  onToggleHost,
  onSelectAll,
  onRemoveSelected,
  onRemoveExpired,
  onRevoke,
  onOpenJob,
}: {
  auditKey: AuditKey;
  open: boolean;
  selected: string[];
  onToggleOpen: () => void;
  onToggleHost: (id: string) => void;
  onSelectAll: (ids: string[]) => void;
  onRemoveSelected: () => void;
  onRemoveExpired: () => void;
  onRevoke: () => void;
  onOpenJob: (id: string) => void;
}) {
  const sel = new Set(selected.filter((id) => k.hosts.some((h) => h.hostId === id)));
  const comment = k.comments.join(", ");
  const expiredHosts = k.hosts.filter((h) => h.expired).length;
  const panelId = `audit-${k.fingerprint}`;

  return (
    <article className="card overflow-hidden">
      <div className="flex items-start gap-4 px-5 py-4">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <StatusBadge view={classView(k)} />
            <span className="text-[12.5px] text-zinc-500 dark:text-zinc-400">
              {keyTypeLabel(k.type)}
              {k.bits > 0 && k.type !== "ed25519" ? ` ${k.bits}` : ""}
            </span>
            <span className="inline-flex items-center gap-0.5 font-mono text-[12.5px] text-zinc-700 dark:text-zinc-300" title={k.fingerprint}>
              {shortFingerprint(k.fingerprint)}
              <CopyButton text={k.fingerprint} label="Copy fingerprint" />
            </span>
            {k.expires && <ExpiryChip expires={k.expires} expired={k.expired} />}
            {!k.expires && expiredHosts > 0 && <ExpiryChip expires="" expired label={`expired on ${plural(expiredHosts, "host")}`} />}
          </div>
          <div className="mt-1 truncate font-mono text-[13.5px] text-zinc-900 dark:text-zinc-100" title={comment || undefined}>
            {comment || <span className="font-sans text-zinc-400 dark:text-zinc-500">No comment</span>}
          </div>
          <div className="mt-0.5 text-[12.5px] text-zinc-500 dark:text-zinc-400">
            {k.class === "yours" && (
              <span className="inline-flex items-center gap-1">
                <KeyRound size={12} aria-hidden /> <span className="font-mono">{tildePath(k.localPath)}</span>
              </span>
            )}
            {k.class === "yours_elsewhere" && (
              <span>
                Was <span className="font-mono">{tildePath(k.formerPath)}</span> until a{" "}
                <button type="button" className="underline decoration-dotted underline-offset-2 hover:text-zinc-800 dark:hover:text-zinc-200" onClick={() => onOpenJob(k.formerJobId)}>
                  rotation
                </button>{" "}
                replaced it
              </span>
            )}
            {k.class === "unknown" && !k.grantJobId && <span>Not a key on this computer, and not one rossh has rotated</span>}
            {k.grantJobId && (
              <span className={k.class !== "unknown" ? "ml-2" : ""}>
                <UserPlus size={12} className="mr-1 inline align-[-2px]" aria-hidden />
                Granted by rossh{k.grantLabel ? `: ${k.grantLabel}` : ""}{" "}
                <button
                  type="button"
                  className="underline decoration-dotted underline-offset-2 hover:text-zinc-800 dark:hover:text-zinc-200"
                  onClick={() => onOpenJob(k.grantJobId)}
                >
                  view grant
                </button>
              </span>
            )}
          </div>
          {k.options.length > 0 && (
            <div className="mt-2 flex flex-wrap gap-1">
              {k.options.map((o) => (
                <span key={o} className="chip max-w-full truncate" title={o}>
                  {o}
                </span>
              ))}
            </div>
          )}
        </div>
        <div className="flex shrink-0 flex-col items-end gap-2">
          <div className="flex items-center gap-2">
            <button
              type="button"
              className="btn-secondary text-rose-700 hover:text-rose-800 dark:text-rose-400 dark:hover:text-rose-300"
              onClick={onRevoke}
            >
              <ShieldX size={14} aria-hidden />
              Revoke everywhere
            </button>
            <button type="button" className="btn-ghost" onClick={onToggleOpen} aria-expanded={open} aria-controls={panelId}>
              {plural(k.hosts.length, "host")}
              <ChevronDown size={14} className={`transition-transform ${open ? "rotate-180" : ""}`} aria-hidden />
            </button>
          </div>
          {!open && (
            <div className="max-w-xs truncate text-right text-[12px] text-zinc-500 dark:text-zinc-400" title={k.hosts.map((h) => h.alias).join(", ")}>
              {k.hosts.map((h) => h.alias).join(", ")}
            </div>
          )}
        </div>
      </div>

      {open && (
        <div id={panelId} className="border-t border-zinc-200/80 dark:border-zinc-800">
          <div className="flex items-center justify-between gap-4 bg-zinc-50/70 px-5 py-2 dark:bg-zinc-900">
            <span className="text-[12.5px] font-medium text-zinc-600 dark:text-zinc-400">
              {sel.size} of {plural(k.hosts.length, "host")} selected
            </span>
            <div className="flex items-center gap-1">
              <button type="button" className="btn-ghost h-7 px-2 text-[12.5px]" onClick={() => onSelectAll(k.hosts.map((h) => h.hostId))}>
                All
              </button>
              <button type="button" className="btn-ghost h-7 px-2 text-[12.5px]" onClick={() => onSelectAll([])} disabled={sel.size === 0}>
                None
              </button>
              {expiredHosts > 0 && (
                <button type="button" className="btn-secondary ml-2 h-7 px-2.5 text-[12.5px]" onClick={onRemoveExpired}>
                  <Clock size={13} aria-hidden />
                  Remove where expired
                </button>
              )}
              <button type="button" className="btn-secondary ml-2 h-7 px-2.5 text-[12.5px]" onClick={onRemoveSelected} disabled={sel.size === 0}>
                <Trash size={13} aria-hidden />
                Remove from selected hosts
              </button>
            </div>
          </div>
          <ul className="divide-y divide-zinc-100 dark:divide-zinc-800/70">
            {k.hosts.map((h) => (
              <HostLine key={h.hostId} host={h} checked={sel.has(h.hostId)} onToggle={() => onToggleHost(h.hostId)} />
            ))}
          </ul>
        </div>
      )}
    </article>
  );
}

function HostLine({ host: h, checked, onToggle }: { host: AuditHost; checked: boolean; onToggle: () => void }) {
  const hint = skipHint(h);
  return (
    <li>
      <label
        className={`flex cursor-pointer items-start gap-4 px-5 py-2.5 transition-colors hover:bg-zinc-50/70 dark:hover:bg-zinc-800/30 ${
          checked ? "bg-accent-50/40 dark:bg-accent-500/[0.04]" : ""
        }`}
      >
        <input type="checkbox" className="sr-only" checked={checked} onChange={onToggle} />
        <span className="mt-0.5">
          <Checkbox checked={checked} disabled={false} />
        </span>
        <span className="w-48 min-w-0 shrink-0">
          <span className="block truncate font-medium text-zinc-900 dark:text-zinc-100">{h.alias}</span>
          <span className="block truncate font-mono text-[12px] text-zinc-500 dark:text-zinc-400">{h.endpoint}</span>
        </span>
        <span className="min-w-0 flex-1 text-[12.5px] text-zinc-600 dark:text-zinc-400">
          <span className="flex flex-wrap items-center gap-1.5">
            {h.authedWith && <span className="chip font-sans">rossh signs in with this key</span>}
            {h.expires && <ExpiryChip expires={h.expires} expired={h.expired} />}
            {h.lines > 1 && <span>{h.lines} lines</span>}
            {h.options.map((o) => (
              <span key={o} className="chip max-w-full truncate" title={o}>
                {o}
              </span>
            ))}
            <span className="text-zinc-400 dark:text-zinc-500">{plural(h.otherKeys, "other key")} in the file</span>
          </span>
          {hint && (
            <span className="mt-0.5 block text-amber-700 dark:text-amber-400" title={h.unsupported || undefined}>
              {hint}
            </span>
          )}
        </span>
      </label>
    </li>
  );
}

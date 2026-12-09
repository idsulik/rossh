import { useCallback, useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import { createPortal } from "react-dom";
import { ChevronRight, ExternalLink, LoaderCircle, Pencil, RefreshCw, RotateCw, Trash, UserPlus, X } from "lucide-react";
import * as api from "../lib/api";
import type { AuditKey, AuditReport, ConfigLocation, Host, HostJob, Job, KeyEntry, ManualHost } from "../lib/api";
import { providerInfo } from "../lib/accounts";
import { classView } from "../lib/audit";
import { useData } from "../lib/data";
import { formatDate, keyName, keyTypeLabel, loginLabel, shortFingerprint, tildePath } from "../lib/format";
import { expiryOf } from "../lib/grant";
import { jobTitle } from "../lib/jobs";
import { useRouter } from "../lib/router";
import { hostStateView, isConnectionFailure, probeView } from "../lib/status";
import { DeleteHost, HostForm, MANUAL_PREFIX } from "./HostForm";
import { Dash, SourceChip } from "./HostTable";
import { ExpiryChip } from "./ExpiryChip";
import { CopyButton } from "./KeyCard";
import { useDrawerSlot } from "./Layout";
import { NoteEditor } from "./NoteEditor";
import { OpenTerminalButton } from "./OpenTerminalButton";
import { RemoveDialog } from "./RemoveDialog";
import { StatusBadge } from "./StatusBadge";
import { useToast } from "./Toasts";

/**
 * HostDrawer shows everything rossh knows about one host in a panel right
 * of the page, which stays usable. Escape closes it; ArrowUp and ArrowDown
 * move to the previous and next host of the table (onMove).
 */
export function HostDrawer({ host, onClose, onMove }: { host: Host; onClose: () => void; onMove: (delta: number) => void }) {
  const slot = useDrawerSlot();
  const panel = useRef<HTMLElement>(null);

  // Move focus into the drawer when it opens.
  useEffect(() => {
    panel.current?.focus();
  }, []);

  // Moving to another host re-renders the body; keep focus in the drawer
  // if the focused element went away with it.
  useEffect(() => {
    if (document.activeElement === document.body) panel.current?.focus();
  }, [host.id]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.defaultPrevented || e.altKey || e.metaKey || e.ctrlKey) return;
      // A dialog over the page handles its own keys.
      if (document.querySelector('[aria-modal="true"]')) return;
      const t = e.target instanceof HTMLElement ? e.target : null;
      if (t?.closest("input, textarea, select, [contenteditable='true']")) return;
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
      } else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        e.preventDefault();
        onMove(e.key === "ArrowDown" ? 1 : -1);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose, onMove]);

  if (!slot) return null;

  return createPortal(
    <aside
      ref={panel}
      role="dialog"
      aria-label={`Details for ${host.alias}`}
      tabIndex={-1}
      className="flex h-full w-[420px] max-w-[90vw] animate-fade-in flex-col border-l border-zinc-200 bg-white shadow-2xl shadow-zinc-900/15 outline-none dark:border-zinc-800 dark:bg-zinc-900 dark:shadow-black/50"
    >
      <header className="flex items-start gap-3 border-b border-zinc-200/80 px-5 pt-5 pb-4 dark:border-zinc-800">
        <div className="min-w-0 flex-1">
          <h2 className="truncate text-[16px] font-semibold text-zinc-900 dark:text-zinc-50">{host.alias}</h2>
          <p className="selectable truncate font-mono text-[12.5px] text-zinc-500 dark:text-zinc-400">{loginLabel(host.config)}</p>
        </div>
        <button type="button" className="btn-icon shrink-0" onClick={onClose} aria-label="Close details">
          <X size={16} />
        </button>
      </header>
      <div className="min-h-0 flex-1 overflow-y-auto">
        <DrawerBody key={host.id} host={host} onClose={onClose} />
      </div>
      <footer className="border-t border-zinc-200/80 px-5 py-2 text-[11.5px] text-zinc-400 dark:border-zinc-800 dark:text-zinc-500">
        <kbd className="font-sans">↑</kbd> <kbd className="font-sans">↓</kbd> previous / next host · <kbd className="font-sans">Esc</kbd> close
      </footer>
    </aside>,
    slot,
  );
}

function DrawerBody({ host, onClose }: { host: Host; onClose: () => void }) {
  const data = useData();
  const { navigate } = useRouter();
  const toast = useToast();
  const r = data.results[host.id];
  const note = data.notes[host.id] ?? "";
  const manual = host.source === api.Source.SourceManual;
  const config = host.source === api.Source.SourceConfig;

  const [location, setLocation] = useState<ConfigLocation | undefined>();
  const [editing, setEditing] = useState<ManualHost | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [rechecking, setRechecking] = useState(false);
  const [recheckError, setRecheckError] = useState("");

  useEffect(() => {
    if (!config) return;
    let live = true;
    api.configLocations().then(
      (locs) => live && setLocation(locs[host.id]),
      () => undefined,
    );
    return () => {
      live = false;
    };
  }, [config, host.id]);

  const recheck = async () => {
    setRechecking(true);
    setRecheckError("");
    try {
      await data.recheckHost(host.id);
    } catch (err) {
      setRecheckError(api.errorMessage(err));
    } finally {
      setRechecking(false);
    }
  };

  const openInEditor = async () => {
    try {
      await api.openHostInEditor(host.id);
      if (data.demo) {
        const where = location ? `${tildePath(location.file)}${location.line ? ` at line ${location.line}` : ""}` : "your SSH config";
        toast({ tone: "info", title: "Demo mode", body: `rossh would open ${where} in your text editor. Demo files are not real, so nothing was opened.` });
      }
    } catch (err) {
      toast({ tone: "error", title: `Could not open the config for ${host.alias}`, body: api.errorMessage(err) });
    }
  };

  const openEdit = async () => {
    try {
      const id = host.id.startsWith(MANUAL_PREFIX) ? host.id.slice(MANUAL_PREFIX.length) : host.id;
      const m = (await api.listManualHosts()).find((x) => x.ID === id);
      if (m) setEditing(m);
      else toast({ tone: "error", title: `Could not find ${host.alias}`, body: "The host may have been deleted. Reload the list." });
    } catch (err) {
      toast({ tone: "error", title: `Could not load ${host.alias}`, body: api.errorMessage(err) });
    }
  };

  // Rotate the key rossh signs in with here, if it is a local key. An
  // alias of another host is rotated through the original.
  const rotate = () => {
    const keyPath = data.keys.find((k) => k.fingerprint === r?.authedWith)?.privatePath;
    navigate({ page: "rotate", keyPath, hostId: host.duplicateOf || host.id });
  };
  // Grant access through the original of an alias.
  const grant = () => navigate({ page: "grant", hostId: host.duplicateOf || host.id });

  const c = host.config;
  const ids = c.IdentityFiles?.filter(Boolean) ?? [];
  const jump = c.ProxyJump?.filter(Boolean) ?? [];
  const checkedAt = data.checkedAt[host.id];
  const full = r?.error || r?.unsupported || "";
  const failed = isConnectionFailure(r);

  return (
    <div className="space-y-6 px-5 py-5">
      <div className="flex flex-wrap gap-2">
        <OpenTerminalButton hostId={host.id} alias={host.alias} labelled className="h-8 text-[12.5px]" />
        <button type="button" className="btn-secondary h-8 text-[12.5px]" onClick={rotate}>
          <RotateCw size={14} aria-hidden />
          Rotate on this host
        </button>
        <button type="button" className="btn-secondary h-8 text-[12.5px]" onClick={grant}>
          <UserPlus size={14} aria-hidden />
          Grant access to this host
        </button>
        {manual && (
          <>
            <button type="button" className="btn-secondary h-8 text-[12.5px]" onClick={() => void openEdit()}>
              <Pencil size={13} aria-hidden />
              Edit
            </button>
            <button
              type="button"
              className="btn-secondary h-8 text-[12.5px] text-rose-700 hover:text-rose-800 dark:text-rose-400 dark:hover:text-rose-300"
              onClick={() => setDeleting(true)}
            >
              <Trash size={13} aria-hidden />
              Delete
            </button>
          </>
        )}
      </div>

      <Section
        title="Access"
        aside={
          <button type="button" className="btn-ghost h-7 px-2 text-[12.5px]" onClick={() => void recheck()} disabled={rechecking || data.probing}>
            {rechecking ? <LoaderCircle size={13} className="animate-spin" aria-hidden /> : <RefreshCw size={13} aria-hidden />}
            {rechecking ? "Checking" : "Re-check"}
          </button>
        }
      >
        <div className="flex flex-wrap items-center gap-2">
          <StatusBadge view={rechecking ? { label: "Checking", tone: "progress", icon: "spinner" } : probeView(r, data.probing)} />
          {checkedAt && <span className="text-[12px] text-zinc-500 dark:text-zinc-400">Checked {formatDate(checkedAt.toISOString())}</span>}
        </div>
        {full && (
          <pre
            className={`selectable mt-2 rounded-lg px-3 py-2 font-mono text-[12px] leading-relaxed break-words whitespace-pre-wrap ${
              failed
                ? "bg-rose-50 text-rose-900 dark:bg-rose-500/10 dark:text-rose-200"
                : "bg-zinc-50 text-zinc-700 dark:bg-zinc-800/60 dark:text-zinc-300"
            }`}
          >
            {full}
          </pre>
        )}
        {recheckError && <p className="selectable mt-2 text-[12.5px] text-rose-700 dark:text-rose-400">{recheckError}</p>}
        <dl className="mt-3 grid grid-cols-[120px_minmax(0,1fr)] gap-x-3 gap-y-1.5 text-[12.5px]">
          <Row label="Signed in with">
            {r?.authedWith ? (
              <span className="inline-flex min-w-0 items-center gap-0.5">
                <span className="chip max-w-full truncate">{keyName(r.authedWith, data.keys)}</span>
                <CopyButton text={r.authedWith} label="Copy fingerprint" />
              </span>
            ) : (
              <Dash />
            )}
          </Row>
        </dl>
      </Section>

      <Section title="Connection">
        <dl className="grid grid-cols-[120px_minmax(0,1fr)] gap-x-3 gap-y-1.5 text-[12.5px]">
          <Row label="Alias" mono>
            {host.alias}
          </Row>
          <Row label="Host name" mono>
            {c.HostName || c.Alias}
          </Row>
          <Row label="User" mono>
            {c.User || <Dash />}
          </Row>
          <Row label="Port" mono>
            {c.Port || 22}
          </Row>
          <Row label={ids.length === 1 ? "Identity file" : "Identity files"} mono>
            {ids.length > 0 ? (
              <span className="block">
                {ids.map((p) => (
                  <span key={p} className="block truncate">
                    {tildePath(p)}
                  </span>
                ))}
                {c.IdentitiesOnly && <span className="font-sans text-zinc-400 dark:text-zinc-500">IdentitiesOnly</span>}
              </span>
            ) : (
              <Dash />
            )}
          </Row>
          <Row label="ProxyJump" mono>
            {jump.length > 0 ? jump.join(", ") : <Dash />}
          </Row>
          {c.ProxyCommand && (
            <Row label="ProxyCommand" mono>
              {c.ProxyCommand}
            </Row>
          )}
          {host.duplicateOf && (
            <Row label="Same server as" mono>
              {data.hosts.find((h) => h.id === host.duplicateOf)?.alias ?? host.duplicateOf}
            </Row>
          )}
          <Row label="Source">
            <SourceChip source={host.source} cloud={host.cloud} />
          </Row>
          {host.cloud && (
            <Row label="Cloud VM">
              <span className="selectable block truncate text-zinc-700 dark:text-zinc-300">
                {host.cloud.vmName}
                {host.cloud.region && <span className="text-zinc-500 dark:text-zinc-400"> · {host.cloud.region}</span>}
                <span className="text-zinc-500 dark:text-zinc-400"> · {host.cloud.accountName}</span>
              </span>
              <span className="block text-[12px] text-zinc-500 dark:text-zinc-400">
                Discovered in {providerInfo(host.cloud.provider).label}. The login user comes from the account's settings.
              </span>
            </Row>
          )}
          {(host.alsoIn ?? []).length > 0 && (
            <Row label="Also in">
              <span className="block">
                {(host.alsoIn ?? []).map((r) => (
                  <span key={`${r.accountId}/${r.vmId}`} className="block truncate text-zinc-700 dark:text-zinc-300">
                    {r.accountName || providerInfo(r.provider).label}{" "}
                    <span className="text-zinc-500 dark:text-zinc-400">
                      (VM {r.vmName}
                      {r.region ? `, ${r.region}` : ""})
                    </span>
                  </span>
                ))}
              </span>
            </Row>
          )}
          {config && (
            <Row label="Defined in">
              <span className="flex min-w-0 flex-col items-start gap-1">
                {location && (
                  <span className="flex min-w-0 max-w-full items-center gap-1">
                    <span className="selectable min-w-0 truncate font-mono text-zinc-700 dark:text-zinc-300">{tildePath(location.file)}</span>
                    {location.line > 0 && <span className="shrink-0 text-zinc-400 tabular-nums dark:text-zinc-500">line {location.line}</span>}
                    <CopyButton text={location.file} label="Copy path" />
                  </span>
                )}
                <button type="button" className="btn-ghost -ml-1.5 h-6 px-1.5 text-[12px]" onClick={() => void openInEditor()}>
                  <ExternalLink size={12} aria-hidden />
                  Open in editor
                </button>
              </span>
            </Row>
          )}
        </dl>
      </Section>

      <AuthorizedKeys host={host} entries={r?.keys ?? []} checked={!!r} failed={!!r && (!r.reachable || !!r.error)} authedWith={r?.authedWith ?? ""} />

      <Section title="Note">
        <div className="text-[12.5px]">
          <NoteEditor alias={host.alias} note={note} onSave={(n) => data.setNote(host.id, n)} />
        </div>
      </Section>

      <HostHistory hostId={host.id} />

      {editing && (
        <HostForm
          initial={editing}
          existingAliases={data.hosts.filter((h) => h.id !== host.id).map((h) => h.alias)}
          onClose={() => setEditing(null)}
          onSaved={async () => {
            setEditing(null);
            await data.reload();
          }}
        />
      )}
      {deleting && (
        <DeleteHost
          host={host}
          onClose={() => setDeleting(false)}
          onDeleted={async () => {
            setDeleting(false);
            onClose();
            await data.reload();
          }}
        />
      )}
    </div>
  );
}

/**
 * AuthorizedKeys lists the key lines of the host's authorized_keys from the
 * latest check, classified like the Audit screen, each removable through
 * the removal dialog.
 */
function AuthorizedKeys({
  host,
  entries,
  checked,
  failed,
  authedWith,
}: {
  host: Host;
  entries: KeyEntry[];
  checked: boolean;
  failed: boolean;
  authedWith: string;
}) {
  const data = useData();
  const { navigate } = useRouter();
  const [report, setReport] = useState<AuditReport | null>(null);
  const [removing, setRemoving] = useState<AuditKey | null>(null);

  // The audit is built from the probe results, so follow them.
  const result = data.results[host.id];
  useEffect(() => {
    let live = true;
    api.audit().then(
      (rep) => live && setReport(rep),
      () => live && setReport(null),
    );
    return () => {
      live = false;
    };
  }, [result, data.keys]);

  // The audit lists each server once, under its first alias.
  const target = host.duplicateOf || host.id;
  const now = new Date();
  const auditKey = (fp: string) => report?.keys.find((k) => k.fingerprint === fp);

  let body: ReactNode;
  if (!checked) {
    body = <Muted>{data.probing ? "Checking this host…" : "Not checked yet."}</Muted>;
  } else if (entries.length === 0) {
    body = <Muted>{failed ? "authorized_keys could not be read." : "No keys in authorized_keys."}</Muted>;
  } else {
    body = (
      <ul className="divide-y divide-zinc-100 rounded-lg ring-1 ring-zinc-200/80 dark:divide-zinc-800 dark:ring-zinc-800">
        {entries.map((e, i) => {
          const ak = auditKey(e.fingerprint);
          const ah = ak?.hosts.find((h) => h.hostId === target);
          const expiry = expiryOf(e.options, now);
          return (
            <li key={`${e.fingerprint}-${i}`} className="px-3 py-2.5">
              <div className="flex items-start gap-2">
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-1.5">
                    {ak && <StatusBadge view={classView(ak)} />}
                    <span className="text-[12px] text-zinc-500 dark:text-zinc-400">
                      {keyTypeLabel(e.type)}
                      {e.bits > 0 && e.type !== "ed25519" ? ` ${e.bits}` : ""}
                    </span>
                    {authedWith === e.fingerprint && <span className="chip text-[11px]">rossh signs in with this key</span>}
                    {expiry && <ExpiryChip expires={expiry.date} expired={expiry.expired} />}
                    {ak?.grantJobId && (
                      <span className="chip max-w-full truncate text-[11px]" title={ak.grantLabel || undefined}>
                        Granted by rossh{ak.grantLabel ? `: ${ak.grantLabel}` : ""}
                      </span>
                    )}
                  </div>
                  <div className="mt-1 truncate font-mono text-[12.5px] text-zinc-900 dark:text-zinc-100">
                    {e.comment || <span className="font-sans text-zinc-400 dark:text-zinc-500">No comment</span>}
                  </div>
                  <div className="flex min-w-0 items-center gap-0.5 font-mono text-[11.5px] text-zinc-500 dark:text-zinc-400">
                    <span className="selectable truncate">{shortFingerprint(e.fingerprint)}</span>
                    <CopyButton text={e.fingerprint} label="Copy fingerprint" />
                  </div>
                  {e.options && <div className="mt-1 truncate font-mono text-[11.5px] text-zinc-500 dark:text-zinc-400">{e.options}</div>}
                </div>
                <button
                  type="button"
                  className="btn-ghost h-7 shrink-0 px-2 text-[12px] text-rose-700 hover:text-rose-800 dark:text-rose-400 dark:hover:text-rose-300"
                  onClick={() => ak && ah && setRemoving({ ...ak, hosts: [ah] })}
                  disabled={!ak || !ah || data.probing}
                  aria-label={`Remove ${e.comment || shortFingerprint(e.fingerprint)} from ${host.alias}`}
                >
                  <Trash size={12} aria-hidden />
                  Remove from this host
                </button>
              </div>
            </li>
          );
        })}
      </ul>
    );
  }

  return (
    <Section title="authorized_keys" aside={entries.length > 0 ? <span className="text-[12px] text-zinc-400 tabular-nums dark:text-zinc-500">{entries.length} lines</span> : undefined}>
      {body}
      {removing && (
        <RemoveDialog
          auditKey={removing}
          initialSelected={removing.hosts.map((h) => h.hostId)}
          everywhere={false}
          localKey={data.keys.find((k) => k.fingerprint === removing.fingerprint)}
          onRotateInstead={(keyPath) => navigate({ page: "rotate", keyPath, hostId: target })}
          onStarted={(id) => navigate({ page: "history", jobId: id })}
          onClose={() => setRemoving(null)}
        />
      )}
    </Section>
  );
}

/** HostHistory lists the rotations, removals and grants that touched a host, newest first. */
function HostHistory({ hostId }: { hostId: string }) {
  const { navigate } = useRouter();
  const [jobs, setJobs] = useState<Job[] | null>(null);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    try {
      setJobs(await api.listJobs());
      setError("");
    } catch (err) {
      setError(api.errorMessage(err));
    }
  }, []);

  useEffect(() => {
    void load();
    return api.onEvent<Job | null>(api.EVENTS.jobUpdate, (j) => {
      if (!j) return;
      setJobs((prev) => {
        if (!prev) return prev;
        const i = prev.findIndex((x) => x.id === j.id);
        if (i < 0) return [j, ...prev];
        const next = prev.slice();
        next[i] = j;
        return next;
      });
    });
  }, [load]);

  const mine: { job: Job; hj: HostJob }[] = [];
  for (const job of jobs ?? []) {
    const hj = (job.hosts ?? []).find((h) => h.hostId === hostId);
    if (hj) mine.push({ job, hj });
  }
  mine.sort((a, b) => Date.parse(b.job.createdAt) - Date.parse(a.job.createdAt));

  return (
    <Section title="History">
      {error ? (
        <p className="selectable text-[12.5px] text-rose-700 dark:text-rose-400">{error}</p>
      ) : jobs === null ? (
        <Muted>Loading…</Muted>
      ) : mine.length === 0 ? (
        <Muted>No rotations, removals or grants have touched this host.</Muted>
      ) : (
        <ul className="divide-y divide-zinc-100 rounded-lg ring-1 ring-zinc-200/80 dark:divide-zinc-800 dark:ring-zinc-800">
          {mine.map(({ job, hj }) => (
            <li key={job.id}>
              <button
                type="button"
                className="flex w-full items-center gap-3 px-3 py-2.5 text-left transition-colors hover:bg-zinc-50/70 dark:hover:bg-zinc-800/30"
                onClick={() => navigate({ page: "history", jobId: job.id })}
              >
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-[12.5px] font-medium text-zinc-900 dark:text-zinc-100">{jobTitle(job)}</span>
                  <span className="block text-[12px] text-zinc-500 dark:text-zinc-400">{formatDate(job.createdAt)}</span>
                </span>
                <StatusBadge view={hostStateView(hj.state, hj.error)} />
                <ChevronRight size={14} className="shrink-0 text-zinc-400" aria-hidden />
              </button>
            </li>
          ))}
        </ul>
      )}
    </Section>
  );
}

function Section({ title, aside, children }: { title: string; aside?: ReactNode; children: ReactNode }) {
  return (
    <section>
      <div className="mb-2 flex min-h-7 items-center justify-between gap-3">
        <h3 className="text-[12px] font-semibold tracking-wide text-zinc-500 uppercase dark:text-zinc-400">{title}</h3>
        {aside}
      </div>
      {children}
    </section>
  );
}

function Row({ label, mono = false, children }: { label: string; mono?: boolean; children: ReactNode }) {
  return (
    <>
      <dt className="text-zinc-400 dark:text-zinc-500">{label}</dt>
      <dd className={`selectable min-w-0 break-words text-zinc-700 dark:text-zinc-300 ${mono ? "font-mono" : ""}`}>{children}</dd>
    </>
  );
}

function Muted({ children }: { children: ReactNode }) {
  return <p className="text-[12.5px] text-zinc-500 dark:text-zinc-400">{children}</p>;
}

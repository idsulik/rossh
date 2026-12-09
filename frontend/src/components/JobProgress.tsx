import type { ReactNode } from "react";
import { Check, CheckCheck, CircleMinus, CircleSlash, LoaderCircle, Pause, TriangleExclamationPoint, Undo2, X } from "lucide-react";
import type { HostJob, Job } from "../lib/api";
import { finishedCount, hostNote, hostOutcome, jobHosts, OUTCOME_ORDER, outcomeCounts } from "../lib/jobs";
import type { Outcome } from "../lib/jobs";
import { hostStateView } from "../lib/status";
import { StatusBadge } from "./StatusBadge";

/**
 * JobProgress lists the hosts of a job with their live state. It is
 * used while a job runs and on the result and History screens, where each row
 * can carry actions such as Retry and Rollback.
 */
export function JobProgress({
  job,
  live = false,
  actions,
}: {
  job: Job;
  /** Show the progress bar for a run in progress. */
  live?: boolean;
  actions?: (h: HostJob) => ReactNode;
}) {
  const hosts = jobHosts(job);
  const total = hosts.length;
  const finished = finishedCount(job);

  return (
    <div className="card overflow-hidden">
      {live && (
        <div className="border-b border-zinc-200/80 px-5 py-3.5 dark:border-zinc-800">
          <div className="flex items-center justify-between gap-4 text-[12.5px]">
            <span className="font-medium text-zinc-700 dark:text-zinc-300">
              {finished} of {total} {total === 1 ? "host" : "hosts"} finished
            </span>
            <OutcomeSummary job={job} />
          </div>
          <div className="mt-2.5 h-1.5 overflow-hidden rounded-full bg-zinc-100 dark:bg-zinc-800">
            <div
              className="h-full rounded-full bg-accent-500 transition-[width] duration-500 ease-out"
              style={{ width: `${total ? (finished / total) * 100 : 0}%` }}
            />
          </div>
        </div>
      )}
      <table className="w-full table-fixed border-collapse text-left">
        <colgroup>
          <col className="w-[27%]" />
          <col className="w-[17%]" />
          <col />
          {actions && <col className="w-[190px]" />}
        </colgroup>
        <thead>
          <tr className="border-b border-zinc-200/80 bg-zinc-50/70 text-[12px] font-medium text-zinc-500 dark:border-zinc-800 dark:bg-zinc-900 dark:text-zinc-400">
            <th className="px-5 py-2.5 font-medium">Host</th>
            <th className="px-3 py-2.5 font-medium">Status</th>
            <th className="px-3 py-2.5 font-medium">Details</th>
            {actions && (
              <th className="px-5 py-2.5 text-right font-medium">
                <span className="sr-only">Actions</span>
              </th>
            )}
          </tr>
        </thead>
        <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/70">
          {hosts.map((h) => (
            <HostRow key={h.hostId} host={h} kind={job.kind || "rotate"} actions={actions} />
          ))}
        </tbody>
      </table>
    </div>
  );
}

function HostRow({ host: h, kind, actions }: { host: HostJob; kind: string; actions?: (h: HostJob) => ReactNode }) {
  const view = hostStateView(h.state, h.error);
  const note = hostNote(h, kind);
  return (
    <tr className="align-top transition-colors hover:bg-zinc-50/70 dark:hover:bg-zinc-800/30">
      <td className="px-5 py-3">
        <div className="truncate font-medium text-zinc-900 dark:text-zinc-100">{h.alias}</div>
        <div className="selectable truncate font-mono text-[12px] text-zinc-500 dark:text-zinc-400" title={h.endpoint}>
          {h.endpoint}
        </div>
      </td>
      <td className="px-3 py-3">
        <StatusBadge view={view} />
      </td>
      <td className="px-3 py-3">
        {note && <div className="text-[13px] text-zinc-700 dark:text-zinc-300">{note}</div>}
        {h.error && (
          <div className="selectable mt-0.5 line-clamp-3 text-[12px] leading-snug break-words text-zinc-500 dark:text-zinc-400" title={h.error}>
            {h.error}
          </div>
        )}
        {h.backupPath && hostOutcome(h) !== "in_progress" && (
          <div className="mt-1 truncate text-[12px] text-zinc-400 dark:text-zinc-500" title={h.backupPath}>
            Backup: <span className="selectable font-mono">~/{h.backupPath}</span>
          </div>
        )}
      </td>
      {actions && (
        <td className="px-5 py-2.5">
          <div className="flex items-center justify-end gap-1.5">{actions(h)}</div>
        </td>
      )}
    </tr>
  );
}

const OUTCOME_META: Record<Outcome, { label: string; icon: typeof Check; className: string }> = {
  done: { label: "done", icon: Check, className: "text-emerald-600 dark:text-emerald-400" },
  present: { label: "already present", icon: CheckCheck, className: "text-emerald-600 dark:text-emerald-400" },
  different: { label: "different options", icon: TriangleExclamationPoint, className: "text-amber-600 dark:text-amber-400" },
  partial: { label: "partial", icon: TriangleExclamationPoint, className: "text-amber-600 dark:text-amber-400" },
  interrupted: { label: "interrupted", icon: Pause, className: "text-amber-600 dark:text-amber-400" },
  failed: { label: "failed", icon: X, className: "text-rose-600 dark:text-rose-400" },
  skipped: { label: "skipped", icon: CircleSlash, className: "text-zinc-500 dark:text-zinc-400" },
  unsupported: { label: "unsupported", icon: CircleMinus, className: "text-zinc-500 dark:text-zinc-400" },
  rolled_back: { label: "rolled back", icon: Undo2, className: "text-zinc-500 dark:text-zinc-400" },
  in_progress: { label: "in progress", icon: LoaderCircle, className: "text-accent-600 dark:text-accent-400" },
};

/** OutcomeSummary shows the non-zero host counts of a job, one icon per outcome. */
export function OutcomeSummary({ job, skipInProgress = false }: { job: Job; skipInProgress?: boolean }) {
  const counts = outcomeCounts(job);
  const items = OUTCOME_ORDER.filter((o) => counts[o] > 0 && !(skipInProgress && o === "in_progress"));
  if (items.length === 0) return <span className="text-[12.5px] text-zinc-400 dark:text-zinc-500">No hosts</span>;
  return (
    <span className="inline-flex flex-wrap items-center gap-x-3 gap-y-1">
      {items.map((o) => {
        const m = OUTCOME_META[o];
        const Icon = m.icon;
        return (
          <span key={o} className="inline-flex items-center gap-1 text-[12.5px] whitespace-nowrap text-zinc-600 dark:text-zinc-400">
            <Icon size={13} strokeWidth={2.5} className={`${m.className} ${o === "in_progress" ? "animate-spin" : ""}`} aria-hidden />
            <span className="font-medium text-zinc-800 tabular-nums dark:text-zinc-200">{counts[o]}</span> {m.label}
          </span>
        );
      })}
    </span>
  );
}

import { useCallback, useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";
import { ArrowLeft, ArrowRight, ChevronRight, CircleExclamationPoint, ListClock, LoaderCircle } from "lucide-react";
import * as api from "../lib/api";
import type { Job, KeyRemoval } from "../lib/api";
import { providerInfo, removalOutcomeView } from "../lib/accounts";
import { useData } from "../lib/data";
import { baseName, formatDate, keyTypeLabel, shortFingerprint, tildePath } from "../lib/format";
import { grantKeysSummary } from "../lib/grant";
import { isGrantJob, isRemoveJob, jobHosts, jobStatusView, jobTitle, useLiveJob } from "../lib/jobs";
import { useRouter } from "../lib/router";
import { EmptyState } from "../components/EmptyState";
import { Banner, JobDetail } from "../components/JobDetail";
import { OutcomeSummary } from "../components/JobProgress";
import { PageHeader } from "../components/Layout";
import { StatusBadge } from "../components/StatusBadge";
import { CopyButton } from "../components/KeyCard";

export function History({ jobId }: { jobId?: string }) {
  return jobId ? <JobPage key={jobId} jobId={jobId} /> : <JobList />;
}

function newestFirst(a: Job, b: Job): number {
  const d = Date.parse(b.createdAt) - Date.parse(a.createdAt);
  return d !== 0 && !Number.isNaN(d) ? d : b.id.localeCompare(a.id);
}

function JobList() {
  const { navigate } = useRouter();
  const { resumable } = useData();
  const [jobs, setJobs] = useState<Job[] | null>(null);
  const [error, setError] = useState("");

  const load = useCallback(async () => {
    try {
      setJobs(await api.listJobs());
      setError("");
    } catch (err) {
      setError(api.errorMessage(err));
      setJobs((j) => j ?? []);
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

  const sorted = useMemo(() => (jobs ? [...jobs].sort(newestFirst) : null), [jobs]);
  const resumableIds = new Set(resumable.map((j) => j.id));

  return (
    <>
      <PageHeader title="History" subtitle="Every rotation, removal and grant, with the outcome on each host and account." />
      {error && (
        <div className="mb-5">
          <Banner tone="error" icon={<CircleExclamationPoint size={18} aria-hidden />} title="Could not load the history">
            {error}
          </Banner>
        </div>
      )}
      {sorted === null ? (
        <div className="card flex items-center justify-center gap-2 py-16 text-[13px] text-zinc-500 dark:text-zinc-400">
          <LoaderCircle size={15} className="animate-spin" aria-hidden /> Loading…
        </div>
      ) : sorted.length === 0 ? (
        <div className="card">
          <EmptyState
            icon={ListClock}
            title="Nothing here yet"
            action={
              <button type="button" className="btn-primary" onClick={() => navigate({ page: "rotate" })}>
                Rotate a key
              </button>
            }
          >
            When you rotate, remove or grant a key, its results for each host and account appear here, with retry, rollback and cleanup actions.
          </EmptyState>
        </div>
      ) : (
          <div className="card overflow-hidden">
            <table className="w-full table-fixed border-collapse text-left">
              <colgroup>
                <col className="w-[20%]" />
                <col className="w-[26%]" />
                <col />
                <col className="w-[180px]" />
                <col className="w-10" />
              </colgroup>
              <thead>
                <tr className="border-b border-zinc-200/80 bg-zinc-50/70 text-[12px] font-medium text-zinc-500 dark:border-zinc-800 dark:bg-zinc-900 dark:text-zinc-400">
                  <th className="px-5 py-2.5 font-medium">Date</th>
                  <th className="px-3 py-2.5 font-medium">Key</th>
                  <th className="px-3 py-2.5 font-medium">Targets</th>
                  <th className="px-3 py-2.5 font-medium">State</th>
                  <th />
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-100 dark:divide-zinc-800/70">
                {sorted.map((j) => (
                  <JobRow
                    key={j.id}
                    job={j}
                    interrupted={j.state === "running" && resumableIds.has(j.id)}
                    onOpen={() => navigate({ page: "history", jobId: j.id })}
                  />
                ))}
              </tbody>
            </table>
          </div>
      )}
      <KeyRemovalHistory />
    </>
  );
}

/**
 * KeyRemovalHistory lists the keys removed (or refused) from Git hosting
 * accounts in Settings › Accounts. It shows nothing until there is one.
 */
function KeyRemovalHistory() {
  const { accountKeys } = useData();
  const [list, setList] = useState<KeyRemoval[]>([]);
  const [error, setError] = useState("");

  useEffect(() => {
    // accountKeys changes after every removal (the keys are listed again).
    api.keyRemovals().then(
      (l) => {
        setList(l);
        setError("");
      },
      (err) => setError(api.errorMessage(err)),
    );
  }, [accountKeys]);

  if (list.length === 0 && !error) return null;
  return (
    <section className="mt-8">
      <h2 className="mb-1 text-[14px] font-semibold text-zinc-900 dark:text-zinc-100">Keys removed from accounts</h2>
      <p className="mb-3 text-[12.5px] text-zinc-500 dark:text-zinc-400">Removals from GitHub, GitLab and Bitbucket accounts, started in Settings › Accounts.</p>
      {error ? (
        <p className="selectable text-[12.5px] text-rose-700 dark:text-rose-400">Could not load them: {error}</p>
      ) : (
        <div className="card overflow-hidden">
          <ul className="divide-y divide-zinc-100 dark:divide-zinc-800/70">
            {list.map((r) => (
              <li key={r.id} className="flex items-start gap-4 px-5 py-3 text-[13px]">
                <div className="w-[20%] shrink-0 text-zinc-700 dark:text-zinc-300">{formatDate(r.at)}</div>
                <div className="min-w-0 flex-1">
                  <div className="truncate text-zinc-900 dark:text-zinc-100">
                    {r.keyTitle || "Key"} <span className="text-zinc-500 dark:text-zinc-400">on {r.accountName || providerInfo(r.provider).label}</span>
                  </div>
                  <div className="flex items-center gap-1 text-[12px] text-zinc-500 dark:text-zinc-400">
                    <span className="selectable font-mono" title={r.fingerprint}>
                      {shortFingerprint(r.fingerprint)}
                    </span>
                    {r.fingerprint && <CopyButton text={r.fingerprint} label="Copy fingerprint" />}
                  </div>
                  {r.error && <div className="selectable mt-0.5 text-[12px] break-words text-zinc-600 dark:text-zinc-400">{r.error}</div>}
                </div>
                <div className="shrink-0">
                  <StatusBadge view={removalOutcomeView(r.outcome)} />
                </div>
              </li>
            ))}
          </ul>
        </div>
      )}
    </section>
  );
}

function JobRow({ job, interrupted, onOpen }: { job: Job; interrupted: boolean; onOpen: () => void }) {
  const { keys } = useData();
  const remove = isRemoveJob(job);
  const local = remove ? keys.find((k) => k.fingerprint === job.removeFingerprint) : undefined;
  const oldName = baseName(job.oldKey.privatePath);
  const live = job.finalize?.livePrivatePath;
  const newName = live && live !== job.oldKey.privatePath ? baseName(live) : "";
  return (
    <tr
      tabIndex={0}
      onClick={onOpen}
      onKeyDown={(e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          onOpen();
        }
      }}
      className="group cursor-pointer align-middle transition-colors hover:bg-zinc-50/70 focus-visible:outline-offset-[-2px] dark:hover:bg-zinc-800/30"
    >
      <td className="px-5 py-3.5">
        <div className="text-[13px] text-zinc-700 dark:text-zinc-300">{formatDate(job.createdAt)}</div>
        {(job.reason || job.reasonNote) && (
          <div className="truncate text-[12px] text-zinc-500 dark:text-zinc-400" title={reasonText(job)}>
            {reasonText(job)}
          </div>
        )}
      </td>
      {isGrantJob(job) ? (
        <td className="px-3 py-3.5">
          <div className="truncate text-[13px] text-zinc-900 dark:text-zinc-100" title={jobTitle(job)}>
            {jobTitle(job)}
          </div>
          <div className="truncate text-[12px] text-zinc-500 dark:text-zinc-400">
            Access grant · {grantKeysSummary(job)}
            {job.grant?.expires ? ` · until ${job.grant.expires}` : ""}
            {job.grant?.from ? " · source restricted" : ""}
          </div>
        </td>
      ) : remove ? (
        <td className="px-3 py-3.5">
          <div className="truncate text-[13px] text-zinc-900 dark:text-zinc-100" title={`${jobTitle(job)} (${job.removeFingerprint})`}>
            {jobTitle(job)}
          </div>
          <div className="truncate text-[12px] text-zinc-500 dark:text-zinc-400">
            Key removal{local ? ` · your key ${baseName(local.privatePath)}` : ""}
          </div>
        </td>
      ) : (
      <td className="px-3 py-3.5">
        <div className="flex min-w-0 items-center gap-1.5 font-mono text-[13px] text-zinc-900 dark:text-zinc-100">
          <span className="truncate">{oldName}</span>
          {newName && (
            <>
              <ArrowRight size={12} className="shrink-0 text-zinc-400" aria-hidden />
              <span className="truncate">{newName}</span>
            </>
          )}
        </div>
        <div className="text-[12px] text-zinc-500 dark:text-zinc-400">
          {keyTypeLabel(job.oldKey.type)} to {keyTypeLabel(job.newType || "ed25519")}
          {job.newType === "rsa" && job.newBits > 0 ? ` ${job.newBits}` : ""}
        </div>
      </td>
      )}
      <td className="px-3 py-3.5">
        <OutcomeSummary job={job} skipInProgress={interrupted} />
      </td>
      <td className="px-3 py-3.5">
        <StatusBadge view={jobStatusView(job, interrupted)} />
      </td>
      <td className="pr-4">
        <ChevronRight size={16} className="text-zinc-300 transition-colors group-hover:text-zinc-500 dark:text-zinc-600 dark:group-hover:text-zinc-400" aria-hidden />
      </td>
    </tr>
  );
}

function JobPage({ jobId }: { jobId: string }) {
  const { navigate } = useRouter();
  const { resumable } = useData();
  const [job, refresh] = useLiveJob(jobId);
  const [missing, setMissing] = useState(false);

  useEffect(() => {
    let live = true;
    api
      .listJobs()
      .then((all) => {
        if (live && !all.some((j) => j.id === jobId)) setMissing(true);
      })
      .catch(() => undefined);
    return () => {
      live = false;
    };
  }, [jobId]);

  const back = (
    <button type="button" className="btn-ghost -ml-2.5 mb-3 h-7 px-2.5 text-[12.5px]" onClick={() => navigate({ page: "history" })}>
      <ArrowLeft size={14} aria-hidden />
      All jobs
    </button>
  );

  if (!job) {
    return (
      <>
        {back}
        <div className="card">
          {missing ? (
            <EmptyState icon={ListClock} title="Job not found">
              This job is no longer in the history.
            </EmptyState>
          ) : (
            <div className="flex items-center justify-center gap-2 py-16 text-[13px] text-zinc-500 dark:text-zinc-400">
              <LoaderCircle size={15} className="animate-spin" aria-hidden /> Loading…
            </div>
          )}
        </div>
      </>
    );
  }

  const interrupted = job.state === "running" && resumable.some((j) => j.id === job.id);

  return (
    <>
      {back}
      <PageHeader
        title={jobTitle(job)}
        subtitle={
          <>
            Started {formatDate(job.createdAt)} · <span className="selectable font-mono text-[12.5px]">{job.id}</span>
          </>
        }
        actions={<StatusBadge view={jobStatusView(job, interrupted)} />}
      />

      {isGrantJob(job) ? (
        <GrantMeta job={job} />
      ) : isRemoveJob(job) ? (
        <RemoveMeta job={job} />
      ) : (
        <dl className="card mb-5 grid grid-cols-3 divide-x divide-zinc-100 dark:divide-zinc-800">
          <Meta label="Old key">
            <span className="font-mono">{tildePath(job.oldKey.privatePath)}</span>
            <span className="block font-mono text-[12px] text-zinc-500 dark:text-zinc-400" title={job.oldKey.fingerprint}>
              {keyTypeLabel(job.oldKey.type)} · {shortFingerprint(job.oldKey.fingerprint)}
            </span>
          </Meta>
          <Meta label="New key">
            <span className="font-mono">
              {tildePath(job.finalize?.livePrivatePath || (job.state === "finalized" ? job.oldKey.privatePath : job.stagedPath))}
            </span>
            <span className="flex items-center gap-1 font-mono text-[12px] text-zinc-500 dark:text-zinc-400" title={job.newFingerprint}>
              {keyTypeLabel(job.newType || "ed25519")}
              {job.newType === "rsa" && job.newBits > 0 ? ` ${job.newBits}` : ""} · {shortFingerprint(job.newFingerprint)}
              <CopyButton text={job.newAuthorizedLine} label="Copy new public key" />
            </span>
          </Meta>
          <Meta label="Archived old key">
            {job.state === "reverted" ? (
              <span className="text-zinc-500 dark:text-zinc-400">{job.finalize ? "Restored to its original path" : "Never archived"}</span>
            ) : job.finalize?.archiveDir ? (
              <span className="font-mono">{tildePath(job.finalize.archiveDir)}</span>
            ) : job.state === "finalized" ? (
              <span className="text-zinc-500 dark:text-zinc-400">Deleted</span>
            ) : (
              <span className="text-zinc-500 dark:text-zinc-400">Archived when you finish</span>
            )}
          </Meta>
        </dl>
      )}

      {(job.reason || job.reasonNote) && (
        <div className="card mb-5 flex items-baseline gap-3 px-5 py-3.5 text-[13px]">
          <span className="shrink-0 text-[12px] font-medium text-zinc-500 dark:text-zinc-400">Reason</span>
          <span className="selectable min-w-0 break-words text-zinc-900 dark:text-zinc-100">
            {job.reason || "Not given"}
            {job.reasonNote && <span className="text-zinc-500 dark:text-zinc-400"> · {job.reasonNote}</span>}
          </span>
        </div>
      )}

      <JobDetail job={job} refresh={refresh} />
    </>
  );
}

/** RemoveMeta is the key strip of a removal: which key, whose it is, and where. */
function RemoveMeta({ job }: { job: Job }) {
  const { keys } = useData();
  const fp = job.removeFingerprint ?? "";
  const local = keys.find((k) => k.fingerprint === fp);
  const hosts = jobHosts(job);
  return (
    <dl className="card mb-5 grid grid-cols-3 divide-x divide-zinc-100 dark:divide-zinc-800">
      <Meta label="Removed key">
        <span className="flex items-center gap-1 font-mono" title={fp}>
          <span className="truncate">{shortFingerprint(fp)}</span>
          <CopyButton text={fp} label="Copy fingerprint" />
        </span>
      </Meta>
      <Meta label="Whose key">
        {local ? (
          <span>
            Your key <span className="font-mono">{tildePath(local.privatePath)}</span>
          </span>
        ) : (
          <span className="text-zinc-500 dark:text-zinc-400">Not a key on this computer</span>
        )}
      </Meta>
      <Meta label="Hosts">
        <span className="truncate" title={hosts.map((h) => h.alias).join(", ")}>
          {hosts.map((h) => h.alias).join(", ") || "None"}
        </span>
      </Meta>
    </dl>
  );
}

/** GrantMeta is the strip of a grant: which keys with which lines, the restrictions and where the keys came from. */
function GrantMeta({ job }: { job: Job }) {
  const g = job.grant;
  const keys = g?.keys ?? [];
  const source =
    g?.source === "github" ? (
      <span>
        GitHub user <span className="font-mono">{g.githubLogin}</span>
      </span>
    ) : g?.source === "file" ? (
      "A .pub file"
    ) : (
      "Pasted text"
    );
  return (
    <div className="card mb-5">
      <dl className="grid grid-cols-3 divide-x divide-zinc-100 dark:divide-zinc-800">
        <Meta label="Restrictions">
          {g?.expires || g?.from ? (
            <>
              {g.expires && <span className="block">Expires {g.expires}</span>}
              {g.from && (
                <span className="block font-mono text-[12px]" title={g.from}>
                  from {g.from}
                </span>
              )}
            </>
          ) : (
            <span className="text-zinc-500 dark:text-zinc-400">None: permanent, from anywhere</span>
          )}
        </Meta>
        <Meta label="Keys from">{source}</Meta>
        <Meta label="Label">{g?.label ? <span title={g.label}>{g.label}</span> : <span className="text-zinc-500 dark:text-zinc-400">Not given</span>}</Meta>
      </dl>
      <ul className="divide-y divide-zinc-100 border-t border-zinc-100 dark:divide-zinc-800 dark:border-zinc-800">
        {keys.map((k) => (
          <li key={k.fingerprint} className="flex items-start gap-3 px-5 py-2.5">
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-1 font-mono text-[12px] text-zinc-500 dark:text-zinc-400" title={k.fingerprint}>
                {keyTypeLabel(k.type)} · {shortFingerprint(k.fingerprint)}
                {k.comment && <span className="truncate text-zinc-700 dark:text-zinc-300"> · {k.comment}</span>}
              </div>
              <div className="selectable mt-0.5 truncate font-mono text-[11.5px] text-zinc-500 dark:text-zinc-400" title={k.line}>
                {k.line}
              </div>
            </div>
            <CopyButton text={k.line} label="Copy line" />
          </li>
        ))}
      </ul>
    </div>
  );
}

function Meta({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0 px-5 py-3.5">
      <dt className="text-[12px] font-medium text-zinc-500 dark:text-zinc-400">{label}</dt>
      <dd className="selectable mt-0.5 truncate text-[13px] text-zinc-900 dark:text-zinc-100">{children}</dd>
    </div>
  );
}

/** reasonText joins a job's reason and note for one-line display. */
function reasonText(job: Job): string {
  return [job.reason, job.reasonNote].filter(Boolean).join(" · ");
}

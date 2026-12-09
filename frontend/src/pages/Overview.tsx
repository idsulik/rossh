import { useEffect, useMemo, useState } from "react";
import { CircleCheck, CircleExclamationPoint, KeyRound, LoaderCircle, Play, RefreshCw, Server, X } from "lucide-react";
import * as api from "../lib/api";
import type { Job } from "../lib/api";
import { keyAccounts, trustCount, useData } from "../lib/data";
import { baseName, formatDate, formatTime, shortFingerprint } from "../lib/format";
import { grantWho } from "../lib/grant";
import { targetsLabel } from "../lib/groups";
import { jobAccounts } from "../lib/jobs";
import { useRouter } from "../lib/router";
import { keyAgeView, reminderLabel } from "../lib/status";
import { EmptyState } from "../components/EmptyState";
import { HostTable } from "../components/HostTable";
import { KeyCard } from "../components/KeyCard";
import { HealthSection, ReminderBanners } from "../components/KeyHealth";
import { PageHeader, SectionTitle } from "../components/Layout";

export function Overview() {
  const { keys, hosts, results, probing, probeError, lastProbe, loaded, loadError, resumable, rescan, settings, health, accounts, accountKeys, accountsError } =
    useData();
  const { navigate } = useRouter();
  const [now, setNow] = useState(() => new Date());
  const [resumed, setResumed] = useState<Job | null>(null);

  useEffect(() => {
    const t = setInterval(() => setNow(new Date()), 60_000);
    return () => clearInterval(t);
  }, []);

  const haveResults = Object.keys(results).length > 0;
  const unique = useMemo(() => hosts.filter((h) => !h.duplicateOf), [hosts]);
  const reachable = unique.filter((h) => results[h.id]?.reachable).length;
  const staleCount = keys.filter((k) => keyAgeView(k.modTime, now, settings.reminderDays).stale).length;
  const rotate = (privatePath: string) => navigate({ page: "rotate", keyPath: privatePath });

  return (
    <>
      <PageHeader
        title="Overview"
        subtitle="Your local SSH keys and the servers that trust them."
        actions={
          <>
            <span className="text-[12.5px] text-zinc-500 dark:text-zinc-400">
              {probing ? "Scanning hosts…" : lastProbe ? `Last scan ${formatTime(lastProbe)}` : ""}
            </span>
            <button type="button" className="btn-secondary" onClick={() => void rescan()} disabled={probing}>
              <RefreshCw size={14} className={probing ? "animate-spin" : ""} aria-hidden />
              Rescan
            </button>
          </>
        }
      />

      <div className="mb-6 space-y-3 empty:hidden">
        <ReminderBanners keys={keys} now={now} onRotate={rotate} />
        {resumable.map((job) => (
          <ResumeBanner key={job.id} job={job} onResumed={setResumed} />
        ))}
        {resumed && <ResumedNotice job={resumed} onClose={() => setResumed(null)} />}
        {loadError && <ErrorNotice title="Could not load your keys and hosts" message={loadError} />}
        {probeError && <ErrorNotice title="Could not scan your hosts" message={probeError} />}
      </div>

      <div className="grid grid-cols-4 gap-3">
        <Stat label="Local keys" value={keys.length} />
        <Stat label="Hosts" value={unique.length} hint={hosts.length > unique.length ? `${hosts.length} aliases` : undefined} />
        <Stat label="Reachable" value={haveResults || !probing ? reachable : "…"} hint={haveResults ? `of ${unique.length}` : undefined} />
        <Stat label="Rotation due" value={staleCount} tone={staleCount > 0 ? "warn" : undefined} hint={`Older than ${reminderLabel(settings.reminderDays)}`} />
      </div>

      <section className="mt-9">
        <SectionTitle>Keys</SectionTitle>
        {keys.length > 0 ? (
          <div className="grid grid-cols-2 gap-4">
            {keys.map((k) => (
              <KeyCard
                key={k.privatePath}
                localKey={k}
                now={now}
                checking={probing}
                hostCount={probing || !haveResults ? null : trustCount(k.fingerprint, hosts, results)}
                staleAfter={settings.reminderDays}
                findings={health.findings.filter((f) => f.keyPath === k.privatePath)}
                accounts={accounts.length > 0 || accountsError ? keyAccounts(k.fingerprint, accounts, accountKeys, accountsError) : undefined}
                onRotate={() => rotate(k.privatePath)}
              />
            ))}
          </div>
        ) : (
          loaded && (
            <div className="card">
              <EmptyState icon={KeyRound} title="No SSH keys found" compact>
                rossh looks for private keys in <span className="font-mono">~/.ssh</span>. Create one with{" "}
                <span className="font-mono">ssh-keygen</span>, then rescan.
              </EmptyState>
            </div>
          )
        )}
      </section>

      {keys.length > 0 && (
        <section className="mt-9">
          <SectionTitle
            aside={
              <button type="button" className="btn-ghost h-7 px-2 text-[12.5px]" onClick={() => navigate({ page: "settings" })}>
                Reminder settings
              </button>
            }
          >
            Health
          </SectionTitle>
          <HealthSection keys={keys} onRotate={rotate} />
        </section>
      )}

      <section className="mt-9">
        <SectionTitle
          aside={
            <button type="button" className="btn-ghost h-7 px-2 text-[12.5px]" onClick={() => navigate({ page: "hosts" })}>
              Manage hosts
            </button>
          }
        >
          Hosts
        </SectionTitle>
        {hosts.length > 0 || accounts.length > 0 ? (
          <HostTable preset="access" />
        ) : (
          loaded && (
            <div className="card">
              <EmptyState
                icon={Server}
                title="No hosts yet"
                compact
                action={
                  <button type="button" className="btn-primary" onClick={() => navigate({ page: "hosts" })}>
                    Add a host
                  </button>
                }
              >
                Hosts come from <span className="font-mono">~/.ssh/config</span>. You can also add servers in rossh.
              </EmptyState>
            </div>
          )
        )}
      </section>
    </>
  );
}

function Stat({ label, value, hint, tone }: { label: string; value: number | string; hint?: string; tone?: "warn" }) {
  return (
    <div className="card px-4 py-3.5">
      <div className="text-[12px] font-medium text-zinc-500 dark:text-zinc-400">{label}</div>
      <div className="mt-1 flex items-baseline gap-2">
        <span
          className={`text-[22px] font-semibold tracking-tight tabular-nums ${
            tone === "warn" ? "text-amber-600 dark:text-amber-400" : "text-zinc-900 dark:text-zinc-50"
          }`}
        >
          {value}
        </span>
        {hint && <span className="truncate text-[12px] text-zinc-400 dark:text-zinc-500">{hint}</span>}
      </div>
    </div>
  );
}

const UNFINISHED = new Set(["pending", "backed_up", "new_added", "verified", "removing"]);

function ResumeBanner({ job, onResumed }: { job: Job; onResumed: (j: Job) => void }) {
  const { reloadResumable, rescan } = useData();
  const { navigate } = useRouter();
  const [live, setLive] = useState<Job>(job);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!running) return;
    return api.onEvent<Job | null>(api.EVENTS.jobUpdate, (j) => {
      if (j && j.id === job.id) setLive(j);
    });
  }, [running, job.id]);

  const hostsList = live.hosts ?? [];
  const accountList = jobAccounts(live);
  const unfinishedHosts = hostsList.filter((h) => UNFINISHED.has(h.state)).length;
  const unfinishedAccounts = accountList.filter((a) => UNFINISHED.has(a.state)).length;
  const unfinished = unfinishedHosts + unfinishedAccounts;
  const total = hostsList.length + accountList.length;
  const finished = total - unfinished;

  const resume = async () => {
    setRunning(true);
    setError("");
    try {
      await api.resumeJob(job.id);
      const latest = (await api.listJobs()).find((j) => j.id === job.id);
      onResumed(latest ?? live);
      await reloadResumable();
      void rescan();
    } catch (err) {
      setError(api.errorMessage(err));
      await reloadResumable();
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="animate-fade-in rounded-xl border border-amber-300/70 bg-amber-50/80 px-5 py-4 dark:border-amber-400/25 dark:bg-amber-500/[0.07]">
      <div className="flex items-start gap-3.5">
        <CircleExclamationPoint size={18} className="mt-0.5 shrink-0 text-amber-600 dark:text-amber-400" aria-hidden />
        <div className="min-w-0 flex-1">
          <h3 className="font-semibold text-amber-950 dark:text-amber-100">
            {job.kind === "remove" ? (
              <>
                Removal of key <span className="font-mono">{shortFingerprint(job.removeFingerprint ?? "")}</span> was interrupted
              </>
            ) : job.kind === "grant" ? (
              <>Grant of access for {grantWho(job)} was interrupted</>
            ) : (
              <>
                Rotation of <span className="font-mono">{baseName(job.oldKey.privatePath)}</span> was interrupted
              </>
            )}
          </h3>
          <p className="mt-0.5 text-[13px] text-amber-900/80 dark:text-amber-200/75">
            Started {formatDate(job.createdAt)}.{" "}
            {running
              ? `Resuming: ${finished} of ${targetsLabel(hostsList.length, accountList.length)} finished.`
              : `${targetsLabel(unfinishedHosts, unfinishedAccounts)} did not finish. Resume to complete ${unfinished === 1 ? "it" : "them"} safely.`}
          </p>
          {error && <p className="selectable mt-2 text-[12.5px] text-rose-700 dark:text-rose-400">{error}</p>}
        </div>
        <div className="flex shrink-0 items-center gap-2">
          <button type="button" className="btn-ghost" onClick={() => navigate({ page: "history", jobId: job.id })}>
            View details
          </button>
          <button type="button" className="btn-primary" onClick={resume} disabled={running}>
            {running ? <LoaderCircle size={14} className="animate-spin" aria-hidden /> : <Play size={14} aria-hidden />}
            {running ? "Resuming" : "Resume"}
          </button>
        </div>
      </div>
      {running && total > 0 && (
        <div className="mt-3.5 ml-8 h-1 overflow-hidden rounded-full bg-amber-200/60 dark:bg-amber-400/15">
          <div
            className="h-full rounded-full bg-amber-500 transition-[width] duration-300"
            style={{ width: `${(finished / total) * 100}%` }}
          />
        </div>
      )}
    </div>
  );
}

function ResumedNotice({ job, onClose }: { job: Job; onClose: () => void }) {
  const { navigate } = useRouter();
  const awaiting = job.state === api.JobState.JobAwaitingFinalize;
  return (
    <div className="flex animate-fade-in items-start gap-3.5 rounded-xl border border-emerald-300/70 bg-emerald-50/80 px-5 py-4 dark:border-emerald-400/25 dark:bg-emerald-500/[0.07]">
      <CircleCheck size={18} className="mt-0.5 shrink-0 text-emerald-600 dark:text-emerald-400" aria-hidden />
      <div className="min-w-0 flex-1">
        <h3 className="font-semibold text-emerald-950 dark:text-emerald-100">{job.kind === "remove" ? "Removal resumed" : job.kind === "grant" ? "Grant resumed" : "Rotation resumed"}</h3>
        <p className="mt-0.5 text-[13px] text-emerald-900/80 dark:text-emerald-200/75">
          {awaiting
            ? `The remaining ${jobAccounts(job).length > 0 ? "hosts and accounts have" : "hosts have"} been processed. Review the results and finish the rotation to replace your local key.`
            : "The remaining hosts have been processed."}
        </p>
      </div>
      <button type="button" className="btn-secondary" onClick={() => navigate({ page: "history", jobId: job.id })}>
        Review
      </button>
      <button type="button" className="btn-icon" onClick={onClose} aria-label="Dismiss">
        <X size={15} />
      </button>
    </div>
  );
}

function ErrorNotice({ title, message }: { title: string; message: string }) {
  return (
    <div className="flex items-start gap-3.5 rounded-xl border border-rose-300/70 bg-rose-50/80 px-5 py-4 dark:border-rose-400/25 dark:bg-rose-500/[0.07]">
      <CircleExclamationPoint size={18} className="mt-0.5 shrink-0 text-rose-600 dark:text-rose-400" aria-hidden />
      <div className="min-w-0">
        <h3 className="font-semibold text-rose-950 dark:text-rose-100">{title}</h3>
        <p className="selectable mt-0.5 text-[13px] break-words text-rose-900/80 dark:text-rose-200/75">{message}</p>
      </div>
    </div>
  );
}

import { useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import {
  ArchiveRestore,
  CircleCheck,
  CircleExclamationPoint,
  Eraser,
  Info,
  LoaderCircle,
  Play,
  RotateCcw,
  RotateCw,
  Trash,
  Undo2,
  X,
} from "lucide-react";
import * as api from "../lib/api";
import type { AccountJob, HostJob, Job } from "../lib/api";
import { holderLabel, isCloud } from "../lib/accounts";
import { useData } from "../lib/data";
import { baseName, plural, shortFingerprint, tildePath } from "../lib/format";
import { targetsLabel, targetsNoun } from "../lib/groups";
import {
  accountOutcome,
  accountStateView,
  canRetryAccount,
  canRetryHost,
  canRevert,
  canRollbackAccount,
  canRollbackHost,
  finishedCount,
  hasArchive,
  hasBackups,
  hostOutcome,
  isCancelled,
  isNotAllHostsDone,
  isGrantJob,
  isHostOnlyJob,
  isNotImplemented,
  isRemoveJob,
  jobAccounts,
  jobHosts,
  nonTargetAccounts,
  NOT_IMPLEMENTED_NOTICE,
  notDoneAccounts,
  notDoneHosts,
  outcomeCounts,
  retryableAccounts,
  retryableHosts,
  targetCount,
} from "../lib/jobs";
import { grantWho } from "../lib/grant";
import { hostStateView } from "../lib/status";
import { ConfirmDialog } from "./ConfirmDialog";
import { JobProgress } from "./JobProgress";
import { CloudAccountsReplace } from "./CloudAccountsReplace";
import { GitAccountsReplace } from "./GitAccountsReplace";
import { CopyButton } from "./KeyCard";
import { PostRotationChecklist } from "./PostRotationChecklist";
import { StatusBadge } from "./StatusBadge";

type ActionKind = "finalize" | "retry" | "rollback" | "revert" | "cleanup" | "archive" | "resume";

interface Busy {
  kind: ActionKind;
  hostId?: string;
  accountId?: string;
}

interface Notice {
  tone: "info" | "error" | "ok";
  title: string;
  message?: string;
}

type Confirm =
  | { kind: "finishAnyway" }
  | { kind: "revert" }
  | { kind: "rollback"; host: HostJob }
  | { kind: "rollbackAccount"; account: AccountJob }
  | { kind: "cleanup" }
  | { kind: "archive" };

/** revertedTargets names what a reverted rotation rolled back: "host", "account" or "host and account". */
function revertedTargets(job: Job): string {
  if (jobAccounts(job).length === 0) return "host";
  return jobHosts(job).length === 0 ? "account" : "host and account";
}

/** retryLabel names the "Retry" button for the given number of hosts and accounts. */
function retryLabel(hosts: number, accounts: number): string {
  if (hosts + accounts === 1) return hosts === 1 ? "Retry host" : "Retry account";
  return `Retry ${targetsLabel(hosts, accounts)}`;
}

/**
 * JobDetail shows a job with every action that applies to it: Resume,
 * Retry, Rollback, Finish, Revert, Clean up backups and Delete archived key
 * for a rotation (per host and per account target); Resume, Retry,
 * Rollback, Revert and Clean up backups for a removal or a grant, which
 * have nothing to finish and no archived key. Calls that run hosts and
 * accounts return only when the run ends, so the table follows job:update
 * events while a call is in flight.
 */
export function JobDetail({
  job,
  refresh,
  showChecklist = false,
}: {
  job: Job;
  refresh: () => Promise<void>;
  /** Show the full post-rotation checklist once the job is finished. */
  showChecklist?: boolean;
}) {
  const { resumable, reloadResumable, rescan, accounts, accountsError } = useData();
  const others = nonTargetAccounts(job, accounts);
  const gitAccounts = others.filter((v) => !isCloud(v.account.provider));
  const cloudAccounts = others.filter((v) => isCloud(v.account.provider));
  const [busy, setBusy] = useState<Busy | null>(null);
  const [notice, setNotice] = useState<Notice | null>(null);
  const [confirm, setConfirm] = useState<Confirm | null>(null);

  const interrupted = job.state === "running" && !busy && resumable.some((j) => j.id === job.id);
  const running = job.state === "running" && !interrupted;
  const locked = !!busy || running;
  const notDone = notDoneHosts(job);
  const notDoneAcc = notDoneAccounts(job);
  const retryable = retryableHosts(job);
  const retryableAcc = retryableAccounts(job);
  const oldName = baseName(job.oldKey.privatePath);
  const remove = isRemoveJob(job);
  const grant = isGrantJob(job);
  const hostOnly = isHostOnlyJob(job);
  const what = remove ? "removal" : grant ? "grant" : "rotation";

  // A removal or grant started elsewhere (the Audit screen) changes the
  // hosts' files when it ends: scan again. Runs started here rescan in run().
  const lastState = useRef(job.state);
  useEffect(() => {
    const was = lastState.current;
    lastState.current = job.state;
    if (hostOnly && was === "running" && job.state !== "running" && !busy) void rescan();
  }, [hostOnly, job.state, busy, rescan]);

  async function run(
    b: Busy,
    call: () => Promise<void>,
    opts: { failTitle: string; success?: Notice; after?: () => void; onError?: (err: unknown) => boolean },
  ) {
    setBusy(b);
    setNotice(null);
    try {
      await call();
      if (opts.success) setNotice(opts.success);
      opts.after?.();
    } catch (err) {
      if (opts.onError?.(err)) {
        // Handled by the caller.
      } else if (isNotImplemented(err)) {
        setNotice({ tone: "info", title: NOT_IMPLEMENTED_NOTICE, message: "Nothing was changed on your servers or on this computer." });
      } else if (isCancelled(err)) {
        setNotice({ tone: "info", title: "Cancelled", message: "The passphrase prompt was cancelled, so nothing was run." });
      } else {
        setNotice({ tone: "error", title: opts.failTitle, message: api.errorMessage(err) });
      }
    } finally {
      setBusy(null);
      await refresh();
      void reloadResumable();
    }
  }

  const afterHostsChanged = () => void rescan();
  // rescan reloads keys and hosts before probing again.
  const afterKeysChanged = () => void rescan();

  const finish = (force: boolean) =>
    run({ kind: "finalize" }, () => api.finalizeJob(job.id, force), {
      failTitle: "Could not finish the rotation",
      after: afterKeysChanged,
      onError: (err) => {
        if (!force && notDone.length + notDoneAcc.length > 0 && isNotAllHostsDone(err)) {
          setConfirm({ kind: "finishAnyway" });
          return true;
        }
        return false;
      },
    });

  const retry = (hostIds: string[], accountIds: string[], target: { hostId?: string; accountId?: string } = {}) =>
    run(
      { kind: "retry", ...target },
      () =>
        accountIds.length === 0
          ? api.retryHosts(job.id, hostIds)
          : hostIds.length === 0
            ? api.retryAccounts(job.id, accountIds)
            : api.retryTargets(job.id, hostIds, accountIds),
      {
        failTitle: "The retry did not complete",
        after: afterHostsChanged,
      },
    );

  const resume = () =>
    run({ kind: "resume" }, () => api.resumeJob(job.id), {
      failTitle: `The ${what} could not be resumed`,
      after: afterHostsChanged,
    });

  const rollback = (h: HostJob) =>
    run({ kind: "rollback", hostId: h.hostId }, () => api.rollbackHost(job.id, h.hostId), {
      failTitle: `Could not roll back ${h.alias}`,
      success: {
        tone: "ok",
        title: `${h.alias} was rolled back`,
        message: remove
          ? "The removed lines are back in its authorized_keys."
          : grant
            ? "The lines this grant added were removed from its authorized_keys."
            : "The old key is back in its authorized_keys.",
      },
      after: afterHostsChanged,
    });

  const rollbackAccount = (a: AccountJob) => {
    const label = holderLabel({ name: a.name, provider: a.provider });
    return run({ kind: "rollback", accountId: a.accountId }, () => api.rollbackAccount(job.id, a.accountId), {
      failTitle: `Could not roll back ${label}`,
      success: {
        tone: "ok",
        title: `${label} was rolled back`,
        message:
          job.state === "finalized"
            ? "The old key is on the account again, next to the new one."
            : a.kind === "cloud"
              ? "The old key is back in its key list and the new key was removed."
              : "The old key is back on the account and the new key was removed.",
      },
    });
  };

  const revert = () =>
    run({ kind: "revert" }, () => api.revertJob(job.id), {
      failTitle: `Could not revert the ${what}`,
      success: remove
        ? { tone: "ok", title: "Removal reverted", message: "The removed lines are back in authorized_keys on every host they were removed from." }
        : grant
          ? { tone: "ok", title: "Grant reverted", message: "The lines this grant added were removed from every host. Hosts that already had the key keep it." }
          : {
              tone: "ok",
              title: "Rotation reverted",
              message: `Every ${revertedTargets(job)} trusts the old key again, and ${oldName} is in use.`,
            },
      after: afterKeysChanged,
    });

  const cleanup = () =>
    run({ kind: "cleanup" }, () => api.cleanupBackups(job.id), {
      failTitle: "Could not clean up the backups",
      success: { tone: "ok", title: "Backups removed", message: `The authorized_keys backups made by this ${what} were deleted.` },
    });

  const deleteArchive = () =>
    run({ kind: "archive" }, () => api.deleteArchivedKey(job.id), {
      failTitle: "Could not delete the archived key",
      success: { tone: "ok", title: "Archived key deleted", message: `The old ${oldName} is gone from this computer.` },
    });

  const isBusy = (kind: ActionKind, hostId?: string) => busy?.kind === kind && (hostId === undefined || busy.hostId === hostId);
  const isBusyAccount = (kind: ActionKind, accountId: string) => busy?.kind === kind && busy.accountId === accountId;

  const rowActions = (h: HostJob) => {
    const retryOk = canRetryHost(job, h);
    const rollbackOk = canRollbackHost(job, h);
    if (!retryOk && !rollbackOk) return null;
    return (
      <>
        {retryOk && (
          <button
            type="button"
            className="btn-secondary h-7 px-2.5 text-[12.5px]"
            disabled={locked}
            onClick={() => void retry([h.hostId], [], { hostId: h.hostId })}
          >
            {isBusy("retry", h.hostId) ? <LoaderCircle size={13} className="animate-spin" aria-hidden /> : <RotateCw size={13} aria-hidden />}
            Retry
          </button>
        )}
        {rollbackOk && (
          <button
            type="button"
            className="btn-ghost h-7 px-2.5 text-[12.5px]"
            disabled={locked}
            onClick={() => setConfirm({ kind: "rollback", host: h })}
          >
            {isBusy("rollback", h.hostId) ? <LoaderCircle size={13} className="animate-spin" aria-hidden /> : <Undo2 size={13} aria-hidden />}
            Roll back
          </button>
        )}
      </>
    );
  };

  const accountRowActions = (a: AccountJob) => {
    const retryOk = canRetryAccount(job, a);
    const rollbackOk = canRollbackAccount(job, a);
    if (!retryOk && !rollbackOk) return null;
    return (
      <>
        {retryOk && (
          <button
            type="button"
            className="btn-secondary h-7 px-2.5 text-[12.5px]"
            disabled={locked}
            onClick={() => void retry([], [a.accountId], { accountId: a.accountId })}
          >
            {isBusyAccount("retry", a.accountId) ? <LoaderCircle size={13} className="animate-spin" aria-hidden /> : <RotateCw size={13} aria-hidden />}
            Retry
          </button>
        )}
        {rollbackOk && (
          <button type="button" className="btn-ghost h-7 px-2.5 text-[12.5px]" disabled={locked} onClick={() => setConfirm({ kind: "rollbackAccount", account: a })}>
            {isBusyAccount("rollback", a.accountId) ? <LoaderCircle size={13} className="animate-spin" aria-hidden /> : <Undo2 size={13} aria-hidden />}
            Roll back
          </button>
        )}
      </>
    );
  };

  const showFooter = hasBackups(job) || canRevert(job) || (!showChecklist && (hasArchive(job) || job.state === "finalized"));

  return (
    <div className="space-y-5">
      <StatusBanner
        job={job}
        interrupted={interrupted}
        running={running}
        busy={busy}
        notDone={notDone.length}
        notDoneAccounts={notDoneAcc.length}
        retryable={retryable.length}
        retryableAccounts={retryableAcc.length}
        onResume={() => void resume()}
        onRetryAll={() =>
          void retry(
            retryable.map((h) => h.hostId),
            retryableAcc.map((a) => a.accountId),
          )
        }
        onFinish={() => void finish(false)}
        locked={locked}
      />

      {notice && <NoticeBox notice={notice} onClose={() => setNotice(null)} />}

      <JobProgress job={job} live={running} actions={rowActions} accountActions={accountRowActions} />

      {showFooter && (
        <div className="flex flex-wrap items-center gap-2">
          {job.state === "finalized" && !showChecklist ? (
            <span className="mr-auto inline-flex items-center gap-1.5 text-[12.5px] text-zinc-500 dark:text-zinc-400">
              Copy the new public key <CopyButton text={job.newAuthorizedLine} label="Copy new public key" />
            </span>
          ) : (
            <span className="mr-auto" />
          )}
          {hasBackups(job) && (
            <button type="button" className="btn-secondary" disabled={locked} onClick={() => setConfirm({ kind: "cleanup" })}>
              {isBusy("cleanup") ? <LoaderCircle size={14} className="animate-spin" aria-hidden /> : <Eraser size={14} aria-hidden />}
              Clean up backups
            </button>
          )}
          {!showChecklist && hasArchive(job) && (
            <button type="button" className="btn-secondary" disabled={locked} onClick={() => setConfirm({ kind: "archive" })}>
              {isBusy("archive") ? <LoaderCircle size={14} className="animate-spin" aria-hidden /> : <Trash size={14} aria-hidden />}
              Delete archived key
            </button>
          )}
          {canRevert(job) && (
            <button
              type="button"
              className="btn-secondary text-rose-700 hover:text-rose-800 dark:text-rose-400 dark:hover:text-rose-300"
              disabled={locked}
              onClick={() => setConfirm({ kind: "revert" })}
            >
              {isBusy("revert") ? <LoaderCircle size={14} className="animate-spin" aria-hidden /> : <ArchiveRestore size={14} aria-hidden />}
              Revert entire job
            </button>
          )}
        </div>
      )}

      {!showChecklist && !hostOnly && job.state === "finalized" && (gitAccounts.length > 0 || !!accountsError || (job.gitReplacements ?? []).length > 0) && (
        <section className="card p-5">
          <h2 className="text-[14px] font-semibold text-zinc-900 dark:text-zinc-50">Git hosting accounts</h2>
          <p className="mt-0.5 mb-3 text-[12.5px] text-zinc-500 dark:text-zinc-400">
            Replace the old key on your accounts: rossh adds the new key, checks it over SSH, and only then removes the old one.
          </p>
          <GitAccountsReplace job={job} />
        </section>
      )}

      {!showChecklist && !hostOnly && job.state === "finalized" && (cloudAccounts.length > 0 || (job.cloudReplacements ?? []).length > 0) && (
        <section className="card p-5">
          <h2 className="text-[14px] font-semibold text-zinc-900 dark:text-zinc-50">Cloud accounts</h2>
          <p className="mt-0.5 mb-3 text-[12.5px] text-zinc-500 dark:text-zinc-400">
            Replace the old key in your cloud accounts' SSH key lists, so VMs you create later get the new key. This affects only new VMs.
          </p>
          <CloudAccountsReplace job={job} />
        </section>
      )}

      {showChecklist && job.state === "finalized" && (
        <PostRotationChecklist job={job} deletingArchive={isBusy("archive")} onDeleteArchive={() => setConfirm({ kind: "archive" })} />
      )}

      {confirm && (
        <ConfirmFor
          confirm={confirm}
          job={job}
          notDone={notDone}
          notDoneAccounts={notDoneAcc}
          onCancel={() => setConfirm(null)}
          onConfirm={() => {
            setConfirm(null);
            switch (confirm.kind) {
              case "finishAnyway":
                void finish(true);
                break;
              case "revert":
                void revert();
                break;
              case "rollback":
                void rollback(confirm.host);
                break;
              case "rollbackAccount":
                void rollbackAccount(confirm.account);
                break;
              case "cleanup":
                void cleanup();
                break;
              case "archive":
                void deleteArchive();
                break;
            }
          }}
        />
      )}
    </div>
  );
}

function StatusBanner({
  job,
  interrupted,
  running,
  busy,
  notDone,
  notDoneAccounts,
  retryable,
  retryableAccounts,
  locked,
  onResume,
  onRetryAll,
  onFinish,
}: {
  job: Job;
  interrupted: boolean;
  running: boolean;
  busy: Busy | null;
  notDone: number;
  notDoneAccounts: number;
  retryable: number;
  retryableAccounts: number;
  locked: boolean;
  onResume: () => void;
  onRetryAll: () => void;
  onFinish: () => void;
}) {
  const oldName = baseName(job.oldKey.privatePath);
  const hostCount = jobHosts(job).length;
  const accountCount = jobAccounts(job).length;
  const total = targetCount(job);

  if (isGrantJob(job)) {
    return (
      <GrantBanner
        job={job}
        interrupted={interrupted}
        running={running}
        busy={busy}
        retryable={retryable}
        locked={locked}
        onResume={onResume}
        onRetryAll={onRetryAll}
      />
    );
  }

  if (isRemoveJob(job)) {
    return (
      <RemoveBanner
        job={job}
        interrupted={interrupted}
        running={running}
        busy={busy}
        retryable={retryable}
        locked={locked}
        onResume={onResume}
        onRetryAll={onRetryAll}
      />
    );
  }

  if (running) {
    const what = busy?.kind === "resume" ? "Resuming the rotation" : busy?.kind === "retry" ? "Retrying" : "Rotation in progress";
    return (
      <Banner tone="progress" icon={<LoaderCircle size={18} className="animate-spin" aria-hidden />} title={what}>
        {accountCount === 0 ? (
          <>
            {finishedCount(job)} of {plural(total, "host")} finished. Each host keeps the old key until the new one is verified.
          </>
        ) : (
          <>
            {finishedCount(job)} of {total} {total === 1 ? (hostCount === 1 ? "host" : "account") : targetsNoun(hostCount, accountCount)} finished.
            {hostCount > 0 && " Hosts run first, then accounts."} Each keeps the old key until the new one is in place.
          </>
        )}
      </Banner>
    );
  }

  if (interrupted) {
    const unfinished = (o: string) => o === "in_progress" || o === "interrupted";
    const leftHosts = jobHosts(job).filter((h) => unfinished(hostOutcome(h))).length;
    const leftAccounts = jobAccounts(job).filter((a) => unfinished(accountOutcome(a))).length;
    const left = leftHosts + leftAccounts;
    return (
      <Banner
        tone="warn"
        icon={<CircleExclamationPoint size={18} aria-hidden />}
        title="This rotation was interrupted"
        actions={
          <button type="button" className="btn-primary" onClick={onResume} disabled={locked}>
            <Play size={14} aria-hidden />
            Resume
          </button>
        }
      >
        {targetsLabel(leftHosts, leftAccounts)} did not finish. Resume to complete {left === 1 ? "it" : "them"} safely.
      </Banner>
    );
  }

  switch (job.state) {
    case "awaiting_finalize": {
      const finishing = busy?.kind === "finalize";
      const finishButton = (
        <button type="button" className="btn-primary" onClick={onFinish} disabled={locked}>
          {finishing && <LoaderCircle size={14} className="animate-spin" aria-hidden />}
          {finishing ? "Finishing" : "Finish"}
        </button>
      );
      const attention = notDone + notDoneAccounts;
      if (attention === 0) {
        const title =
          accountCount === 0 ? "Every host accepts the new key" : hostCount === 0 ? "Every account has the new key" : "Every host and account has the new key";
        return (
          <Banner tone="ok" icon={<CircleCheck size={18} aria-hidden />} title={title} actions={finishButton}>
            Finish to put the new key in place of <span className="font-mono">{oldName}</span> on this computer. Until then, your local key is
            unchanged.
          </Banner>
        );
      }
      return (
        <Banner
          tone="warn"
          icon={<CircleExclamationPoint size={18} aria-hidden />}
          title={`${targetsLabel(notDone, notDoneAccounts)} ${attention === 1 ? "needs" : "need"} attention`}
          actions={
            <>
              {retryable + retryableAccounts > 0 && (
                <button type="button" className="btn-secondary" onClick={onRetryAll} disabled={locked}>
                  {busy?.kind === "retry" && !busy.hostId && !busy.accountId ? (
                    <LoaderCircle size={14} className="animate-spin" aria-hidden />
                  ) : (
                    <RotateCcw size={14} aria-hidden />
                  )}
                  {retryLabel(retryable, retryableAccounts)}
                </button>
              )}
              {finishButton}
            </>
          }
        >
          {notDoneAccounts === 0
            ? "Retry the hosts that did not finish, or finish now and update them later."
            : notDone === 0
              ? "Retry the accounts that did not finish, or finish now and update them later."
              : "Retry the hosts and accounts that did not finish, or finish now and update them later."}{" "}
          Your local key is unchanged until you finish.
        </Banner>
      );
    }
    case "finalized": {
      const live = job.finalize?.livePrivatePath || job.oldKey.privatePath;
      return (
        <Banner tone="ok" icon={<CircleCheck size={18} aria-hidden />} title="Rotation finished">
          {live === job.oldKey.privatePath ? (
            <>
              The new key replaced <span className="font-mono">{tildePath(live)}</span>.
            </>
          ) : (
            <>
              <span className="font-mono">{oldName}</span> was replaced by <span className="font-mono">{tildePath(live)}</span>.
            </>
          )}{" "}
          {job.finalize?.archiveDir ? "The old key is archived." : "The archived old key has been deleted."}
        </Banner>
      );
    }
    case "reverted":
      return (
        <Banner tone="muted" icon={<Undo2 size={18} aria-hidden />} title="Rotation reverted">
          The {accountCount === 0 ? "hosts" : hostCount === 0 ? "accounts" : "hosts and accounts"} in this rotation were rolled back and{" "}
          <span className="font-mono">{oldName}</span> is in use again.
        </Banner>
      );
    default:
      return null;
  }
}

/** RemoveBanner is StatusBanner for a removal: there is nothing to finish. */
function RemoveBanner({
  job,
  interrupted,
  running,
  busy,
  retryable,
  locked,
  onResume,
  onRetryAll,
}: {
  job: Job;
  interrupted: boolean;
  running: boolean;
  busy: Busy | null;
  retryable: number;
  locked: boolean;
  onResume: () => void;
  onRetryAll: () => void;
}) {
  const hosts = jobHosts(job);
  const total = hosts.length;
  const fp = <span className="font-mono">{shortFingerprint(job.removeFingerprint ?? "")}</span>;
  const retryButton =
    retryable > 0 ? (
      <button type="button" className="btn-secondary" onClick={onRetryAll} disabled={locked}>
        {busy?.kind === "retry" && !busy.hostId ? <LoaderCircle size={14} className="animate-spin" aria-hidden /> : <RotateCcw size={14} aria-hidden />}
        Retry {retryable === 1 ? "host" : `${retryable} hosts`}
      </button>
    ) : undefined;

  if (running) {
    const title = busy?.kind === "resume" ? "Resuming the removal" : busy?.kind === "retry" ? "Retrying" : "Removal in progress";
    return (
      <Banner tone="progress" icon={<LoaderCircle size={18} className="animate-spin" aria-hidden />} title={title}>
        {finishedCount(job)} of {plural(total, "host")} finished. On each host, a fresh sign-in with a key you hold must work before the removal is
        kept.
      </Banner>
    );
  }

  if (interrupted) {
    const left = hosts.filter((h) => hostOutcome(h) === "in_progress" || hostOutcome(h) === "interrupted").length;
    return (
      <Banner
        tone="warn"
        icon={<CircleExclamationPoint size={18} aria-hidden />}
        title="This removal was interrupted"
        actions={
          <button type="button" className="btn-primary" onClick={onResume} disabled={locked}>
            <Play size={14} aria-hidden />
            Resume
          </button>
        }
      >
        {plural(left, "host")} did not finish. Resume to complete {left === 1 ? "it" : "them"} safely.
      </Banner>
    );
  }

  switch (job.state) {
    case "completed": {
      const c = outcomeCounts(job);
      const attention = c.failed + c.partial + c.interrupted + c.in_progress;
      const skipped = c.skipped + c.unsupported;
      if (attention > 0) {
        return (
          <Banner
            tone="warn"
            icon={<CircleExclamationPoint size={18} aria-hidden />}
            title={`${plural(attention, "host")} ${attention === 1 ? "needs" : "need"} attention`}
            actions={retryButton}
          >
            The key may still be on {attention === 1 ? "this host" : "these hosts"}. Retry, or roll back the hosts it was removed from.
          </Banner>
        );
      }
      if (skipped > 0) {
        return (
          <Banner tone="muted" icon={<Info size={18} aria-hidden />} title={`Removed from ${c.done} of ${plural(total, "host")}`} actions={retryButton}>
            rossh left {fp} on {plural(skipped, "host")} so you are not locked out. Each host shows why. Add another key you hold to those hosts and
            retry, or rotate the key instead.
          </Banner>
        );
      }
      return (
        <Banner tone="ok" icon={<CircleCheck size={18} aria-hidden />} title={c.done > 0 ? "Key removed" : "Nothing left to remove"}>
          {c.done > 0 ? (
            <>
              {fp} is no longer in authorized_keys on {plural(c.done, "host")}, and a key you hold still signs in to each of them.
            </>
          ) : (
            <>Every host in this removal was rolled back.</>
          )}
        </Banner>
      );
    }
    case "reverted":
      return (
        <Banner tone="muted" icon={<Undo2 size={18} aria-hidden />} title="Removal reverted">
          The removed lines of {fp} were put back on every host they were removed from.
        </Banner>
      );
    default:
      return null;
  }
}

/** GrantBanner is StatusBanner for a grant: there is nothing to finish. */
function GrantBanner({
  job,
  interrupted,
  running,
  busy,
  retryable,
  locked,
  onResume,
  onRetryAll,
}: {
  job: Job;
  interrupted: boolean;
  running: boolean;
  busy: Busy | null;
  retryable: number;
  locked: boolean;
  onResume: () => void;
  onRetryAll: () => void;
}) {
  const hosts = jobHosts(job);
  const total = hosts.length;
  const who = grantWho(job);
  const until = job.grant?.expires;
  const retryButton =
    retryable > 0 ? (
      <button type="button" className="btn-secondary" onClick={onRetryAll} disabled={locked}>
        {busy?.kind === "retry" && !busy.hostId ? <LoaderCircle size={14} className="animate-spin" aria-hidden /> : <RotateCcw size={14} aria-hidden />}
        Retry {retryable === 1 ? "host" : `${retryable} hosts`}
      </button>
    ) : undefined;

  if (running) {
    const title = busy?.kind === "resume" ? "Resuming the grant" : busy?.kind === "retry" ? "Retrying" : "Granting access";
    return (
      <Banner tone="progress" icon={<LoaderCircle size={18} className="animate-spin" aria-hidden />} title={title}>
        {finishedCount(job)} of {plural(total, "host")} finished. On each host, your own fresh sign-in must still work before the new line is kept.
      </Banner>
    );
  }

  if (interrupted) {
    const left = hosts.filter((h) => hostOutcome(h) === "in_progress" || hostOutcome(h) === "interrupted").length;
    return (
      <Banner
        tone="warn"
        icon={<CircleExclamationPoint size={18} aria-hidden />}
        title="This grant was interrupted"
        actions={
          <button type="button" className="btn-primary" onClick={onResume} disabled={locked}>
            <Play size={14} aria-hidden />
            Resume
          </button>
        }
      >
        {plural(left, "host")} did not finish. Resume to complete {left === 1 ? "it" : "them"} safely.
      </Banner>
    );
  }

  switch (job.state) {
    case "completed": {
      const c = outcomeCounts(job);
      const attention = c.failed + c.partial + c.interrupted + c.in_progress;
      const unchanged = c.skipped + c.unsupported + c.different;
      const granted = c.done + c.present;
      if (attention > 0) {
        return (
          <Banner
            tone="warn"
            icon={<CircleExclamationPoint size={18} aria-hidden />}
            title={`${plural(attention, "host")} ${attention === 1 ? "needs" : "need"} attention`}
            actions={retryButton}
          >
            The access may not be in place on {attention === 1 ? "this host" : "these hosts"}. Each host shows why. Retry, or roll back the hosts it was
            added to.
          </Banner>
        );
      }
      if (unchanged > 0) {
        return (
          <Banner tone="muted" icon={<Info size={18} aria-hidden />} title={`Granted on ${granted} of ${plural(total, "host")}`} actions={retryButton}>
            rossh did not change {plural(unchanged, "host")}. Each host shows why.
          </Banner>
        );
      }
      return (
        <Banner tone="ok" icon={<CircleCheck size={18} aria-hidden />} title={granted > 0 ? "Access granted" : "Nothing left granted"}>
          {granted > 0 ? (
            <>
              {who} can sign in to {plural(granted, "host")} with {plural((job.grant?.keys ?? []).length, "key")}
              {until ? <> until {until}</> : null}. Roll back a host, or revert the whole grant, to take the access away again.
            </>
          ) : (
            <>Every host in this grant was rolled back.</>
          )}
        </Banner>
      );
    }
    case "reverted":
      return (
        <Banner tone="muted" icon={<Undo2 size={18} aria-hidden />} title="Grant reverted">
          The lines this grant added were removed. Hosts that already had the key keep it.
        </Banner>
      );
    default:
      return null;
  }
}

const BANNER_TONES = {
  ok: {
    box: "border-emerald-300/70 bg-emerald-50/80 dark:border-emerald-400/25 dark:bg-emerald-500/[0.07]",
    icon: "text-emerald-600 dark:text-emerald-400",
    title: "text-emerald-950 dark:text-emerald-100",
    body: "text-emerald-900/80 dark:text-emerald-200/75",
  },
  warn: {
    box: "border-amber-300/70 bg-amber-50/80 dark:border-amber-400/25 dark:bg-amber-500/[0.07]",
    icon: "text-amber-600 dark:text-amber-400",
    title: "text-amber-950 dark:text-amber-100",
    body: "text-amber-900/80 dark:text-amber-200/75",
  },
  progress: {
    box: "border-accent-200/80 bg-accent-50/70 dark:border-accent-400/25 dark:bg-accent-500/[0.07]",
    icon: "text-accent-600 dark:text-accent-400",
    title: "text-accent-950 dark:text-accent-100",
    body: "text-accent-900/80 dark:text-accent-200/75",
  },
  muted: {
    box: "border-zinc-200 bg-zinc-50 dark:border-zinc-800 dark:bg-zinc-900/60",
    icon: "text-zinc-500 dark:text-zinc-400",
    title: "text-zinc-900 dark:text-zinc-100",
    body: "text-zinc-600 dark:text-zinc-400",
  },
  error: {
    box: "border-rose-300/70 bg-rose-50/80 dark:border-rose-400/25 dark:bg-rose-500/[0.07]",
    icon: "text-rose-600 dark:text-rose-400",
    title: "text-rose-950 dark:text-rose-100",
    body: "text-rose-900/80 dark:text-rose-200/75",
  },
} as const;

export function Banner({
  tone,
  icon,
  title,
  children,
  actions,
  onClose,
}: {
  tone: keyof typeof BANNER_TONES;
  icon: ReactNode;
  title: ReactNode;
  children?: ReactNode;
  actions?: ReactNode;
  onClose?: () => void;
}) {
  const t = BANNER_TONES[tone];
  return (
    <div className={`flex animate-fade-in items-start gap-3.5 rounded-xl border px-5 py-4 ${t.box}`}>
      <span className={`mt-0.5 shrink-0 ${t.icon}`}>{icon}</span>
      <div className="min-w-0 flex-1">
        <h3 className={`font-semibold ${t.title}`}>{title}</h3>
        {children && <div className={`selectable mt-0.5 text-[13px] break-words ${t.body}`}>{children}</div>}
      </div>
      {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
      {onClose && (
        <button type="button" className="btn-icon -mt-0.5 -mr-1.5" onClick={onClose} aria-label="Dismiss">
          <X size={15} />
        </button>
      )}
    </div>
  );
}

function NoticeBox({ notice, onClose }: { notice: Notice; onClose: () => void }) {
  const icon =
    notice.tone === "ok" ? (
      <CircleCheck size={18} aria-hidden />
    ) : notice.tone === "error" ? (
      <CircleExclamationPoint size={18} aria-hidden />
    ) : (
      <Info size={18} aria-hidden />
    );
  return (
    <Banner tone={notice.tone === "info" ? "muted" : notice.tone} icon={icon} title={notice.title} onClose={onClose}>
      {notice.message}
    </Banner>
  );
}

function ConfirmFor({
  confirm,
  job,
  notDone,
  notDoneAccounts,
  onConfirm,
  onCancel,
}: {
  confirm: Confirm;
  job: Job;
  notDone: HostJob[];
  notDoneAccounts: AccountJob[];
  onConfirm: () => void;
  onCancel: () => void;
}) {
  const oldName = baseName(job.oldKey.privatePath);
  const finalized = job.state === "finalized";
  const remove = isRemoveJob(job);
  const fp = <span className="font-mono">{shortFingerprint(job.removeFingerprint ?? "")}</span>;
  const gitTouched = (job.gitReplacements ?? []).filter((r) => !!r.newKeyId || (r.removedKeyIds ?? []).length > 0);
  const cloudTouched = (job.cloudReplacements ?? []).filter((r) => (r.changes ?? []).some((c) => !!c.newKeyId || c.removed));
  const gitChanged = [...gitTouched, ...cloudTouched].map((r) => r.accountName || r.provider);
  const gitRemoved =
    gitTouched.some((r) => (r.removedKeyIds ?? []).length > 0) || cloudTouched.some((r) => (r.changes ?? []).some((c) => c.removed));

  const grant = isGrantJob(job);
  if (grant && confirm.kind === "rollback") {
    return (
      <ConfirmDialog title={`Roll back ${confirm.host.alias}?`} confirmLabel="Roll back" onConfirm={onConfirm} onCancel={onCancel}>
        <p>
          rossh removes the {plural((confirm.host.grantLines ?? []).length, "line")} this grant added to authorized_keys on{" "}
          <span className="font-medium">{confirm.host.alias}</span>. Every other line stays as it is, including keys that were there before.
        </p>
        <p>
          If someone changed the added line since, rossh leaves it and tells you. If the key is one you sign in with, another key of yours must
          still work there, or nothing is removed; afterwards a fresh sign-in must work, or the line is put back.
        </p>
      </ConfirmDialog>
    );
  }
  if (grant && confirm.kind === "revert") {
    return (
      <ConfirmDialog title="Revert the entire grant?" confirmLabel="Revert" tone="warn" onConfirm={onConfirm} onCancel={onCancel}>
        <p>rossh removes the lines this grant added on every host, so {grantWho(job)} can no longer sign in with them.</p>
        <p>Hosts that already had the key before this grant keep it.</p>
      </ConfirmDialog>
    );
  }
  if (remove && confirm.kind === "rollback") {
    return (
      <ConfirmDialog title={`Roll back ${confirm.host.alias}?`} confirmLabel="Roll back" onConfirm={onConfirm} onCancel={onCancel}>
        <p>
          rossh puts the removed lines of {fp} back in authorized_keys on <span className="font-medium">{confirm.host.alias}</span>, where they
          were. Every other line in the file stays as it is.
        </p>
      </ConfirmDialog>
    );
  }
  if (remove && confirm.kind === "revert") {
    return (
      <ConfirmDialog title="Revert the entire removal?" confirmLabel="Revert" tone="warn" onConfirm={onConfirm} onCancel={onCancel}>
        <p>rossh puts the removed lines of {fp} back on every host this job removed them from, so the key can sign in there again.</p>
        <p>Use this if something still needed the key.</p>
      </ConfirmDialog>
    );
  }

  switch (confirm.kind) {
    case "finishAnyway":
      return (
        <ConfirmDialog title="Finish anyway?" confirmLabel="Finish anyway" tone="warn" onConfirm={onConfirm} onCancel={onCancel}>
          <p>
            {notDoneAccounts.length === 0 ? "These hosts" : notDone.length === 0 ? "These accounts" : "These hosts and accounts"} did not complete
            the rotation. If you finish now, <span className="font-mono">{oldName}</span> is archived and the{" "}
            {notDoneAccounts.length === 0 ? "hosts" : notDone.length === 0 ? "accounts" : "hosts and accounts"} below will still need the old key
            until you update them.
          </p>
          <ul className="divide-y divide-zinc-100 overflow-hidden rounded-lg ring-1 ring-zinc-200/80 dark:divide-zinc-800 dark:ring-zinc-800">
            {notDone.map((h) => (
              <li key={h.hostId} className="flex items-center justify-between gap-3 px-3 py-2">
                <span className="min-w-0">
                  <span className="block truncate font-medium text-zinc-900 dark:text-zinc-100">{h.alias}</span>
                  <span className="block truncate font-mono text-[11.5px] text-zinc-500 dark:text-zinc-400">{h.endpoint}</span>
                </span>
                <StatusBadge view={hostStateView(h.state, h.error)} />
              </li>
            ))}
            {notDoneAccounts.map((a) => (
              <li key={a.accountId} className="flex items-center justify-between gap-3 px-3 py-2">
                <span className="min-w-0">
                  <span className="block truncate font-medium text-zinc-900 dark:text-zinc-100">{holderLabel({ name: a.name, provider: a.provider })}</span>
                  <span className="block truncate text-[11.5px] text-zinc-500 dark:text-zinc-400">
                    {a.kind === "cloud" ? "Cloud account" : "Git hosting account"}
                  </span>
                </span>
                <StatusBadge view={accountStateView(a)} />
              </li>
            ))}
          </ul>
          <p>
            You can still roll back {notDoneAccounts.length === 0 ? "hosts" : "hosts and accounts"} or revert the whole rotation afterwards, as long
            as the archived key is kept.
          </p>
        </ConfirmDialog>
      );
    case "rollback":
      return (
        <ConfirmDialog title={`Roll back ${confirm.host.alias}?`} confirmLabel="Roll back" onConfirm={onConfirm} onCancel={onCancel}>
          {finalized ? (
            <p>
              rossh puts the old key back in authorized_keys on <span className="font-medium">{confirm.host.alias}</span> and keeps the new
              one, so the host accepts both keys. Your local key does not change. To restore the old key on this computer, use Revert entire
              job.
            </p>
          ) : (
            <p>
              rossh puts the old key back in authorized_keys on <span className="font-medium">{confirm.host.alias}</span> and removes the new
              one. Every other line in the file stays as it is.
            </p>
          )}
        </ConfirmDialog>
      );
    case "rollbackAccount": {
      const a = confirm.account;
      const label = holderLabel({ name: a.name, provider: a.provider });
      const where = a.kind === "cloud" ? "its SSH key list" : "the account";
      return (
        <ConfirmDialog title={`Roll back ${label}?`} confirmLabel="Roll back" onConfirm={onConfirm} onCancel={onCancel}>
          {finalized ? (
            <p>
              rossh adds the old key to {where} again if it is missing and keeps the new key, so <span className="font-medium">{label}</span> holds
              both. Your local key does not change. To restore the old key on this computer, use Revert entire job.
            </p>
          ) : (
            <p>
              rossh adds the old key to {where} again if it is missing, checks with a fresh listing that it is there, and only then removes the new
              key from <span className="font-medium">{label}</span>. Other keys stay as they are.
            </p>
          )}
        </ConfirmDialog>
      );
    }
    case "revert":
      return (
        <ConfirmDialog title="Revert the entire rotation?" confirmLabel="Revert" tone="danger" onConfirm={onConfirm} onCancel={onCancel}>
          <p>
            {jobHosts(job).length > 0 && "rossh rolls back every host in this rotation: the old key goes back into authorized_keys and the new key is removed."}
            {jobAccounts(job).length > 0 &&
              (jobHosts(job).length > 0
                ? " Every account in it gets the old key back, and the new key is removed from it."
                : "rossh rolls back every account in this rotation: the old key goes back on the account and the new key is removed.")}
            {finalized && (
              <>
                {" "}
                Then the archived <span className="font-mono">{oldName}</span> is moved back to{" "}
                <span className="font-mono">{tildePath(job.oldKey.privatePath)}</span>.
              </>
            )}
          </p>
          <p>Use this if the new key causes problems. You can start a new rotation at any time.</p>
          {gitChanged.length > 0 && (
            <p className="rounded-lg border border-amber-300/60 bg-amber-50/60 p-3 text-amber-950/80 dark:border-amber-400/20 dark:bg-amber-500/[0.06] dark:text-amber-100/80">
              The key was already replaced on {gitChanged.join(", ")}. Reverting does not change those accounts: they keep the new key
              {gitRemoved ? " and no longer have the old one" : ""}. Add the old public key there again before you rely on it.
            </p>
          )}
        </ConfirmDialog>
      );
    case "cleanup": {
      const n = jobHosts(job).filter((h) => h.backupPath).length;
      return (
        <ConfirmDialog title="Clean up backups?" confirmLabel="Delete backups" onConfirm={onConfirm} onCancel={onCancel}>
          <p>
            rossh deletes the authorized_keys backups it made on {plural(n, "host")}. Rollback doesn't need them; they are only a manual safety
            net. Do this once you are sure everything works.
          </p>
        </ConfirmDialog>
      );
    }
    case "archive":
      return (
        <ConfirmDialog title="Delete the archived key?" confirmLabel="Delete key" tone="danger" onConfirm={onConfirm} onCancel={onCancel}>
          <p>
            rossh overwrites the archived <span className="font-mono">{oldName}</span> and then deletes it. After this, the rotation can no
            longer be rolled back or reverted.
          </p>
          <p className="text-[12.5px] text-zinc-500 dark:text-zinc-400">
            On SSDs and APFS volumes, overwriting a file can't guarantee that every copy of the data is gone from the disk.
          </p>
        </ConfirmDialog>
      );
  }
}

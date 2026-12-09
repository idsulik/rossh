// jobs.ts holds the rules the result and History screens share: how a job and
// its hosts are summarised, which actions apply to them, and how to keep a job
// up to date from job:update events.

import { useEffect, useRef, useState } from "react";
import * as api from "./api";
import type { AccountJob, AccountView, HostJob, Job } from "./api";
import { baseName, plural, shortFingerprint } from "./format";
import { grantAdded, grantWho } from "./grant";
import { hostStateView, jobStateView } from "./status";
import type { StateView } from "./status";

/** Shown instead of an error when a backend action is not wired up yet. */
export const NOT_IMPLEMENTED_NOTICE = "This action will be available in a later build";

/** isNotImplemented reports whether a call failed because the backend action is not available yet. */
export function isNotImplemented(err: unknown): boolean {
  return /not implemented yet/i.test(api.errorMessage(err));
}

/** isNotAllHostsDone reports whether finishing was refused because some hosts are not done. */
export function isNotAllHostsDone(err: unknown): boolean {
  return /not (all hosts are |all )?done|hosts are not done|use force|finish anyway/i.test(api.errorMessage(err));
}

/** isCancelled reports whether the user cancelled a prompt the call was waiting on. */
export function isCancelled(err: unknown): boolean {
  return /cancelled by the user/i.test(api.errorMessage(err));
}

const IN_PROGRESS = new Set<string>(["pending", "backed_up", "new_added", "verified", "removing", "granting"]);

/** isRemoveJob reports whether a job removes a key (rather than rotating one). */
export function isRemoveJob(job: Job): boolean {
  return job.kind === "remove";
}

/** isGrantJob reports whether a job grants access (adds other people's keys). */
export function isGrantJob(job: Job): boolean {
  return job.kind === "grant";
}

/** isHostOnlyJob reports whether a job only changes hosts (a removal or a grant): it has nothing to finish. */
export function isHostOnlyJob(job: Job): boolean {
  return isRemoveJob(job) || isGrantJob(job);
}

/**
 * jobTitle names a job: "Rotation of id_rsa", or for a removal "Removed key
 * SHA256:… from N hosts" (the hosts it was removed from; all selected hosts
 * while it runs).
 */
export function jobTitle(job: Job): string {
  if (isGrantJob(job)) {
    const hosts = jobHosts(job);
    const who = grantWho(job);
    if (job.state === "running") return `Granting access for ${who} to ${plural(hosts.length, "host")}`;
    const granted = hosts.filter((h) => h.state === "done" || h.state === "already_present" || (job.state === "reverted" && h.state === "rolled_back")).length;
    return `Access for ${who} on ${plural(granted, "host")}`;
  }
  if (!isRemoveJob(job)) return `Rotation of ${baseName(job.oldKey.privatePath)}`;
  const fp = shortFingerprint(job.removeFingerprint ?? "");
  const hosts = jobHosts(job);
  if (job.state === "running") return `Removing key ${fp} from ${plural(hosts.length, "host")}`;
  const removed = hosts.filter((h) => h.state === "done" || (job.state === "reverted" && h.state === "rolled_back" && (h.oldLines ?? []).length > 0)).length;
  return `Removed key ${fp} from ${plural(removed, "host")}`;
}

/** The per-host outcomes a job summary counts. */
export type Outcome =
  | "done"
  | "present"
  | "different"
  | "partial"
  | "failed"
  | "skipped"
  | "unsupported"
  | "rolled_back"
  | "interrupted"
  | "in_progress";

export const OUTCOME_ORDER: Outcome[] = ["done", "present", "partial", "interrupted", "failed", "different", "skipped", "unsupported", "rolled_back", "in_progress"];

/** isInterrupted reports whether a host stopped half-way with an error. */
export function isInterrupted(h: HostJob): boolean {
  return IN_PROGRESS.has(h.state) && h.error.trim() !== "";
}

export function hostOutcome(h: HostJob): Outcome {
  if (IN_PROGRESS.has(h.state)) return h.error.trim() !== "" ? "interrupted" : "in_progress";
  switch (h.state) {
    case "done":
    case "partial":
    case "failed":
    case "skipped":
    case "unsupported":
    case "rolled_back":
      return h.state;
    case "already_present":
      return "present";
    case "present_different":
      return "different";
    default:
      return "in_progress";
  }
}

export function jobHosts(job: Job): HostJob[] {
  return job.hosts ?? [];
}

/**
 * jobAccounts lists the account targets of a rotation (empty for older jobs
 * and jobs without accounts). An account is a target of a job exactly when
 * this list holds its ID.
 */
export function jobAccounts(job: Job): AccountJob[] {
  return (job.accounts ?? []).filter((a): a is AccountJob => a != null);
}

/** isAccountTarget reports whether the job updates the account itself (see jobAccounts). */
export function isAccountTarget(job: Job, accountId: string): boolean {
  return jobAccounts(job).some((a) => a.accountId === accountId);
}

/**
 * nonTargetAccounts keeps the accounts a rotation did not update itself
 * (older jobs, or accounts added later): only those are offered the
 * replacement after the rotation is finished.
 */
export function nonTargetAccounts(job: Job, accounts: AccountView[]): AccountView[] {
  return accounts.filter((v) => !isAccountTarget(job, v.account.id));
}

const ACCOUNT_IN_PROGRESS = new Set<string>(["pending", "new_added", "verified"]);

/** isAccountInterrupted reports whether an account stopped half-way with an error; Resume or Retry continues it. */
export function isAccountInterrupted(a: AccountJob): boolean {
  return ACCOUNT_IN_PROGRESS.has(a.state) && a.error.trim() !== "";
}

export function accountOutcome(a: AccountJob): Outcome {
  if (ACCOUNT_IN_PROGRESS.has(a.state)) return a.error.trim() !== "" ? "interrupted" : "in_progress";
  switch (a.state) {
    case "done":
    case "partial":
    case "failed":
    case "unsupported":
    case "rolled_back":
      return a.state;
    default:
      return "in_progress";
  }
}

/** accountStateView is the status badge of an account target; it reuses the host badges. */
export function accountStateView(a: AccountJob): StateView {
  if (a.kind === "cloud" && a.state === "new_added" && a.error.trim() === "") {
    return { label: "Updating key list", tone: "progress", icon: "spinner" };
  }
  return hostStateView(a.state, a.error);
}

/** accountNote is the one-line explanation shown next to an account target's status. */
export function accountNote(a: AccountJob): string {
  const cloud = a.kind === "cloud";
  switch (accountOutcome(a)) {
    case "done":
      return cloud ? "The old key was replaced in the key list." : "New key verified. Old key removed.";
    case "partial":
      return cloud
        ? "The new key is in the key list, but an old entry was kept or a region was not checked."
        : "The new key works. The old key is still on the account.";
    case "failed":
      return cloud ? "The key list was not fully updated." : "The new key was removed again. The old key still works.";
    case "unsupported":
      return "Not modified.";
    case "rolled_back":
      return a.keptNewKey ? "Old key added back. The new key was kept." : "Old key restored. New key removed.";
    case "interrupted":
      if (a.state === "pending") return "Stopped before any change was made.";
      if (cloud) return "Stopped while the key list was being changed. Retry continues safely.";
      return a.state === "verified"
        ? "Stopped before the old key was removed. Both keys work."
        : "Stopped after the new key was added. Both keys are on the account.";
    default:
      switch (a.state) {
        case "pending":
          return "Waiting to start. Accounts run after the hosts.";
        case "new_added":
          return cloud ? "Replacing the old key in the key list." : "Added the new key. Verifying over SSH.";
        case "verified":
          return "Signed in with the new key. Removing the old one.";
        default:
          return "";
      }
  }
}

/** notDoneAccounts is notDoneHosts for the account targets. */
export function notDoneAccounts(job: Job): AccountJob[] {
  return jobAccounts(job).filter((a) => a.state !== "done" && a.state !== "unsupported" && a.state !== "rolled_back");
}

/** canRetryAccount reports whether Retry applies to an account target: any state but Done and Rolled back, once it stopped. */
export function canRetryAccount(job: Job, a: AccountJob): boolean {
  if (isHostOnlyJob(job) || !isOpen(job)) return false;
  if (a.state === "done" || a.state === "rolled_back") return false;
  return accountOutcome(a) !== "in_progress";
}

export function retryableAccounts(job: Job): AccountJob[] {
  return jobAccounts(job).filter((a) => canRetryAccount(job, a));
}

/** accountNeedsRevert reports whether rossh may have changed an account (rotation.AccountJob.NeedsRevert). */
export function accountNeedsRevert(a: AccountJob): boolean {
  switch (a.state) {
    case "rolled_back":
      return a.keptNewKey;
    case "unsupported":
      return false;
    case "pending":
      return !!a.newTitle || !!a.cloud;
    default:
      return true;
  }
}

/** canRollbackAccount reports whether Rollback applies to an account target. */
export function canRollbackAccount(job: Job, a: AccountJob): boolean {
  if (isHostOnlyJob(job)) return false;
  if (job.state !== "awaiting_finalize" && job.state !== "finalized") return false;
  if (job.state === "awaiting_finalize" && job.finalize) return false;
  if (archiveDeleted(job)) return false;
  if (a.state === "rolled_back") return false;
  return accountNeedsRevert(a);
}

export function outcomeCounts(job: Job): Record<Outcome, number> {
  const c: Record<Outcome, number> = {
    done: 0,
    present: 0,
    different: 0,
    partial: 0,
    failed: 0,
    skipped: 0,
    unsupported: 0,
    rolled_back: 0,
    interrupted: 0,
    in_progress: 0,
  };
  for (const h of jobHosts(job)) c[hostOutcome(h)]++;
  for (const a of jobAccounts(job)) c[accountOutcome(a)]++;
  return c;
}

/** finishedCount counts hosts and accounts that are no longer being worked on in the current run. */
export function finishedCount(job: Job): number {
  return (
    jobHosts(job).filter((h) => hostOutcome(h) !== "in_progress").length + jobAccounts(job).filter((a) => accountOutcome(a) !== "in_progress").length
  );
}

/** targetCount counts the hosts and accounts of a job. */
export function targetCount(job: Job): number {
  return jobHosts(job).length + jobAccounts(job).length;
}

/**
 * notDoneHosts lists the hosts that would still need the old key if the job
 * were finished now. Unsupported and rolled back hosts were never meant to
 * move to the new key, so they do not count. For a removal, it lists the
 * hosts that may still hold the key: failed, skipped and unfinished ones.
 */
export function notDoneHosts(job: Job): HostJob[] {
  return jobHosts(job).filter((h) => h.state !== "done" && h.state !== "unsupported" && h.state !== "rolled_back");
}

/** isOpen reports whether hosts of the job can still be run (resumed or retried). */
export function isOpen(job: Job): boolean {
  if (isHostOnlyJob(job)) return job.state === "running" || job.state === "completed";
  return job.state === "running" || job.state === "awaiting_finalize";
}

/**
 * canRetryHost reports whether Retry applies to a host: Partial, Failed or
 * Interrupted; in a removal also Skipped (for example after another key
 * was added to the host).
 */
export function canRetryHost(job: Job, h: HostJob): boolean {
  if (!isOpen(job)) return false;
  if (isRemoveJob(job) && h.state === "skipped") return true;
  if (isGrantJob(job) && (h.state === "skipped" || h.state === "present_different")) return true;
  return h.state === "partial" || h.state === "failed" || isInterrupted(h);
}

export function retryableHosts(job: Job): HostJob[] {
  return jobHosts(job).filter((h) => canRetryHost(job, h));
}

/** hasArchive reports whether the job's archived old key is still present. */
export function hasArchive(job: Job): boolean {
  return job.state === "finalized" && !!job.finalize?.archiveDir;
}

/** archiveDeleted reports whether the archived old key of a finished job was deleted. */
export function archiveDeleted(job: Job): boolean {
  return job.state === "finalized" && !job.finalize?.archiveDir;
}

const TOUCHED = new Set<string>(["new_added", "verified", "partial", "done"]);

/** removedFrom reports whether rossh removed (or may have removed) the key's lines from a host of a removal. */
function removedFrom(h: HostJob): boolean {
  return (h.state === "done" || h.state === "removing") && (h.oldLines ?? []).length > 0;
}

/** canRollbackHost reports whether Rollback applies to a host. */
export function canRollbackHost(job: Job, h: HostJob): boolean {
  if (isRemoveJob(job)) return (job.state === "running" || job.state === "completed") && removedFrom(h);
  if (isGrantJob(job)) return (job.state === "running" || job.state === "completed") && grantAdded(h);
  if (job.state !== "awaiting_finalize" && job.state !== "finalized") return false;
  if (archiveDeleted(job)) return false;
  return TOUCHED.has(h.state);
}

/** canRevert reports whether "Revert entire job" applies. */
export function canRevert(job: Job): boolean {
  if (isRemoveJob(job)) return (job.state === "running" || job.state === "completed") && jobHosts(job).some(removedFrom);
  if (isGrantJob(job)) return (job.state === "running" || job.state === "completed") && jobHosts(job).some(grantAdded);
  if (job.state === "awaiting_finalize") return true;
  return job.state === "finalized" && hasArchive(job);
}

/** hasBackups reports whether any remote authorized_keys backup of the job remains. */
export function hasBackups(job: Job): boolean {
  return job.state !== "running" && jobHosts(job).some((h) => h.backupPath !== "");
}

/**
 * jobStatusView describes a whole job. A running job that is not executing
 * in this process was interrupted and can be resumed.
 */
export function jobStatusView(job: Job, interrupted: boolean): StateView {
  if (isHostOnlyJob(job) && job.state === "completed") {
    const c = outcomeCounts(job);
    if (c.failed + c.partial + c.interrupted + c.in_progress > 0) return { label: "Needs attention", tone: "warn", icon: "alert" };
    if (c.skipped + c.unsupported + c.different > 0) return { label: "Completed with exceptions", tone: "ok", icon: "check" };
    return jobStateView("completed");
  }
  switch (job.state) {
    case "running":
      return interrupted
        ? { label: "Interrupted", tone: "warn", icon: "pause" }
        : { label: "Running", tone: "progress", icon: "spinner" };
    case "awaiting_finalize":
      return notDoneHosts(job).length + notDoneAccounts(job).length > 0
        ? { label: "Needs attention", tone: "warn", icon: "alert" }
        : { label: "Ready to finish", tone: "progress", icon: "dot" };
    case "finalized":
      return job.finalize?.forced
        ? { label: "Finished with exceptions", tone: "ok", icon: "check" }
        : { label: "Finished", tone: "ok", icon: "check" };
    case "reverted":
      return { label: "Reverted", tone: "muted", icon: "undo" };
    default:
      return { label: "Unknown", tone: "muted", icon: "dot" };
  }
}

/** hostNote is the one-line explanation shown next to a host's status; kind is the job's kind. */
export function hostNote(h: HostJob, kind = "rotate"): string {
  if (kind === "remove") return removeHostNote(h);
  if (kind === "grant") return grantHostNote(h);
  switch (hostOutcome(h)) {
    case "done":
      return "New key verified. Old key removed.";
    case "partial":
      return "New key works. The old key is still on the server.";
    case "failed":
      return "The old key still works.";
    case "unsupported":
      return "Not modified.";
    case "rolled_back":
      return "Old key restored.";
    case "interrupted":
      return h.state === "new_added" || h.state === "verified"
        ? "Stopped before the old key was removed. Both keys work."
        : "Stopped before any change was made.";
    default:
      switch (h.state) {
        case "pending":
          return "Waiting to start.";
        case "backed_up":
          return "Backed up authorized_keys.";
        case "new_added":
          return "Added the new key. Verifying.";
        case "verified":
          return "Signed in with the new key. Removing the old one.";
        default:
          return "";
      }
  }
}

/** removeHostNote is hostNote for a host of a removal. A skipped host's reason is its error, shown below. */
function removeHostNote(h: HostJob): string {
  switch (hostOutcome(h)) {
    case "done":
      return "Key removed. A fresh sign-in with your key still works.";
    case "failed":
      return "The key is still on the server.";
    case "partial":
      return "Your key still works, but this key is still in the file. Retry this host.";
    case "skipped":
      return "Not modified. The key is still on the server.";
    case "unsupported":
      return "Not modified.";
    case "rolled_back":
      return "The removed lines were put back.";
    case "interrupted":
      return h.state === "removing" ? "Not confirmed yet. Retry to check this host again." : "Stopped before any change was made.";
    default:
      switch (h.state) {
        case "pending":
          return "Waiting to start.";
        case "backed_up":
          return "Backed up authorized_keys.";
        case "removing":
          return "Removing the key. Verifying with a fresh sign-in.";
        default:
          return "";
      }
  }
}

/** grantHostNote is hostNote for a host of a grant. A skipped host's reason is its error, shown below. */
function grantHostNote(h: HostJob): string {
  const present = (h.grantPresent ?? []).length;
  switch (hostOutcome(h)) {
    case "done":
      return present > 0
        ? `Added ${plural((h.grantLines ?? []).length, "line")}; ${plural(present, "key")} already there. Your own sign-in still works.`
        : "Access granted. Your own sign-in still works.";
    case "present":
      return "Already in authorized_keys with these options. Nothing was changed.";
    case "different":
      return "Already in authorized_keys with other options. Nothing was changed.";
    case "failed":
      return "Not granted.";
    case "partial":
      return "Added, but the file changed meanwhile. Check it.";
    case "skipped":
      return "Not granted. The file was not modified.";
    case "unsupported":
      return "Not modified.";
    case "rolled_back":
      return "The added lines were removed.";
    case "interrupted":
      return h.state === "granting" ? "Not confirmed yet. Retry to check this host again." : "Stopped before any change was made.";
    default:
      switch (h.state) {
        case "pending":
          return "Waiting to start.";
        case "backed_up":
          return "Backed up authorized_keys.";
        case "granting":
          return "Adding the key. Verifying with a fresh sign-in.";
        default:
          return "";
      }
  }
}

/**
 * useLiveJob keeps a job up to date from job:update events. It also loads
 * the job once, for updates emitted before the subscription started; that
 * snapshot is ignored if an event has already arrived.
 */
export function useLiveJob(jobId: string, initial?: Job | null): [Job | null, () => Promise<void>] {
  const [job, setJob] = useState<Job | null>(initial && initial.id === jobId ? initial : null);
  const gotEvent = useRef(false);

  useEffect(() => {
    gotEvent.current = false;
    if (!jobId) {
      setJob(null);
      return;
    }
    const off = api.onEvent<Job | null>(api.EVENTS.jobUpdate, (j) => {
      if (j && j.id === jobId) {
        gotEvent.current = true;
        setJob(j);
      }
    });
    api
      .listJobs()
      .then((all) => {
        const found = all.find((j) => j.id === jobId);
        if (found && !gotEvent.current) setJob(found);
      })
      .catch(() => undefined);
    return off;
  }, [jobId]);

  const refresh = async () => {
    if (!jobId) return;
    try {
      const found = (await api.listJobs()).find((j) => j.id === jobId);
      if (found) setJob(found);
    } catch {
      // Keep the last known state; events still update it.
    }
  };

  return [job, refresh];
}

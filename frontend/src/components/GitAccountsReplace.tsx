import { useState } from "react";
import { GitBranch, LoaderCircle, RefreshCw, Replace, Settings } from "lucide-react";
import * as api from "../lib/api";
import type { AccountView, Job, Replacement } from "../lib/api";
import { accountLabel, isCloud, providerInfo, replaceInProgress, replaceStateView } from "../lib/accounts";
import { useData } from "../lib/data";
import { nonTargetAccounts } from "../lib/jobs";
import { plural } from "../lib/format";
import { useRouter } from "../lib/router";
import { StatusBadge } from "./StatusBadge";

interface Row {
  id: string;
  label: string;
  provider: string;
  view?: AccountView;
  record?: Replacement;
  hasOld: boolean;
  /** Why this account's keys could not be listed (or "Not checked yet."); "" when they were. */
  listError: string;
}

/**
 * GitAccountsReplace lists the Git hosting accounts that hold a finished
 * rotation's old key, with "Replace on <account>": rossh adds the new key,
 * checks it with an SSH login to the provider, and only then removes the old
 * key. Each account's outcome is recorded in the job. An account whose keys
 * could not be listed is shown with the reason, never as not holding the key.
 * Accounts that were targets of the rotation are not listed here.
 */
export function GitAccountsReplace({ job }: { job: Job }) {
  const data = useData();
  const { accountKeys, accountKeysLoading, accountsError, reloadAccounts } = data;
  // Accounts the rotation updated itself are retried or rolled back in the
  // job instead, and the backend refuses to replace the key on them.
  const accounts = nonTargetAccounts(job, data.accounts).filter((v) => !isCloud(v.account.provider));
  const { navigate } = useRouter();
  const [busy, setBusy] = useState<string | null>(null);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const records = job.gitReplacements ?? [];
  const oldFP = job.oldKey.fingerprint;
  const finished = job.state === "finalized";

  const rows: Row[] = [];
  for (const v of accounts) {
    const a = v.account;
    const record = records.find((r) => r.accountId === a.id);
    const listed = accountKeys[a.id];
    const hasOld = !!listed && !listed.error && listed.keys.some((k) => k.fingerprint === oldFP);
    const listError = listed ? listed.error : accountKeysLoading ? "" : "Not checked yet.";
    if (hasOld || record || listError) rows.push({ id: a.id, label: accountLabel(a), provider: a.provider, view: v, record, hasOld, listError });
  }
  // Records of accounts that were removed since.
  for (const r of records) {
    if (!rows.some((x) => x.id === r.accountId)) {
      rows.push({ id: r.accountId, label: r.accountName || providerInfo(r.provider).label, provider: r.provider, record: r, hasOld: false, listError: "" });
    }
  }

  const replace = async (row: Row) => {
    setBusy(row.id);
    setErrors((e) => ({ ...e, [row.id]: "" }));
    try {
      await api.replaceOnAccount(job.id, row.id);
    } catch (err) {
      setErrors((e) => ({ ...e, [row.id]: api.errorMessage(err) }));
    } finally {
      setBusy(null);
      void reloadAccounts();
    }
  };

  const listFailure = accountsError && (
    <div className="mb-2.5 flex items-start gap-3 rounded-lg border border-rose-300/60 bg-rose-50/60 px-3.5 py-2.5 text-[12.5px] dark:border-rose-400/20 dark:bg-rose-500/[0.06]">
      <span className="min-w-0 flex-1 text-rose-900/80 dark:text-rose-200/80">
        rossh could not read your Git hosting accounts, so it cannot tell which of them still hold the old key:{" "}
        <span className="selectable break-words">{accountsError}</span>
      </span>
      <button type="button" className="btn-secondary h-7 shrink-0 px-2.5 text-[12.5px]" onClick={() => void reloadAccounts()}>
        <RefreshCw size={12} aria-hidden /> Check again
      </button>
    </div>
  );

  if (accounts.length === 0 && records.length === 0 && !accountsError) {
    return (
      <div className="flex items-center gap-3 rounded-lg border border-dashed border-zinc-300 px-3.5 py-3 text-[12.5px] text-zinc-500 dark:border-zinc-700 dark:text-zinc-400">
        <GitBranch size={15} className="shrink-0 text-zinc-400" aria-hidden />
        <span className="flex-1">Add your GitHub, GitLab or Bitbucket accounts and rossh can replace the key there for you.</span>
        <button type="button" className="btn-secondary h-7 px-2.5 text-[12.5px]" onClick={() => navigate({ page: "settings" })}>
          <Settings size={13} aria-hidden />
          Add an account
        </button>
      </div>
    );
  }

  return (
    <div>
      {listFailure}
      {rows.length === 0 ? (
        accountsError ? null : (
        <p className="flex items-center gap-2 text-[12.5px] text-zinc-500 dark:text-zinc-400">
          {accountKeysLoading ? (
            <>
              <LoaderCircle size={13} className="animate-spin" aria-hidden /> Checking your accounts…
            </>
          ) : (
            <>None of your {plural(accounts.length, "account")} holds the old key.</>
          )}
          {!accountKeysLoading && (
            <button type="button" className="btn-ghost h-6 px-1.5 text-[12px]" onClick={() => void reloadAccounts()}>
              <RefreshCw size={12} aria-hidden /> Check again
            </button>
          )}
        </p>
        )
      ) : (
        <ul className="overflow-hidden rounded-lg ring-1 ring-zinc-200/80 dark:ring-zinc-800">
          {rows.map((row) => {
            const rec = row.record;
            const running = busy === row.id;
            const state = rec?.state ?? "";
            const done = state === "done" || (state === "not_found" && !row.hasOld);
            const needsToken = row.view?.token === "none";
            const err = errors[row.id];
            return (
              <li key={row.id} className="border-b border-zinc-100 px-3.5 py-2.5 last:border-b-0 dark:border-zinc-800/70">
                <div className="flex items-center gap-3">
                  <GitBranch size={15} className="shrink-0 text-zinc-400 dark:text-zinc-500" aria-hidden />
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                      <span className="font-medium text-zinc-800 dark:text-zinc-200">{row.label}</span>
                      <span className="text-[12px] text-zinc-500 dark:text-zinc-400">{providerInfo(row.provider).label}</span>
                      {rec ? (
                        <StatusBadge view={replaceStateView(state)} />
                      ) : row.hasOld ? (
                        <span className="text-[12px] text-amber-700 dark:text-amber-400">Has the old key</span>
                      ) : (
                        <span className="text-[12px] text-rose-700 dark:text-rose-400">Could not check this account; it may still hold the old key</span>
                      )}
                    </div>
                    {row.listError && (
                      <p className="selectable mt-0.5 text-[12.5px] break-words text-zinc-600 dark:text-zinc-400">
                        {rec ? "Could not list its keys: " : ""}
                        {row.listError}
                      </p>
                    )}
                    {rec?.state === "done" && rec.newTitle && (
                      <p className="mt-0.5 text-[12px] text-zinc-500 dark:text-zinc-400">
                        New key added as “{rec.newTitle}”, verified over SSH{rec.endpoint ? ` (${rec.endpoint})` : ""}; the old key was removed.
                      </p>
                    )}
                    {rec?.error && <p className="selectable mt-0.5 text-[12.5px] break-words text-zinc-600 dark:text-zinc-400">{rec.error}</p>}
                    {rec && replaceInProgress(state) && !running && (
                      <p className="mt-0.5 text-[12.5px] text-amber-700 dark:text-amber-400">
                        This was interrupted. Run it again; rossh picks up where it stopped and never removes the old key before the new one is
                        verified.
                      </p>
                    )}
                    {err && <p className="selectable mt-0.5 text-[12.5px] break-words text-rose-700 dark:text-rose-400">{err}</p>}
                  </div>
                  {row.listError && !rec && !needsToken && (
                    <button
                      type="button"
                      className="btn-secondary h-7 shrink-0 px-2.5 text-[12.5px]"
                      disabled={accountKeysLoading}
                      onClick={() => void reloadAccounts()}
                    >
                      {accountKeysLoading ? <LoaderCircle size={13} className="animate-spin" aria-hidden /> : <RefreshCw size={13} aria-hidden />}
                      Check again
                    </button>
                  )}
                  {!done &&
                    row.view &&
                    finished &&
                    (rec || row.hasOld || needsToken) &&
                    (needsToken ? (
                      <button type="button" className="btn-secondary h-7 shrink-0 px-2.5 text-[12.5px]" onClick={() => navigate({ page: "settings" })}>
                        Enter token
                      </button>
                    ) : (
                      <button
                        type="button"
                        className={`${rec ? "btn-secondary" : "btn-primary"} h-7 shrink-0 px-2.5 text-[12.5px]`}
                        disabled={busy !== null}
                        onClick={() => void replace(row)}
                      >
                        {running ? <LoaderCircle size={13} className="animate-spin" aria-hidden /> : <Replace size={13} aria-hidden />}
                        {rec && state !== "not_found" ? "Retry" : `Replace on ${row.label}`}
                      </button>
                    ))}
                </div>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}

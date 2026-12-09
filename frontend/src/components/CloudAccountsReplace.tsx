import { useState } from "react";
import { Cloud, LoaderCircle, RefreshCw, Replace, Settings } from "lucide-react";
import * as api from "../lib/api";
import type { AccountView, CloudKeyChange, CloudReplacement, Job } from "../lib/api";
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
  record?: CloudReplacement;
  /** Where the account holds the old key: "" for the whole account, else the AWS regions. */
  oldIn: string[];
  hasOld: boolean;
  /** Why this account's keys could not be listed (or "Not checked yet."); "" when they were. */
  listError: string;
}

/**
 * CloudAccountsReplace lists the cloud accounts whose SSH key list holds a
 * finished rotation's old key, with "Replace in <account>". On AWS, in each
 * region with the old key pair, rossh deletes it and imports the new key
 * under the same name; on Hetzner and DigitalOcean it adds the new key and
 * then deletes the old one. This only affects VMs created later, and
 * nothing can be verified. An account whose keys could not be listed is
 * shown as not checked, never as not holding the key. Accounts that were
 * targets of the rotation are not listed here.
 */
export function CloudAccountsReplace({ job }: { job: Job }) {
  const data = useData();
  const { accountKeys, accountKeysLoading, accountsError, reloadAccounts } = data;
  // Accounts the rotation updated itself are retried or rolled back in the
  // job instead, and the backend refuses to replace the key on them.
  const accounts = nonTargetAccounts(job, data.accounts).filter((v) => isCloud(v.account.provider));
  const { navigate } = useRouter();
  const [busy, setBusy] = useState<string | null>(null);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const records = job.cloudReplacements ?? [];
  const oldFP = job.oldKey.fingerprint;
  const finished = job.state === "finalized";

  const rows: Row[] = [];
  for (const v of accounts) {
    const a = v.account;
    const record = records.find((r) => r.accountId === a.id);
    const listed = accountKeys[a.id];
    const holding = listed && !listed.error ? listed.keys.filter((k) => k.fingerprint === oldFP) : [];
    const hasOld = holding.length > 0;
    // AWS key pairs carry their region in the title, "name (region)".
    const oldIn = a.provider === "aws" ? holding.map((k) => /\(([a-z0-9-]+)\)$/.exec(k.title)?.[1] ?? "").filter(Boolean) : [];
    const listError = listed ? listed.error : accountKeysLoading ? "" : "Not checked yet.";
    if (hasOld || record || listError) rows.push({ id: a.id, label: accountLabel(a), provider: a.provider, view: v, record, oldIn, hasOld, listError });
  }
  for (const r of records) {
    if (!rows.some((x) => x.id === r.accountId)) {
      rows.push({
        id: r.accountId,
        label: r.accountName || providerInfo(r.provider).label,
        provider: r.provider,
        record: r,
        oldIn: [],
        hasOld: false,
        listError: "",
      });
    }
  }

  const replace = async (row: Row) => {
    setBusy(row.id);
    setErrors((e) => ({ ...e, [row.id]: "" }));
    try {
      await api.replaceOnCloudAccount(job.id, row.id);
    } catch (err) {
      setErrors((e) => ({ ...e, [row.id]: api.errorMessage(err) }));
    } finally {
      setBusy(null);
      void reloadAccounts();
    }
  };

  const note = (
    <p className="mb-2.5 text-[12.5px] text-zinc-500 dark:text-zinc-400">
      This affects only VMs you create later: running VMs keep their keys and are rotated over SSH like any other host. There is no way to check
      the new key here, because a cloud key list is only used when a VM is created.
    </p>
  );

  if (accounts.length === 0 && records.length === 0) {
    return (
      <div className="flex items-center gap-3 rounded-lg border border-dashed border-zinc-300 px-3.5 py-3 text-[12.5px] text-zinc-500 dark:border-zinc-700 dark:text-zinc-400">
        <Cloud size={15} className="shrink-0 text-zinc-400" aria-hidden />
        <span className="flex-1">Add your Hetzner Cloud, DigitalOcean or AWS accounts and rossh can replace the key in their key lists for you.</span>
        <button type="button" className="btn-secondary h-7 px-2.5 text-[12.5px]" onClick={() => navigate({ page: "settings" })}>
          <Settings size={13} aria-hidden />
          Add an account
        </button>
      </div>
    );
  }

  return (
    <div>
      {note}
      {accountsError && (
        <div className="mb-2.5 flex items-start gap-3 rounded-lg border border-rose-300/60 bg-rose-50/60 px-3.5 py-2.5 text-[12.5px] dark:border-rose-400/20 dark:bg-rose-500/[0.06]">
          <span className="min-w-0 flex-1 text-rose-900/80 dark:text-rose-200/80">
            rossh could not read your accounts, so it cannot tell which of them still hold the old key:{" "}
            <span className="selectable break-words">{accountsError}</span>
          </span>
          <button type="button" className="btn-secondary h-7 shrink-0 px-2.5 text-[12.5px]" onClick={() => void reloadAccounts()}>
            <RefreshCw size={12} aria-hidden /> Check again
          </button>
        </div>
      )}
      {rows.length === 0 ? (
        accountsError ? null : (
          <p className="flex items-center gap-2 text-[12.5px] text-zinc-500 dark:text-zinc-400">
            {accountKeysLoading ? (
              <>
                <LoaderCircle size={13} className="animate-spin" aria-hidden /> Checking your cloud accounts…
              </>
            ) : (
              <>None of your {plural(accounts.length, "cloud account")} holds the old key.</>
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
            const changes = rec?.changes ?? [];
            return (
              <li key={row.id} className="border-b border-zinc-100 px-3.5 py-2.5 last:border-b-0 dark:border-zinc-800/70">
                <div className="flex items-center gap-3">
                  <Cloud size={15} className="shrink-0 text-zinc-400 dark:text-zinc-500" aria-hidden />
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                      <span className="font-medium text-zinc-800 dark:text-zinc-200">{row.label}</span>
                      <span className="text-[12px] text-zinc-500 dark:text-zinc-400">{providerInfo(row.provider).label}</span>
                      {rec ? (
                        <StatusBadge view={replaceStateView(state)} />
                      ) : row.hasOld ? (
                        <span className="text-[12px] text-amber-700 dark:text-amber-400">
                          Has the old key{row.oldIn.length > 0 ? ` in ${row.oldIn.join(", ")}` : ""}
                        </span>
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
                    {changes.length > 0 && (state === "done" || state === "partial" || state === "failed") && (
                      <ul className="mt-0.5 space-y-0.5 text-[12px] text-zinc-500 dark:text-zinc-400">
                        {changes.map((c) => (
                          <li key={`${c.region ?? ""}/${c.oldKeyId}`} className={c.removed && !c.newKeyId ? "text-rose-700 dark:text-rose-400" : ""}>
                            {c.region ? <span className="font-mono">{c.region}: </span> : null}
                            {changeText(c)}
                          </li>
                        ))}
                      </ul>
                    )}
                    {rec?.error && <p className="selectable mt-0.5 text-[12.5px] break-words text-zinc-600 dark:text-zinc-400">{rec.error}</p>}
                    {rec && replaceInProgress(state) && !running && (
                      <p className="mt-0.5 text-[12.5px] text-amber-700 dark:text-amber-400">
                        This was interrupted. Run it again; rossh picks up where it stopped, and uploads the new key where the old one was already
                        removed.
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
                        Enter credentials
                      </button>
                    ) : (
                      <button
                        type="button"
                        className={`${rec ? "btn-secondary" : "btn-primary"} h-7 shrink-0 px-2.5 text-[12.5px]`}
                        disabled={busy !== null}
                        onClick={() => void replace(row)}
                      >
                        {running ? <LoaderCircle size={13} className="animate-spin" aria-hidden /> : <Replace size={13} aria-hidden />}
                        {rec && state !== "not_found" ? "Retry" : `Replace in ${row.label}`}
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

/** changeText describes what happened to one old key entry. */
export function changeText(c: CloudKeyChange): string {
  if (c.removed && c.newKeyId) {
    return c.newName === c.oldName ? `“${c.oldName}” replaced with the new key under the same name.` : `new key added as “${c.newName}”; “${c.oldName}” removed.`;
  }
  if (c.removed) return `“${c.oldName}” removed, new key not uploaded yet. Retry to upload it.`;
  if (c.newKeyId) return `new key added as “${c.newName}”; “${c.oldName}” kept.`;
  return `“${c.oldName}” kept; nothing changed.`;
}

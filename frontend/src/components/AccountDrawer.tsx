import { useCallback, useEffect, useState } from "react";
import type { ReactNode } from "react";
import { ChevronRight, LoaderCircle, RefreshCw, Settings } from "lucide-react";
import * as api from "../lib/api";
import type { AccountJob, AccountView, Job } from "../lib/api";
import { accountHost, accountUser, holderLabel, isCloud, providerInfo } from "../lib/accounts";
import { useData } from "../lib/data";
import { formatDate, plural } from "../lib/format";
import { accountStateView, jobTitle } from "../lib/jobs";
import { useRouter } from "../lib/router";
import { AccountKeyPanel, ProviderMark, TokenBadge } from "./AccountKeyPanel";
import { Drawer, DrawerRow, DrawerSection } from "./Drawer";
import { StatusBadge } from "./StatusBadge";

/**
 * AccountDrawer shows a Git hosting or cloud account in the same panel as
 * a host: the provider, address and token state, and the account's SSH
 * keys, which can be removed from a Git hosting account. The account and
 * its token are edited in Settings.
 */
export function AccountDrawer({ view, onClose, onMove }: { view: AccountView; onClose: () => void; onMove: (delta: number) => void }) {
  const a = view.account;
  return (
    <Drawer
      label={`Details for ${holderLabel(a)}`}
      title={holderLabel(a)}
      subtitle={accountHost(a)}
      itemKey={`account:${a.id}`}
      onClose={onClose}
      onMove={onMove}
    >
      <AccountBody key={a.id} view={view} />
    </Drawer>
  );
}

function AccountBody({ view }: { view: AccountView }) {
  const { accountKeys, accountKeysLoading, reloadAccounts, cloudStatus, demo } = useData();
  const { navigate } = useRouter();
  const a = view.account;
  const cloud = isCloud(a.provider);
  const list = accountKeys[a.id];
  const noToken = view.token === "none";
  const discovery = cloudStatus[a.id];
  const discovered = discovery?.discoveredAt && !discovery.discoveredAt.startsWith("0001-");

  return (
    <div className="space-y-6 px-5 py-5">
      <div className="flex flex-wrap gap-2">
        <button type="button" className={`${noToken ? "btn-primary" : "btn-secondary"} h-8 text-[12.5px]`} onClick={() => navigate({ page: "settings" })}>
          <Settings size={14} aria-hidden />
          {noToken ? (cloud ? "Enter credentials in Settings" : "Enter token in Settings") : "Edit in Settings"}
        </button>
      </div>

      <DrawerSection title="Account">
        <div className="flex items-center gap-2.5">
          <ProviderMark provider={a.provider} />
          <div className="min-w-0">
            <div className="truncate font-medium text-zinc-900 dark:text-zinc-100">{holderLabel(a)}</div>
            <div className="text-[12px] text-zinc-500 dark:text-zinc-400">{cloud ? "Cloud account" : "Git hosting account"}</div>
          </div>
        </div>
        <dl className="mt-3 grid grid-cols-[120px_minmax(0,1fr)] gap-x-3 gap-y-1.5 text-[12.5px]">
          <DrawerRow label="Provider">{providerInfo(a.provider).label}</DrawerRow>
          <DrawerRow label={a.provider === "aws" ? "Regions" : "Address"} mono={a.provider !== "aws"}>
            {accountHost(a)}
          </DrawerRow>
          {view.sshEndpoint && (
            <DrawerRow label="SSH endpoint" mono>
              {view.sshEndpoint}
            </DrawerRow>
          )}
          {a.username && <DrawerRow label="User">{a.username}</DrawerRow>}
          {cloud && (
            <DrawerRow label="VMs log in as" mono>
              {accountUser(a)}
            </DrawerRow>
          )}
          {cloud && (
            <DrawerRow label="VMs">
              {discovered ? `${plural(discovery.vms, "running VM")} found ${formatDate(discovery.discoveredAt)}` : "Not discovered yet"}
            </DrawerRow>
          )}
          <DrawerRow label={cloud ? "Credentials" : "Token"}>
            <TokenBadge view={view} />
          </DrawerRow>
        </dl>
        {demo && <p className="mt-2 text-[12px] text-zinc-500 dark:text-zinc-400">Demo accounts are fictional; no provider is contacted.</p>}
      </DrawerSection>

      <DrawerSection
        title="SSH keys"
        aside={
          !noToken && (
            <button type="button" className="btn-ghost h-7 px-2 text-[12.5px]" onClick={() => void reloadAccounts()} disabled={accountKeysLoading}>
              {accountKeysLoading ? <LoaderCircle size={13} className="animate-spin" aria-hidden /> : <RefreshCw size={13} aria-hidden />}
              {accountKeysLoading ? "Listing" : "List again"}
            </button>
          )
        }
      >
        {noToken ? (
          <Muted>
            {cloud ? "Enter the account's credentials in Settings" : "Enter the account's token in Settings"} so rossh can list its keys.
          </Muted>
        ) : (
          <>
            {list?.error && (
              <pre className="selectable mb-2 rounded-lg bg-rose-50 px-3 py-2 font-mono text-[12px] leading-relaxed break-words whitespace-pre-wrap text-rose-900 dark:bg-rose-500/10 dark:text-rose-200">
                {list.error}
              </pre>
            )}
            <AccountKeyPanel view={view} list={list} loading={accountKeysLoading} onChanged={reloadAccounts} />
          </>
        )}
      </DrawerSection>

      <AccountHistory accountId={a.id} />
    </div>
  );
}

/** AccountHistory lists the rotations that had the account as a target, newest first. */
function AccountHistory({ accountId }: { accountId: string }) {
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

  const mine: { job: Job; aj: AccountJob }[] = [];
  for (const job of jobs ?? []) {
    const aj = (job.accounts ?? []).find((x) => x?.accountId === accountId);
    if (aj) mine.push({ job, aj });
  }
  mine.sort((x, y) => Date.parse(y.job.createdAt) - Date.parse(x.job.createdAt));

  return (
    <DrawerSection title="History">
      {error ? (
        <p className="selectable text-[12.5px] text-rose-700 dark:text-rose-400">{error}</p>
      ) : jobs === null ? (
        <Muted>Loading…</Muted>
      ) : mine.length === 0 ? (
        <Muted>No rotation has updated this account yet.</Muted>
      ) : (
        <ul className="divide-y divide-zinc-100 rounded-lg ring-1 ring-zinc-200/80 dark:divide-zinc-800 dark:ring-zinc-800">
          {mine.map(({ job, aj }) => (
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
                <StatusBadge view={accountStateView(aj)} />
                <ChevronRight size={14} className="shrink-0 text-zinc-400" aria-hidden />
              </button>
            </li>
          ))}
        </ul>
      )}
    </DrawerSection>
  );
}

function Muted({ children }: { children: ReactNode }) {
  return <p className="text-[12.5px] text-zinc-500 dark:text-zinc-400">{children}</p>;
}

import { Fragment } from "react";
import { Check, KeyRound, LoaderCircle } from "lucide-react";
import type { HostResult } from "../lib/api";
import { GROUP_LABELS, groupHosts } from "../lib/groups";
import { isConnectionFailure, probeView } from "../lib/status";
import type { AccountOption, HostOption } from "../lib/wizard";
import { NoteHint } from "./ProbeStatus";
import { StatusBadge } from "./StatusBadge";
import { AccountName, GroupHeaderItem, ManageAccountsButton } from "./TargetGroups";

/** The accounts part of the picker (the rotation wizard). */
export interface PickerAccounts {
  options: AccountOption[];
  selected: string[];
  /** Set while the accounts' keys are being listed. */
  loading: boolean;
  /** Why the accounts could not be listed at all, or "". */
  error: string;
  onToggle: (id: string) => void;
  /** Opens the account settings. */
  onManage: () => void;
}

/**
 * HostPicker is the checkbox list of the wizards' Hosts step. Duplicates and
 * unsupported hosts are shown but cannot be selected. Hosts are listed in
 * the shared groups (servers, then cloud servers); with accounts (the
 * rotation wizard), the Git hosting and cloud accounts follow as a third
 * group. Empty groups are hidden.
 */
export function HostPicker({
  options,
  selected,
  results,
  probing,
  notes = {},
  keyName,
  trustLabel,
  accounts,
  onToggle,
  onSelectAll,
  onSelectTrusting,
  onSelectNone,
}: {
  options: HostOption[];
  selected: string[];
  results: Record<string, HostResult>;
  probing: boolean;
  notes?: Record<string, string>;
  keyName: string;
  /** Wording for hosts that hold the key ("Trusts <key>" by default) and for those that do not. */
  trustLabel?: { has: string; lacks: string };
  /** Accounts to list after the hosts, as a group of their own. */
  accounts?: PickerAccounts;
  onToggle: (id: string) => void;
  onSelectAll: () => void;
  /** Selects the hosts that hold the key; without it, that button is hidden. */
  onSelectTrusting?: () => void;
  onSelectNone: () => void;
}) {
  const selectable = options.filter((o) => o.selectable);
  const trusting = selectable.filter((o) => o.trusts);
  const sel = new Set(selected);
  const accountOptions = accounts?.options ?? [];
  const selectableAccounts = accountOptions.filter((a) => a.selectable);
  const accountSel = new Set(accounts?.selected ?? []);
  const selectedCount = selected.length + accountSel.size;
  const selectableCount = selectable.length + selectableAccounts.length;

  const hostRow = (o: HostOption) => {
    const checked = sel.has(o.id);
    const r = results[o.id];
    const view = probeView(r, probing);
    return (
      <li key={o.id}>
        <label
          className={`flex items-center gap-4 px-5 py-3 transition-colors ${
            o.selectable ? "cursor-pointer hover:bg-zinc-50/70 dark:hover:bg-zinc-800/30" : "cursor-not-allowed opacity-60"
          } ${checked ? "bg-accent-50/40 dark:bg-accent-500/[0.04]" : ""}`}
          title={o.selectable ? undefined : o.blockedReason}
        >
          <input type="checkbox" className="sr-only" checked={checked} disabled={!o.selectable} onChange={() => onToggle(o.id)} />
          <Checkbox checked={checked} disabled={!o.selectable} />
          <div className="min-w-0 flex-1">
            <div className="truncate font-medium text-zinc-900 dark:text-zinc-100">{o.alias}</div>
            <div className="truncate font-mono text-[12px] text-zinc-500 dark:text-zinc-400">{o.endpoint}</div>
            {notes[o.id] && <NoteHint note={notes[o.id]} hint={isConnectionFailure(r)} className="mt-0.5" />}
            {!o.selectable && <div className="mt-0.5 line-clamp-2 text-[12px] text-zinc-500 dark:text-zinc-400">{o.blockedReason}</div>}
          </div>
          <div className="w-44 shrink-0">
            <TrustHint option={o} result={r} probing={probing} keyName={keyName} label={trustLabel} />
          </div>
          <div className="w-28 shrink-0 text-right">
            <StatusBadge view={view} title={r?.unsupported || r?.error || undefined} />
          </div>
        </label>
      </li>
    );
  };

  const accountRow = (a: AccountOption) => {
    const checked = accountSel.has(a.id);
    return (
      <li key={a.id}>
        <label
          className={`flex items-center gap-4 px-5 py-3 transition-colors ${
            a.selectable ? "cursor-pointer hover:bg-zinc-50/70 dark:hover:bg-zinc-800/30" : "cursor-not-allowed opacity-60"
          } ${checked ? "bg-accent-50/40 dark:bg-accent-500/[0.04]" : ""}`}
          title={a.selectable ? undefined : a.blockedReason}
        >
          <input type="checkbox" className="sr-only" checked={checked} disabled={!a.selectable} onChange={() => accounts?.onToggle(a.id)} />
          <Checkbox checked={checked} disabled={!a.selectable} />
          <div className="min-w-0 flex-1">
            <AccountName provider={a.provider} name={a.name} />
            <div className="mt-0.5 text-[12px] text-zinc-500 dark:text-zinc-400">
              {a.kind === "cloud" ? "Cloud account: its SSH key list is updated" : "Git hosting account: the new key is verified over SSH"}
            </div>
            {!a.selectable && a.reason && (
              <div className="selectable mt-0.5 line-clamp-3 text-[12px] break-words text-zinc-500 dark:text-zinc-400" title={a.reason}>
                {a.reason}
              </div>
            )}
            {a.note && <div className="mt-0.5 text-[12px] text-amber-700 dark:text-amber-400">{a.note}</div>}
          </div>
          <div className="w-44 shrink-0">
            {a.holds ? (
              <span className="inline-flex items-center gap-1.5 text-[12.5px] font-medium text-emerald-700 dark:text-emerald-400">
                <KeyRound size={13} aria-hidden /> Has {keyName}
              </span>
            ) : (
              <span className="text-[12.5px] text-zinc-400 dark:text-zinc-500">{a.selectable ? "" : accountHint(a)}</span>
            )}
          </div>
          <div className="w-28 shrink-0" />
        </label>
      </li>
    );
  };

  const hostGroups = groupHosts(options, (o) => o.id);
  const showAccounts = !!accounts && (accountOptions.length > 0 || accounts.loading || !!accounts.error);

  return (
    <div className="card overflow-hidden">
      <div className="flex items-center justify-between gap-4 border-b border-zinc-200/80 bg-zinc-50/70 px-5 py-2.5 dark:border-zinc-800 dark:bg-zinc-900">
        <span className="text-[12.5px] font-medium text-zinc-600 dark:text-zinc-400">
          {selectedCount} of {selectableCount} selected
          {probing && (
            <span className="ml-3 inline-flex items-center gap-1.5 font-normal text-zinc-500 dark:text-zinc-400">
              <LoaderCircle size={12} className="animate-spin" aria-hidden /> Checking hosts
            </span>
          )}
        </span>
        <div className="flex items-center gap-1">
          {onSelectTrusting && (
            <button
              type="button"
              className="btn-ghost h-7 px-2 text-[12.5px]"
              onClick={onSelectTrusting}
              disabled={trusting.length === 0 && !selectableAccounts.some((a) => a.holds)}
            >
              {accounts ? "With this key" : "Hosts with this key"}
            </button>
          )}
          <button type="button" className="btn-ghost h-7 px-2 text-[12.5px]" onClick={onSelectAll} disabled={selectableCount === 0}>
            All
          </button>
          <button type="button" className="btn-ghost h-7 px-2 text-[12.5px]" onClick={onSelectNone} disabled={selectedCount === 0}>
            None
          </button>
        </div>
      </div>
      <ul className="divide-y divide-zinc-100 dark:divide-zinc-800/70">
        {hostGroups.map((g) => (
          <Fragment key={g.group}>
            <GroupHeaderItem label={GROUP_LABELS[g.group]} count={g.items.length} />
            {g.items.map(hostRow)}
          </Fragment>
        ))}
        {showAccounts && accounts && (
          <>
            <GroupHeaderItem
              label={GROUP_LABELS.accounts}
              count={accountOptions.length}
              aside={
                <span className="flex items-center gap-2">
                  {accounts.loading && accountOptions.length > 0 && (
                    <span className="inline-flex items-center gap-1 text-[12px] text-zinc-500 dark:text-zinc-400">
                      <LoaderCircle size={12} className="animate-spin" aria-hidden /> Checking again…
                    </span>
                  )}
                  <ManageAccountsButton onClick={accounts.onManage} />
                </span>
              }
            />
            {accounts.error && (
              <li className="selectable px-5 py-3 text-[12.5px] break-words text-rose-700 dark:text-rose-400">
                Your accounts could not be listed, so none can be selected: {accounts.error}
              </li>
            )}
            {accounts.loading && accountOptions.length === 0 && (
              <li className="flex items-center gap-2 px-5 py-3 text-[12.5px] text-zinc-500 dark:text-zinc-400">
                <LoaderCircle size={13} className="animate-spin" aria-hidden /> Listing the keys of your accounts…
              </li>
            )}
            {accountOptions.map(accountRow)}
          </>
        )}
      </ul>
    </div>
  );
}

/**
 * accountHint is the short reason shown right of an account that cannot be
 * selected: it does not hold the key, or its keys could not be listed (the
 * reason, under its name, says why).
 */
function accountHint(a: AccountOption): string {
  return a.reason ? "Not checked" : "Does not have this key";
}

export function Checkbox({ checked, disabled }: { checked: boolean; disabled: boolean }) {
  return (
    <span
      aria-hidden
      className={`flex h-[18px] w-[18px] shrink-0 items-center justify-center rounded-[5px] border transition-colors ${
        checked
          ? "border-accent-600 bg-accent-600 text-white dark:border-accent-500 dark:bg-accent-500"
          : disabled
            ? "border-zinc-200 bg-zinc-100 dark:border-zinc-700 dark:bg-zinc-800"
            : "border-zinc-300 bg-white dark:border-zinc-600 dark:bg-zinc-900"
      }`}
    >
      {checked && <Check size={12} strokeWidth={3} />}
    </span>
  );
}

function TrustHint({
  option,
  result,
  probing,
  keyName,
  label,
}: {
  option: HostOption;
  result?: HostResult;
  probing: boolean;
  keyName: string;
  label?: { has: string; lacks: string };
}) {
  if (option.trusts) {
    return (
      <span className="inline-flex items-center gap-1.5 text-[12.5px] font-medium text-emerald-700 dark:text-emerald-400">
        <KeyRound size={13} aria-hidden /> {label ? label.has : `Trusts ${keyName}`}
      </span>
    );
  }
  if (!option.selectable) return null;
  if (!result) {
    return <span className="text-[12.5px] text-zinc-400 dark:text-zinc-500">{probing ? "Checking…" : "Not checked yet"}</span>;
  }
  if (!result.reachable) return <span className="text-[12.5px] text-zinc-400 dark:text-zinc-500">Could not connect</span>;
  return (
    <span className="text-[12.5px] text-zinc-400 dark:text-zinc-500" title={`${keyName} was not found in authorized_keys on this host`}>
      {label ? label.lacks : "Key not found here"}
    </span>
  );
}

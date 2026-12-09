import { Check, KeyRound, LoaderCircle } from "lucide-react";
import type { HostResult } from "../lib/api";
import { isConnectionFailure, probeView } from "../lib/status";
import type { HostOption } from "../lib/wizard";
import { NoteHint } from "./ProbeStatus";
import { StatusBadge } from "./StatusBadge";

/**
 * HostPicker is the checkbox list of the wizard's Hosts step. Duplicates and
 * unsupported hosts are shown but cannot be selected.
 */
export function HostPicker({
  options,
  selected,
  results,
  probing,
  notes = {},
  keyName,
  trustLabel,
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
  onToggle: (id: string) => void;
  onSelectAll: () => void;
  /** Selects the hosts that hold the key; without it, that button is hidden. */
  onSelectTrusting?: () => void;
  onSelectNone: () => void;
}) {
  const selectable = options.filter((o) => o.selectable);
  const trusting = selectable.filter((o) => o.trusts);
  const sel = new Set(selected);

  return (
    <div className="card overflow-hidden">
      <div className="flex items-center justify-between gap-4 border-b border-zinc-200/80 bg-zinc-50/70 px-5 py-2.5 dark:border-zinc-800 dark:bg-zinc-900">
        <span className="text-[12.5px] font-medium text-zinc-600 dark:text-zinc-400">
          {selected.length} of {selectable.length} selected
          {probing && (
            <span className="ml-3 inline-flex items-center gap-1.5 font-normal text-zinc-500 dark:text-zinc-400">
              <LoaderCircle size={12} className="animate-spin" aria-hidden /> Checking hosts
            </span>
          )}
        </span>
        <div className="flex items-center gap-1">
          {onSelectTrusting && (
            <button type="button" className="btn-ghost h-7 px-2 text-[12.5px]" onClick={onSelectTrusting} disabled={trusting.length === 0}>
              Hosts with this key
            </button>
          )}
          <button type="button" className="btn-ghost h-7 px-2 text-[12.5px]" onClick={onSelectAll} disabled={selectable.length === 0}>
            All
          </button>
          <button type="button" className="btn-ghost h-7 px-2 text-[12.5px]" onClick={onSelectNone} disabled={selected.length === 0}>
            None
          </button>
        </div>
      </div>
      <ul className="divide-y divide-zinc-100 dark:divide-zinc-800/70">
        {options.map((o) => {
          const checked = sel.has(o.id);
          const r = results[o.id];
          const view = probeView(r, probing);
          return (
            <li key={o.id}>
              <label
                className={`flex items-center gap-4 px-5 py-3 transition-colors ${
                  o.selectable
                    ? "cursor-pointer hover:bg-zinc-50/70 dark:hover:bg-zinc-800/30"
                    : "cursor-not-allowed opacity-60"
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
        })}
      </ul>
    </div>
  );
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

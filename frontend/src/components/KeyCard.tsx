import { useEffect, useState } from "react";
import type { ReactNode } from "react";
import { Check, Copy, GitBranch, KeyRound, LoaderCircle, Lock, RotateCw, Usb } from "lucide-react";
import { copyText } from "../lib/api";
import type { Finding, LocalKey } from "../lib/api";
import type { KeyAccounts } from "../lib/data";
import { accountLabel, holderLabel, providerInfo } from "../lib/accounts";
import { baseName, keyTypeLabel, plural, shortFingerprint, tildePath } from "../lib/format";
import { keyAgeView } from "../lib/status";
import { HealthBadge } from "./KeyHealth";

export function CopyButton({ text, label = "Copy" }: { text: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  useEffect(() => {
    if (!copied) return;
    const t = setTimeout(() => setCopied(false), 1400);
    return () => clearTimeout(t);
  }, [copied]);
  return (
    <button
      type="button"
      className="btn-icon h-6 w-6"
      title={copied ? "Copied" : label}
      aria-label={label}
      onClick={() => copyText(text).then(() => setCopied(true), () => undefined)}
    >
      {copied ? <Check size={13} className="text-emerald-600 dark:text-emerald-400" /> : <Copy size={13} />}
    </button>
  );
}

export function KeyCard({
  localKey: k,
  hostCount,
  checking,
  now,
  staleAfter,
  findings = [],
  accounts,
  onRotate,
}: {
  localKey: LocalKey;
  /** Distinct servers that trust this key, or null before the first probe result. */
  hostCount: number | null;
  checking: boolean;
  now: Date;
  /** Reminder threshold in days; older keys are due for rotation. */
  staleAfter?: number;
  /** Key health findings for this key. */
  findings?: Finding[];
  /** Which Git hosting accounts hold this key; undefined when there are no accounts. */
  accounts?: KeyAccounts;
  onRotate: () => void;
}) {
  const age = keyAgeView(k.modTime, now, staleAfter);
  const rotatable = k.type !== "unsupported" && !k.hardware;
  const name = baseName(k.privatePath);

  return (
    <article
      className={`card flex flex-col p-5 transition-shadow ${
        age.stale ? "ring-1 ring-amber-400/40 dark:ring-amber-400/25" : ""
      }`}
    >
      <div className="flex items-start gap-3">
        <div
          className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-lg ring-1 ${
            age.stale
              ? "bg-amber-50 text-amber-600 ring-amber-200 dark:bg-amber-500/10 dark:text-amber-400 dark:ring-amber-400/20"
              : "bg-accent-50 text-accent-600 ring-accent-100 dark:bg-accent-500/10 dark:text-accent-400 dark:ring-accent-400/20"
          }`}
        >
          <KeyRound size={17} strokeWidth={2} aria-hidden />
        </div>
        <div className="min-w-0 flex-1">
          <h3 className="truncate font-mono text-[14.5px] font-semibold text-zinc-900 dark:text-zinc-50">{name}</h3>
          <p className="selectable truncate font-mono text-[12px] text-zinc-500 dark:text-zinc-400" title={k.privatePath}>
            {tildePath(k.privatePath)}
          </p>
        </div>
        <span className="shrink-0">
          <HealthBadge findings={findings} />
        </span>
      </div>

      <dl className="mt-5 grid grid-cols-3 gap-4">
        <Meta label="Type">
          {keyTypeLabel(k.type)}
          {k.bits > 0 && <span className="text-zinc-500 dark:text-zinc-400"> · {k.bits}</span>}
        </Meta>
        <Meta label="Age">
          <span className={age.stale ? "text-amber-700 dark:text-amber-400" : ""}>{age.label}</span>
        </Meta>
        <Meta label="Trusted by">
          {hostCount === null ? (
            checking ? (
              <span className="inline-flex items-center gap-1.5 text-zinc-500 dark:text-zinc-400">
                <LoaderCircle size={12} className="animate-spin" aria-hidden /> Checking
              </span>
            ) : (
              <span className="text-zinc-500 dark:text-zinc-400">Unknown</span>
            )
          ) : (
            <span>on {plural(hostCount, "host")}</span>
          )}
        </Meta>
      </dl>

      {accounts && (
        <div className="mt-4 flex min-w-0 items-center gap-2 text-[12px]">
          <span
            className="inline-flex shrink-0 items-center gap-1 font-medium text-zinc-500 dark:text-zinc-400"
            title="Git hosting and cloud accounts whose SSH key list has this public key"
          >
            <GitBranch size={12} aria-hidden /> Added to
          </span>
          <span className="flex min-w-0 flex-wrap gap-1">
            {accounts.holders.map((a) => (
              <span
                key={a.account.id}
                className="inline-flex h-5 max-w-56 items-center truncate rounded-md bg-zinc-100 px-1.5 text-[11.5px] text-zinc-700 ring-1 ring-zinc-200 dark:bg-zinc-800 dark:text-zinc-300 dark:ring-zinc-700"
                title={`This key is in the SSH keys of the ${providerInfo(a.account.provider).label} account “${accountLabel(a.account)}”`}
              >
                {holderLabel(a.account)}
              </span>
            ))}
            {(accounts.error || accounts.unchecked.length > 0) && (
              <span
                className="inline-flex h-5 items-center rounded-md bg-amber-50 px-1.5 text-[11.5px] text-amber-800 ring-1 ring-amber-600/20 dark:bg-amber-500/10 dark:text-amber-300 dark:ring-amber-400/20"
                title={
                  accounts.error
                    ? `Could not read your accounts: ${accounts.error}`
                    : accounts.unchecked.map((u) => `${accountLabel(u.view.account)}: ${u.error}`).join("\n")
                }
              >
                {accounts.error
                  ? "Unknown"
                  : accounts.holders.length > 0
                    ? `${accounts.unchecked.length} not checked`
                    : `Unknown (${accounts.unchecked.length} not checked)`}
              </span>
            )}
            {!accounts.error && accounts.unchecked.length === 0 && accounts.holders.length === 0 && (
              <span className="text-zinc-400 dark:text-zinc-500">None</span>
            )}
          </span>
        </div>
      )}

      <div className="mt-4 flex items-center gap-1 rounded-lg bg-zinc-50 py-1 pr-1 pl-3 ring-1 ring-zinc-200/70 dark:bg-zinc-950/40 dark:ring-zinc-800">
        <span className="selectable flex-1 truncate font-mono text-[12px] text-zinc-600 dark:text-zinc-300" title={k.fingerprint}>
          {shortFingerprint(k.fingerprint)}
        </span>
        <CopyButton text={k.fingerprint} label="Copy fingerprint" />
      </div>

      <div className="mt-4 flex items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[12px] text-zinc-500 dark:text-zinc-400">
          {k.encrypted && (
            <span className="inline-flex items-center gap-1">
              <Lock size={12} aria-hidden /> Passphrase
            </span>
          )}
          {k.hardware && (
            <span className="inline-flex items-center gap-1">
              <Usb size={12} aria-hidden /> Security key
            </span>
          )}
          {k.comment && <span className="selectable max-w-40 truncate" title={k.comment}>{k.comment}</span>}
        </div>
        <button
          type="button"
          className={age.stale ? "btn-primary" : "btn-secondary"}
          onClick={onRotate}
          disabled={!rotatable}
          title={rotatable ? `Rotate ${name}` : "This key type cannot be rotated"}
        >
          <RotateCw size={14} strokeWidth={2.25} aria-hidden />
          Rotate
        </button>
      </div>
    </article>
  );
}

function Meta({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-[11.5px] font-medium text-zinc-500 dark:text-zinc-400">{label}</dt>
      <dd className="mt-0.5 truncate text-[13.5px] font-medium text-zinc-900 dark:text-zinc-100">{children}</dd>
    </div>
  );
}

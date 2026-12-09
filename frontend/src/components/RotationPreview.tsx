import { useState } from "react";
import { ChevronDown, ChevronRight, CircleExclamationPoint, FileKey, HardDrive, Info, KeyRound, LoaderCircle, RefreshCw } from "lucide-react";
import type { AccountPlan, Preview, PreviewHost, PreviewLine } from "../lib/api";
import { ACCOUNT_UNKNOWN, NEW_KEY_PLACEHOLDER } from "../lib/api";
import { formatDate, plural, tildePath } from "../lib/format";
import type { StateView } from "../lib/status";
import { Banner } from "./JobDetail";
import { EditList } from "./PostRotationChecklist";
import { StatusBadge } from "./StatusBadge";
import { AccountName } from "./TargetGroups";

const OUTCOMES: Record<string, StateView> = {
  change: { label: "Will change", tone: "progress", icon: "dot" },
  skip: { label: "Left unchanged", tone: "muted", icon: "skip" },
  unsupported: { label: "Unsupported", tone: "muted", icon: "minus" },
  unknown: { label: "Not read", tone: "warn", icon: "shieldQuestion" },
};

const ACCOUNT_OUTCOMES: Record<string, StateView> = {
  change: { label: "Will change", tone: "progress", icon: "dot" },
  notSelected: { label: "Not selected", tone: "muted", icon: "skip" },
  notHeld: { label: "Does not have this key", tone: "muted", icon: "minus" },
  unknown: { label: "Not listed", tone: "warn", icon: "shieldQuestion" },
};

/**
 * PreviewStep is the wizard's dry run: the exact authorized_keys lines each
 * host would gain and lose, what the run would do on each selected account
 * (and why the others cannot be selected), and what would change on this
 * computer when the rotation is finished. Hosts are based on the latest
 * scan, accounts on a fresh listing of their keys; Start reads everything
 * again.
 */
export function PreviewStep({
  keyName,
  loading,
  preview,
  error,
  probing,
  onRescan,
}: {
  keyName: string;
  loading: boolean;
  preview: Preview | null;
  error: string;
  probing: boolean;
  onRescan: () => void;
}) {
  if (error) {
    return (
      <Banner tone="error" icon={<CircleExclamationPoint size={18} aria-hidden />} title="Could not prepare the preview">
        {error}
      </Banner>
    );
  }
  if (!preview) {
    return (
      <div className="card flex items-center justify-center gap-2 py-16 text-[13px] text-zinc-500 dark:text-zinc-400">
        <LoaderCircle size={15} className="animate-spin" aria-hidden /> Preparing the preview…
      </div>
    );
  }

  const changing = preview.hosts.filter((h) => h.outcome === "change");
  const other = preview.hosts.filter((h) => h.outcome !== "change");
  const accountsChanging = preview.accounts.filter((a) => a.selected && a.selectable);
  const accountsBlocked = preview.accounts.filter((a) => !a.selectable);
  const accountsLeft = preview.accounts.filter((a) => a.selectable && !a.selected);
  const readAt = preview.readAt && new Date(preview.readAt).getUTCFullYear() > 1 ? formatDate(preview.readAt) : "";

  return (
    <div className={`space-y-5 transition-opacity ${loading ? "opacity-60" : ""}`}>
      <div className="flex items-center gap-3 rounded-lg border border-zinc-200/80 bg-zinc-50/70 px-4 py-2.5 text-[12.5px] text-zinc-600 dark:border-zinc-800 dark:bg-zinc-900/60 dark:text-zinc-400">
        <Info size={14} className="shrink-0" aria-hidden />
        <span className="flex-1">
          {readAt ? (
            <>
              Based on the state read at <span className="font-medium text-zinc-800 dark:text-zinc-200">{readAt}</span>.
            </>
          ) : probing ? (
            "Based on the scan that is still running."
          ) : (
            "Based on the latest scan."
          )}{" "}
          Starting the rotation reads every file again, so the actual change follows the files as they are then.
        </span>
        <button type="button" className="btn-ghost h-7 px-2 text-[12.5px]" onClick={onRescan} disabled={probing}>
          <RefreshCw size={13} className={probing ? "animate-spin" : ""} aria-hidden />
          Rescan
        </button>
      </div>

      {preview.warnings.map((w) => (
        <Banner key={w} tone="warn" icon={<CircleExclamationPoint size={18} aria-hidden />} title="The rotation would not start">
          {w}
        </Banner>
      ))}

      {preview.hosts.length > 0 && (
        <section>
          <h2 className="mb-2.5 flex items-center gap-2 text-[13px] font-semibold tracking-wide text-zinc-500 uppercase dark:text-zinc-400">
            <FileKey size={14} aria-hidden /> authorized_keys on {plural(preview.hosts.length, "host")}
          </h2>
          <p className="mb-3 text-[12.5px] text-zinc-500 dark:text-zinc-400">
            {changing.length > 0
              ? `On ${plural(changing.length, "host")}, the new key is added right after ${keyName}, verified with a fresh login, and only then are the old lines removed. Other lines stay exactly as they are.`
              : `${keyName} was not found on any selected host, so no server would change.`}
          </p>
          <div className="space-y-2.5">
            {[...changing, ...other].map((h) => (
              <HostPreview key={h.hostId} host={h} />
            ))}
          </div>
        </section>
      )}

      {preview.accounts.length > 0 && (
        <section>
          <h2 className="mb-2.5 flex items-center gap-2 text-[13px] font-semibold tracking-wide text-zinc-500 uppercase dark:text-zinc-400">
            <KeyRound size={14} aria-hidden /> Accounts
          </h2>
          <p className="mb-3 text-[12.5px] text-zinc-500 dark:text-zinc-400">
            {accountsChanging.length > 0 ? (
              <>
                {preview.hosts.length > 0 ? "After the hosts, rossh" : "rossh"} updates {plural(accountsChanging.length, "account")}. On a Git hosting
                account, the old key is removed only after an SSH login with the new key works. A cloud account's key list is used only when a VM
                is created, so it cannot be verified.
              </>
            ) : (
              "No account is selected, so no account would change."
            )}
          </p>
          <div className="space-y-2.5">
            {[...accountsChanging, ...accountsLeft, ...accountsBlocked].map((a) => (
              <AccountPreview key={a.accountId} plan={a} />
            ))}
          </div>
        </section>
      )}

      <LocalPreview preview={preview} keyName={keyName} />
    </div>
  );
}

function HostPreview({ host }: { host: PreviewHost }) {
  const [open, setOpen] = useState(host.outcome === "change");
  const view = OUTCOMES[host.outcome] ?? OUTCOMES.unknown;
  const expandable = host.lines.length > 0;
  return (
    <div className="card overflow-hidden">
      <button
        type="button"
        className="flex w-full items-center gap-3 px-4 py-2.5 text-left disabled:cursor-default"
        onClick={() => setOpen((o) => !o)}
        disabled={!expandable}
        aria-expanded={expandable ? open : undefined}
      >
        <span className="w-4 shrink-0 text-zinc-400">{expandable && (open ? <ChevronDown size={15} /> : <ChevronRight size={15} />)}</span>
        <span className="min-w-0 flex-1 truncate font-medium text-zinc-900 dark:text-zinc-100">{host.alias}</span>
        {host.outcome === "change" && (
          <span className="font-mono text-[12px] tabular-nums">
            <span className="text-emerald-600 dark:text-emerald-400">+{host.added}</span>{" "}
            <span className="text-rose-600 dark:text-rose-400">−{host.removed}</span>
          </span>
        )}
        <StatusBadge view={view} />
      </button>
      {host.reason && <p className="selectable -mt-1 px-11 pb-2.5 text-[12.5px] text-zinc-500 dark:text-zinc-400">{host.reason}</p>}
      {open && expandable && <LineDiff lines={host.lines} />}
    </div>
  );
}

/** AccountPreview shows what the run would do on one account, or why it would leave it alone. */
function AccountPreview({ plan }: { plan: AccountPlan }) {
  const change = plan.selected && plan.selectable;
  const view = change
    ? ACCOUNT_OUTCOMES.change
    : plan.selectable
      ? ACCOUNT_OUTCOMES.notSelected
      : plan.status === ACCOUNT_UNKNOWN
        ? ACCOUNT_OUTCOMES.unknown
        : ACCOUNT_OUTCOMES.notHeld;
  return (
    <div className="card overflow-hidden">
      <div className="flex items-center gap-3 px-4 py-2.5">
        <span className="min-w-0 flex-1">
          <AccountName provider={plan.provider} name={plan.name} />
        </span>
        {plan.endpoint && <span className="max-w-[40%] truncate font-mono text-[12px] text-zinc-500 dark:text-zinc-400">{plan.endpoint}</span>}
        <StatusBadge view={view} />
      </div>
      {change && plan.steps.length > 0 && (
        <ol className="list-decimal space-y-1 border-t border-zinc-100 py-2.5 pr-4 pl-11 text-[12.5px] text-zinc-700 marker:text-zinc-400 dark:border-zinc-800 dark:text-zinc-300">
          {plan.steps.map((st, i) => (
            <li key={i}>
              {st.region && <span className="mr-1.5 font-mono text-[12px] text-zinc-500 dark:text-zinc-400">{st.region}</span>}
              <span className="selectable">{st.text}</span>
            </li>
          ))}
        </ol>
      )}
      {plan.selectable && !plan.selected && (
        <p className="-mt-1 px-11 pb-2.5 text-[12.5px] text-zinc-500 dark:text-zinc-400">It holds the old key, but is not selected, so it keeps it.</p>
      )}
      {plan.reason && (!plan.selectable || change) && (
        <p
          className={`selectable px-11 pb-2.5 text-[12.5px] break-words ${change ? "text-amber-700 dark:text-amber-400" : "-mt-1 text-zinc-500 dark:text-zinc-400"}`}
        >
          {plan.reason}
        </p>
      )}
    </div>
  );
}

/** LineDiff shows the key lines of a file, folding runs of unchanged lines. */
export function LineDiff({ lines }: { lines: PreviewLine[] }) {
  const [showAll, setShowAll] = useState(false);
  const rows: ({ kind: "line"; line: PreviewLine } | { kind: "fold"; count: number })[] = [];
  let run: PreviewLine[] = [];
  const flush = () => {
    if (run.length === 0) return;
    if (showAll || run.length <= 1) run.forEach((l) => rows.push({ kind: "line", line: l }));
    else rows.push({ kind: "fold", count: run.length });
    run = [];
  };
  for (const l of lines) {
    if (l.kind === "keep") {
      run.push(l);
      continue;
    }
    flush();
    rows.push({ kind: "line", line: l });
  }
  flush();

  return (
    <ul className="selectable border-t border-zinc-100 py-1 font-mono text-[12px] leading-relaxed dark:border-zinc-800">
      {rows.map((r, i) =>
        r.kind === "fold" ? (
          <li key={i}>
            <button
              type="button"
              className="w-full px-4 py-0.5 text-left font-sans text-[12px] text-zinc-400 hover:text-zinc-600 dark:text-zinc-500 dark:hover:text-zinc-300"
              onClick={() => setShowAll(true)}
            >
              ⋯ {plural(r.count, "other key")} unchanged
            </button>
          </li>
        ) : (
          <li
            key={i}
            className={`flex gap-3 px-4 ${
              r.line.kind === "remove"
                ? "bg-rose-50/70 text-rose-800 dark:bg-rose-500/[0.07] dark:text-rose-300"
                : r.line.kind === "add"
                  ? "bg-emerald-50/70 text-emerald-800 dark:bg-emerald-500/[0.07] dark:text-emerald-300"
                  : "text-zinc-500 dark:text-zinc-400"
            }`}
          >
            <span className="w-3 shrink-0 select-none">{r.line.kind === "remove" ? "−" : r.line.kind === "add" ? "+" : " "}</span>
            <span className="min-w-0 flex-1 break-all whitespace-pre-wrap">
              <LineText text={r.line.text} />
            </span>
          </li>
        ),
      )}
    </ul>
  );
}

function LineText({ text }: { text: string }) {
  const i = text.indexOf(NEW_KEY_PLACEHOLDER);
  if (i < 0) return <>{text}</>;
  return (
    <>
      {text.slice(0, i)}
      <span className="rounded bg-emerald-200/60 px-1 font-sans text-[11.5px] italic dark:bg-emerald-400/20">new public key</span>
      {text.slice(i + NEW_KEY_PLACEHOLDER.length)}
    </>
  );
}

function LocalPreview({ preview, keyName }: { preview: Preview; keyName: string }) {
  const l = preview.local;
  const newName = l.livePath.split(/[/\\]/).pop() ?? l.livePath;
  return (
    <section>
      <h2 className="mb-2.5 flex items-center gap-2 text-[13px] font-semibold tracking-wide text-zinc-500 uppercase dark:text-zinc-400">
        <HardDrive size={14} aria-hidden /> On this computer
      </h2>
      <div className="card space-y-4 p-5 text-[13px] text-zinc-700 dark:text-zinc-300">
        <ol className="list-decimal space-y-1.5 pl-5 marker:text-zinc-400">
          <li>
            When you start, the new key is generated and kept at <Path p={l.stagedPath} /> while the servers switch over.
          </li>
          <li>
            When you finish, {keyName} is archived in <Path p={l.archiveDir || "~/.ssh/rossh-archive/<time>"} />
            {l.moves ? (
              <>
                {" "}
                and the new key is saved as <Path p={l.livePath} />.
              </>
            ) : (
              <> and the new key takes its place at <Path p={l.livePath} />.</>
            )}
          </li>
          <li>If {keyName} is loaded in ssh-agent, the new key replaces it there.</li>
        </ol>

        {l.moves && (
          <div className="border-t border-zinc-100 pt-4 dark:border-zinc-800">
            <h3 className="mb-2 font-medium text-zinc-900 dark:text-zinc-100">SSH config</h3>
            {l.configStatus === "edits" && <EditList edits={l.configEdits} />}
            {l.configStatus === "unchanged" && (
              <p className="text-zinc-500 dark:text-zinc-400">
                No changes are needed{newName.startsWith("id_") && !newName.includes("_rossh_") ? `: OpenSSH finds ${newName} on its own.` : "."}
              </p>
            )}
            {l.configStatus === "manual" && (
              <>
                <p className="mb-2 text-zinc-500 dark:text-zinc-400">Your config uses Match blocks, so rossh would not edit it. You would make these changes by hand:</p>
                <pre className="selectable overflow-x-auto rounded-lg bg-zinc-50 p-3 font-mono text-[12px] whitespace-pre-wrap ring-1 ring-zinc-200/80 dark:bg-zinc-950/40 dark:ring-zinc-800">
                  {l.manualInstructions}
                </pre>
              </>
            )}
            {l.configStatus === "error" && <p className="selectable text-rose-700 dark:text-rose-400">Your SSH config could not be read: {l.configError}</p>}
            {l.manualHosts.length > 0 && (
              <p className="mt-3 text-zinc-500 dark:text-zinc-400">
                Hosts added in rossh that follow the key: {l.manualHosts.map((h) => <span key={h} className="chip mr-1">{h}</span>)}
              </p>
            )}
          </div>
        )}
      </div>
    </section>
  );
}

function Path({ p }: { p: string }) {
  return <span className="selectable font-mono text-[12.5px] text-zinc-900 dark:text-zinc-100">{tildePath(p)}</span>;
}

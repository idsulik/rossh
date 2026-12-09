import { useState } from "react";
import type { ReactNode } from "react";
import { Check, Cloud, FileCode, GitBranch, KeyRound, LoaderCircle, ShieldCheck, Trash, Workflow } from "lucide-react";
import type { Edit, Job } from "../lib/api";
import { holderLabel, isCloud } from "../lib/accounts";
import { useData } from "../lib/data";
import { baseName, tildePath } from "../lib/format";
import { jobAccounts, nonTargetAccounts } from "../lib/jobs";
import { CloudAccountsReplace } from "./CloudAccountsReplace";
import { GitAccountsReplace } from "./GitAccountsReplace";
import { CopyButton } from "./KeyCard";

const ELSEWHERE: { id: string; name: string; hint: string; icon: typeof Cloud }[] = [
  { id: "github", name: "GitHub", hint: "Deploy keys, and accounts not added to rossh", icon: GitBranch },
  { id: "gitlab", name: "GitLab", hint: "Deploy keys, and accounts not added to rossh", icon: GitBranch },
  { id: "bitbucket", name: "Bitbucket", hint: "Access keys, and accounts not added to rossh", icon: GitBranch },
  { id: "ci", name: "CI secrets", hint: "SSH keys stored as secrets in your pipelines", icon: Workflow },
  { id: "cloud", name: "Cloud provider metadata", hint: "Instance or project SSH keys in Google Cloud, Azure and accounts not added to rossh", icon: Cloud },
];

/**
 * PostRotationChecklist is shown once a job is finished: the new public key
 * to copy, the Git hosting and cloud accounts the rotation did not update
 * (older jobs, or accounts added later), the places rossh cannot reach, the
 * SSH config changes, and a reminder to delete the archived old key. Steps
 * with nothing to do are left out, and the others are numbered in order.
 */
export function PostRotationChecklist({
  job,
  deletingArchive,
  onDeleteArchive,
}: {
  job: Job;
  deletingArchive: boolean;
  onDeleteArchive: () => void;
}) {
  const { accounts, accountsError } = useData();
  const [done, setDone] = useState<Record<string, boolean>>({});
  const toggle = (id: string) => setDone((d) => ({ ...d, [id]: !d[id] }));
  const f = job.finalize;
  if (!f) return null;

  // Accounts the rotation updated itself are done in the job; only the
  // others are offered the replacement. An unreadable account list may
  // hide some, so both steps stay then.
  const others = nonTargetAccounts(job, accounts);
  const showGit = !!accountsError || others.some((v) => !isCloud(v.account.provider)) || (job.gitReplacements ?? []).length > 0;
  const showCloud = !!accountsError || others.some((v) => isCloud(v.account.provider)) || (job.cloudReplacements ?? []).length > 0;

  const oldName = baseName(job.oldKey.privatePath);
  const livePath = f.livePrivatePath || job.oldKey.privatePath;
  const moved = livePath !== job.oldKey.privatePath;
  const edits = f.configEdits ?? [];
  const backups = Object.entries(f.configBackups ?? {}).filter((e): e is [string, string] => !!e[1]);
  const forced = [
    ...(f.forcedHosts ?? []).map((id) => job.hosts?.find((h) => h.hostId === id)?.alias ?? id),
    ...(f.forcedAccounts ?? []).map((id) => {
      const a = jobAccounts(job).find((x) => x.accountId === id);
      return a ? holderLabel({ name: a.name, provider: a.provider }) : id;
    }),
  ];
  const forcedAccounts = (f.forcedAccounts ?? []).length > 0;
  let n = 0;
  const next = () => ++n;

  return (
    <section className="card p-6">
      <h2 className="text-[15px] font-semibold text-zinc-900 dark:text-zinc-50">Before you move on</h2>
      <p className="mt-0.5 text-[13px] text-zinc-500 dark:text-zinc-400">
        rossh updated the servers it can reach. A few places may still hold the old key.
      </p>

      <ol className="mt-5 space-y-6">
        <Step n={next()} title="Copy the new public key">
          <div className="flex items-start gap-2 rounded-lg bg-zinc-50 p-3 ring-1 ring-zinc-200/70 dark:bg-zinc-950/40 dark:ring-zinc-800">
            <code className="selectable min-w-0 flex-1 font-mono text-[12px] leading-relaxed break-all text-zinc-700 dark:text-zinc-300">
              {job.newAuthorizedLine}
            </code>
            <CopyButton text={job.newAuthorizedLine} label="Copy public key" />
          </div>
          <p className="mt-2 text-[12.5px] text-zinc-500 dark:text-zinc-400">
            Your private key is now at <span className="selectable font-mono text-zinc-700 dark:text-zinc-300">{tildePath(livePath)}</span>
            {f.agentUpdated && ", and ssh-agent holds the new key"}.
          </p>
        </Step>

        {showGit && (
          <Step n={next()} title="Replace the key on your Git hosting accounts">
            <p className="mb-2.5 text-[12.5px] text-zinc-500 dark:text-zinc-400">
              {jobAccounts(job).length > 0 ? "These accounts were not part of the rotation. " : ""}rossh adds the new key, checks it with an SSH
              login to the provider, and only then removes the old key. If the check fails, both keys stay.
            </p>
            <GitAccountsReplace job={job} />
          </Step>
        )}

        {showCloud && (
          <Step n={next()} title="Replace the key in your cloud accounts">
            {jobAccounts(job).length > 0 && (
              <p className="mb-2.5 text-[12.5px] text-zinc-500 dark:text-zinc-400">These accounts were not part of the rotation.</p>
            )}
            <CloudAccountsReplace job={job} />
          </Step>
        )}

        <Step n={next()} title="Update the places rossh can't reach">
          <p className="mb-2.5 text-[12.5px] text-zinc-500 dark:text-zinc-400">
            Add the new key, then remove the old one. Tick each place off as you go.
          </p>
          <ul className="overflow-hidden rounded-lg ring-1 ring-zinc-200/80 dark:ring-zinc-800">
            {ELSEWHERE.map((p) => {
              const Icon = p.icon;
              const checked = !!done[p.id];
              return (
                <li key={p.id} className="border-b border-zinc-100 last:border-b-0 dark:border-zinc-800/70">
                  <label className="flex cursor-pointer items-center gap-3 px-3.5 py-2.5 transition-colors hover:bg-zinc-50/70 dark:hover:bg-zinc-800/30">
                    <input type="checkbox" className="sr-only" checked={checked} onChange={() => toggle(p.id)} />
                    <span
                      aria-hidden
                      className={`flex h-[18px] w-[18px] shrink-0 items-center justify-center rounded-full border transition-colors ${
                        checked
                          ? "border-emerald-600 bg-emerald-600 text-white dark:border-emerald-500 dark:bg-emerald-500"
                          : "border-zinc-300 bg-white dark:border-zinc-600 dark:bg-zinc-900"
                      }`}
                    >
                      {checked && <Check size={11} strokeWidth={3} />}
                    </span>
                    <Icon size={15} className="shrink-0 text-zinc-400 dark:text-zinc-500" aria-hidden />
                    <span className="min-w-0 flex-1">
                      <span className={`font-medium ${checked ? "text-zinc-400 line-through dark:text-zinc-500" : "text-zinc-800 dark:text-zinc-200"}`}>
                        {p.name}
                      </span>
                      <span className="ml-2 text-[12px] text-zinc-500 dark:text-zinc-400">{p.hint}</span>
                    </span>
                  </label>
                </li>
              );
            })}
          </ul>
        </Step>

        <Step n={next()} title="SSH config">
          {edits.length > 0 ? (
            <>
              <p className="mb-2.5 text-[12.5px] text-zinc-500 dark:text-zinc-400">
                rossh edited your SSH config so that <span className="font-mono">ssh</span> finds{" "}
                <span className="font-mono">{baseName(livePath)}</span>.
              </p>
              <EditList edits={edits} />
              {backups.length > 0 && (
                <ul className="mt-2.5 space-y-1 text-[12.5px] text-zinc-500 dark:text-zinc-400">
                  {backups.map(([file, backup]) => (
                    <li key={file}>
                      Backup of <span className="font-mono">{tildePath(file)}</span>:{" "}
                      <span className="selectable font-mono text-zinc-700 dark:text-zinc-300">{tildePath(backup)}</span>
                    </li>
                  ))}
                </ul>
              )}
            </>
          ) : f.manualInstructions ? (
            <>
              <p className="mb-2.5 text-[12.5px] text-zinc-500 dark:text-zinc-400">
                rossh did not edit your SSH config. Make these changes by hand:
              </p>
              <pre className="selectable overflow-x-auto rounded-lg bg-zinc-50 p-3 font-mono text-[12px] leading-relaxed whitespace-pre-wrap text-zinc-700 ring-1 ring-zinc-200/70 dark:bg-zinc-950/40 dark:text-zinc-300 dark:ring-zinc-800">
                {f.manualInstructions}
              </pre>
            </>
          ) : (
            <p className="flex items-start gap-2 text-[13px] text-zinc-600 dark:text-zinc-400">
              <ShieldCheck size={15} className="mt-0.5 shrink-0 text-emerald-600 dark:text-emerald-400" aria-hidden />
              {moved
                ? `No changes were needed. OpenSSH finds ${baseName(livePath)} on its own.`
                : `No changes were needed. The new key replaced ${oldName} in place.`}
            </p>
          )}
        </Step>

        {forced.length > 0 && (
          <Step n={next()} title={forcedAccounts ? "Hosts and accounts that still need the old key" : "Hosts that still need the old key"}>
            <p className="text-[13px] text-zinc-600 dark:text-zinc-400">
              The rotation was finished without {forcedAccounts ? "these hosts and accounts" : "these hosts"}. They do not accept the new key yet:{" "}
              <span className="font-medium text-zinc-800 dark:text-zinc-200">{forced.join(", ")}</span>. Add the new public key to them by
              hand, or keep the archived old key until you have.
            </p>
          </Step>
        )}

        <Step n={next()} title="Delete the archived old key">
          {f.archiveDir ? (
            <div className="flex items-start gap-4 rounded-lg border border-amber-300/60 bg-amber-50/60 p-3.5 dark:border-amber-400/20 dark:bg-amber-500/[0.06]">
              <KeyRound size={16} className="mt-0.5 shrink-0 text-amber-600 dark:text-amber-400" aria-hidden />
              <div className="min-w-0 flex-1 text-[13px] text-amber-950/80 dark:text-amber-100/80">
                The old key is archived in <span className="selectable font-mono">{tildePath(f.archiveDir)}</span>. Keeping a key you
                replaced defeats the purpose of rotating it. Delete it once everything works with the new key. After that, this rotation
                can no longer be rolled back.
              </div>
              <button type="button" className="btn-secondary shrink-0" onClick={onDeleteArchive} disabled={deletingArchive}>
                {deletingArchive ? <LoaderCircle size={14} className="animate-spin" aria-hidden /> : <Trash size={14} aria-hidden />}
                Delete archived key
              </button>
            </div>
          ) : (
            <p className="flex items-center gap-2 text-[13px] text-zinc-600 dark:text-zinc-400">
              <Check size={15} className="text-emerald-600 dark:text-emerald-400" aria-hidden />
              The archived old key has been deleted.
            </p>
          )}
        </Step>
      </ol>
    </section>
  );
}

function Step({ n, title, children }: { n: number; title: string; children: ReactNode }) {
  return (
    <li className="flex gap-4">
      <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-full bg-zinc-100 text-[12px] font-semibold text-zinc-600 ring-1 ring-zinc-200 tabular-nums dark:bg-zinc-800 dark:text-zinc-300 dark:ring-zinc-700">
        {n}
      </span>
      <div className="min-w-0 flex-1">
        <h3 className="mb-2 font-medium text-zinc-900 dark:text-zinc-100">{title}</h3>
        {children}
      </div>
    </li>
  );
}

export function EditList({ edits }: { edits: Edit[] }) {
  const files = [...new Set(edits.map((e) => e.File))];
  return (
    <div className="space-y-2.5">
      {files.map((file) => (
        <div key={file} className="overflow-hidden rounded-lg ring-1 ring-zinc-200/80 dark:ring-zinc-800">
          <div className="flex items-center gap-2 border-b border-zinc-100 bg-zinc-50/70 px-3 py-1.5 text-[12px] text-zinc-500 dark:border-zinc-800 dark:bg-zinc-900 dark:text-zinc-400">
            <FileCode size={13} aria-hidden />
            <span className="selectable font-mono">{tildePath(file)}</span>
          </div>
          <ul className="selectable py-1 font-mono text-[12px] leading-relaxed">
            {edits
              .filter((e) => e.File === file)
              .map((e, i) => (
                <li
                  key={i}
                  className={`flex gap-3 px-3 ${
                    e.Kind === "delete"
                      ? "bg-rose-50/70 text-rose-800 dark:bg-rose-500/[0.07] dark:text-rose-300"
                      : "bg-emerald-50/70 text-emerald-800 dark:bg-emerald-500/[0.07] dark:text-emerald-300"
                  }`}
                >
                  <span className="w-3 shrink-0 select-none">{e.Kind === "delete" ? "−" : "+"}</span>
                  <span className="min-w-0 flex-1 whitespace-pre-wrap">{e.Text}</span>
                  <span className="shrink-0 font-sans text-[11.5px] opacity-70">{editWhere(e)}</span>
                </li>
              ))}
          </ul>
        </div>
      ))}
    </div>
  );
}

function editWhere(e: Edit): string {
  switch (e.Kind) {
    case "insert_after":
      return `after line ${e.Line}`;
    case "delete":
      return `line ${e.Line}`;
    case "append_block":
      return "appended";
    default:
      return e.Line ? `line ${e.Line}` : "";
  }
}


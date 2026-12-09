import { useState } from "react";
import { Trash } from "lucide-react";
import * as api from "../lib/api";
import type { AccountKeyList, AccountView, GitKey, KeyMatch } from "../lib/api";
import { accountHost, accountLabel, isCloud, isSigningUsage, MATCH_LOCAL, MATCH_ROTATED_OUT, providerInfo, usageLabel } from "../lib/accounts";
import { formatDate, keyTypeLabel, shortFingerprint, tildePath } from "../lib/format";
import { ConfirmDialog } from "./ConfirmDialog";
import { CopyButton } from "./KeyCard";

// AccountKeyPanel.tsx holds the account pieces shared by Settings › Accounts
// and the account drawer on the Hosts screen: the provider mark, the token
// state, and the key list with "Remove from account".

interface CheckResult {
  ok: boolean;
  text: string;
}

/** TokenBadge says where an account's token is kept, or that it is missing. */
export function TokenBadge({ view }: { view: AccountView }) {
  const base = "inline-flex h-5 items-center rounded-md px-1.5 text-[11px] font-medium ring-1";
  switch (view.token) {
    case "store":
      return (
        <span
          className={`${base} bg-zinc-100 text-zinc-600 ring-zinc-500/15 dark:bg-zinc-800 dark:text-zinc-400 dark:ring-zinc-400/15`}
          title="The token is kept in the system secret store."
        >
          Token saved
        </span>
      );
    case "memory":
      return (
        <span
          className={`${base} bg-amber-50 text-amber-800 ring-amber-600/20 dark:bg-amber-500/10 dark:text-amber-300 dark:ring-amber-400/20`}
          title="No system secret store is available. The token is kept in memory until rossh quits."
        >
          Token for this session only
        </span>
      );
    default:
      return (
        <span className={`${base} bg-rose-50 text-rose-700 ring-rose-600/15 dark:bg-rose-500/10 dark:text-rose-300 dark:ring-rose-400/20`}>
          Token needed
        </span>
      );
  }
}

/** ProviderMark is a small badge with the provider's initials. */
export function ProviderMark({ provider, size = "md" }: { provider: string; size?: "sm" | "md" }) {
  const letter = { github: "GH", gitlab: "GL", bitbucket: "BB", hetzner: "HZ", digitalocean: "DO", aws: "AWS" }[provider] ?? "?";
  return (
    <span
      aria-hidden
      className={`flex shrink-0 items-center justify-center rounded-md bg-zinc-100 font-semibold text-zinc-600 ring-1 ring-zinc-200 dark:bg-zinc-800 dark:text-zinc-300 dark:ring-zinc-700 ${
        size === "sm" ? "h-5 w-6 text-[9.5px]" : "h-8 w-8 text-[11px]"
      }`}
    >
      {letter}
    </span>
  );
}

/** removalBlock says why rossh will not remove a key from an account, or "" when it may. The backend enforces the same rules. */
function removalBlock(k: GitKey, m: KeyMatch | undefined, matchError: string): string {
  if (matchError) return "rossh could not compare this key with your local keys.";
  if (!k.fingerprint) return "rossh cannot read this key.";
  if (isSigningUsage(k.usageType)) return "It is also used to sign commits; rossh only manages authentication keys.";
  if (!m) return "rossh has not compared this key with your local keys yet.";
  if (m.class === MATCH_LOCAL) return "It is your local key, so you may still be using it.";
  return "";
}

function MatchLine({ m, matchError }: { m: KeyMatch | undefined; matchError: string }) {
  if (matchError) return <span className="text-amber-700 dark:text-amber-400">Could not compare with local keys: {matchError}</span>;
  if (!m) return null;
  if (m.class === MATCH_LOCAL)
    return (
      <span className="text-emerald-700 dark:text-emerald-400">
        ✓ <span className="selectable font-mono">{tildePath(m.localPath)}</span>
      </span>
    );
  if (m.class === MATCH_ROTATED_OUT)
    return (
      <span className="text-amber-700 dark:text-amber-400" title={m.formerPath ? `Was ${tildePath(m.formerPath)}` : undefined}>
        Rotated-out key (job {m.formerJobAt && !m.formerJobAt.startsWith("0001-") ? formatDate(m.formerJobAt) : m.formerJobId})
      </span>
    );
  return <span className="text-zinc-500 dark:text-zinc-400">Not on this machine</span>;
}

/**
 * AccountKeyPanel lists the SSH keys of an account, says which are local or
 * rotated-out keys, and removes a key from a Git hosting account after
 * confirmation. rossh never removes keys from a cloud account's key list by
 * hand (a rotation replaces the old key there), so a cloud account's keys
 * are listed without Remove. A listing that failed shows its error, never
 * "no keys".
 */
export function AccountKeyPanel({
  view,
  list,
  loading,
  onChanged,
}: {
  view: AccountView;
  list: AccountKeyList | undefined;
  loading: boolean;
  onChanged: () => Promise<void>;
}) {
  const a = view.account;
  const cloud = isCloud(a.provider);
  const [confirm, setConfirm] = useState<GitKey | null>(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<CheckResult | null>(null);

  const remove = async () => {
    if (!confirm) return;
    setBusy(true);
    setResult(null);
    try {
      const r = await api.removeAccountKey(a.id, confirm.id, confirm.fingerprint);
      setResult({
        ok: true,
        text:
          r.outcome === api.RemovalOutcome.RemovalAlreadyGone
            ? `“${confirm.title}” was already gone from ${accountLabel(a)}.`
            : `Removed “${confirm.title}” from ${accountLabel(a)}.`,
      });
    } catch (err) {
      setResult({ ok: false, text: api.errorMessage(err) });
    } finally {
      setBusy(false);
      setConfirm(null);
      await onChanged();
    }
  };

  let body;
  if (list?.error) {
    // The error itself shows on the account above; never "no keys".
    body = <p className="text-[12.5px] text-rose-700 dark:text-rose-400">The keys could not be listed (see the error above).</p>;
  } else if (!list) {
    body = <p className="text-[12.5px] text-zinc-500 dark:text-zinc-400">{loading ? "Listing keys…" : "The keys have not been listed yet."}</p>;
  } else if (list.keys.length === 0) {
    body = (
      <p className="text-[12.5px] text-zinc-500 dark:text-zinc-400">
        {cloud ? "This account's SSH key list is empty." : "This account has no SSH authentication keys."}
      </p>
    );
  } else {
    body = (
      <ul className="divide-y divide-zinc-100 overflow-hidden rounded-lg ring-1 ring-zinc-200/80 dark:divide-zinc-800/70 dark:ring-zinc-800">
        {list.keys.map((k) => {
          const m = k.fingerprint ? list.matches[k.fingerprint] : undefined;
          const block = cloud ? "" : removalBlock(k, m, list.matchError);
          return (
            <li key={k.id} className="px-3 py-2 text-[12px]">
              <div className="flex items-start gap-2">
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-x-2">
                    <span className="selectable font-medium text-zinc-900 dark:text-zinc-100">{k.title || "Untitled key"}</span>
                    {k.type && (
                      <span className="text-zinc-500 dark:text-zinc-400">
                        {keyTypeLabel(k.type)}
                        {k.bits ? ` ${k.bits}` : ""}
                      </span>
                    )}
                    {k.usageType && <span className="text-zinc-500 dark:text-zinc-400">· {usageLabel(k.usageType)}</span>}
                  </div>
                  {k.fingerprint && (
                    <div className="flex items-center gap-1 text-zinc-500 dark:text-zinc-400">
                      <span className="selectable font-mono text-[11.5px]" title={k.fingerprint}>
                        {shortFingerprint(k.fingerprint)}
                      </span>
                      <CopyButton text={k.fingerprint} label="Copy fingerprint" />
                    </div>
                  )}
                  <div className="flex flex-wrap gap-x-3 text-zinc-500 dark:text-zinc-400">
                    {k.createdAt && !k.createdAt.startsWith("0001-") && <span>Added {formatDate(k.createdAt)}</span>}
                    {k.lastUsedAt && <span>Last used {formatDate(k.lastUsedAt)}</span>}
                    {k.expiresAt && <span>Expires {formatDate(k.expiresAt)}</span>}
                  </div>
                  <div className="mt-0.5">
                    <MatchLine m={m} matchError={list.matchError} />
                  </div>
                  {block && <p className="mt-0.5 text-zinc-500 dark:text-zinc-400">Can't remove from rossh: {block}</p>}
                </div>
                {!cloud && (
                  <button
                    type="button"
                    className="btn-secondary h-7 shrink-0 px-2.5 text-[12px]"
                    disabled={!!block || busy}
                    title={block || `Remove “${k.title}” from ${accountLabel(a)}`}
                    onClick={() => setConfirm(k)}
                  >
                    <Trash size={13} aria-hidden />
                    Remove from account
                  </button>
                )}
              </div>
            </li>
          );
        })}
      </ul>
    );
  }

  return (
    <div className="mt-2">
      {body}
      {cloud && list && !list.error && list.keys.length > 0 && (
        <p className="mt-1.5 text-[12px] text-zinc-500 dark:text-zinc-400">
          rossh does not remove keys from a cloud key list by hand. A rotation that includes this account replaces the old key there.
        </p>
      )}
      {result && (
        <p
          className={`selectable mt-1.5 text-[12.5px] break-words ${result.ok ? "text-emerald-700 dark:text-emerald-400" : "text-rose-700 dark:text-rose-400"}`}
        >
          {result.text}
        </p>
      )}
      {confirm && (
        <ConfirmDialog
          title={`Remove this key from ${accountLabel(a)}?`}
          confirmLabel="Remove from account"
          tone="danger"
          busy={busy}
          onCancel={() => setConfirm(null)}
          onConfirm={() => void remove()}
        >
          <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-[12.5px]">
            <dt className="text-zinc-500 dark:text-zinc-400">Key</dt>
            <dd className="selectable font-medium text-zinc-800 dark:text-zinc-200">{confirm.title || "Untitled key"}</dd>
            <dt className="text-zinc-500 dark:text-zinc-400">Fingerprint</dt>
            <dd className="selectable font-mono text-[11.5px] break-all text-zinc-800 dark:text-zinc-200">{confirm.fingerprint}</dd>
            <dt className="text-zinc-500 dark:text-zinc-400">Account</dt>
            <dd className="selectable text-zinc-800 dark:text-zinc-200">
              {accountLabel(a)} · {providerInfo(a.provider).label} · <span className="font-mono">{accountHost(a)}</span>
            </dd>
          </dl>
          <p>
            Git over SSH with this key stops working on this account. rossh lists the account's keys again first and removes the key only if it
            is still the same key. Your local files are not changed.
          </p>
        </ConfirmDialog>
      )}
    </div>
  );
}

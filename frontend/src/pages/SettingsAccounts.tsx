import { useEffect, useRef, useState } from "react";
import {
  ChevronDown,
  ChevronRight,
  CircleCheck,
  CircleExclamationPoint,
  Cloud,
  ExternalLink,
  GitBranch,
  LoaderCircle,
  Pencil,
  Plus,
  RefreshCw,
  ShieldCheck,
  Trash,
} from "lucide-react";
import * as api from "../lib/api";
import type { AccountKeyList, AccountView, CloudStatus, GitKey, KeyMatch } from "../lib/api";
import { useData } from "../lib/data";
import {
  accountHost,
  accountLabel,
  accountUser,
  CLOUD_PROVIDERS,
  GIT_PROVIDERS,
  isCloud,
  isSigningUsage,
  MATCH_LOCAL,
  MATCH_ROTATED_OUT,
  providerInfo,
  TOKEN_TYPES,
  tokenTypes,
  usageLabel,
} from "../lib/accounts";
import type { ProviderInfo, ProviderKind, TokenTypeInfo } from "../lib/accounts";
import { formatDate, keyTypeLabel, plural, shortFingerprint, tildePath } from "../lib/format";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { CopyButton } from "../components/KeyCard";
import { Modal, ModalBody, ModalFooter } from "../components/Modal";
import { SettingsSection } from "../components/SettingsSection";

interface CheckResult {
  ok: boolean;
  text: string;
}

/**
 * AccountsSection lists the Git hosting accounts (kind "git") or the cloud
 * accounts (kind "cloud"), with their token status and key counts (and, for
 * cloud accounts, the last VM discovery), and adds, edits, checks and
 * removes them. Each change is saved at once; it is not part of the
 * preferences form.
 */
export function AccountsSection({ kind }: { kind: ProviderKind }) {
  const data = useData();
  const { accountKeys, accountKeysLoading, accountsError, reloadAccounts, demo, cloudStatus, discovering, discoverCloud } = data;
  const cloud = kind === "cloud";
  const accounts = data.accounts.filter((v) => isCloud(v.account.provider) === cloud);
  const [editing, setEditing] = useState<{ account: AccountView | null; focusToken: boolean } | null>(null);
  const [removing, setRemoving] = useState<AccountView | null>(null);
  const [removeBusy, setRemoveBusy] = useState(false);
  const [checks, setChecks] = useState<Record<string, CheckResult | "busy">>({});
  const [error, setError] = useState("");
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});

  const check = async (id: string) => {
    setChecks((c) => ({ ...c, [id]: "busy" }));
    try {
      const r = await api.checkAccount(id);
      const text = cloud
        ? `The credentials work${r.detail ? `: ${r.detail}` : ""}.`
        : `The token works. It belongs to ${r.login || "this account"}.`;
      setChecks((c) => ({ ...c, [id]: { ok: true, text } }));
    } catch (err) {
      setChecks((c) => ({ ...c, [id]: { ok: false, text: api.errorMessage(err) } }));
    }
  };

  const remove = async () => {
    if (!removing) return;
    setRemoveBusy(true);
    setError("");
    try {
      await api.deleteAccount(removing.account.id);
    } catch (err) {
      setError(api.errorMessage(err));
    } finally {
      setRemoveBusy(false);
      setRemoving(null);
      await reloadAccounts();
    }
  };

  return (
    <SettingsSection
      icon={cloud ? Cloud : GitBranch}
      title={cloud ? "Cloud accounts" : "Git hosting accounts"}
      description={
        cloud ? (
          <>
            rossh lists the running VMs of your Hetzner Cloud, DigitalOcean and AWS accounts as hosts, and after a rotation replaces the old key
            in the account's SSH key list, so VMs you create later get the new key. Running VMs are rotated over SSH like any other host; rossh
            never changes them through the provider. Only credentials you enter here are used: rossh never reads ~/.aws, AWS_* variables, hcloud
            or doctl settings. Nothing is contacted until you add an account.
            {demo && " Demo accounts are fictional; no provider is contacted and credentials are not stored."}
          </>
        ) : (
          <>
            After a rotation, rossh can replace the old key on GitHub, GitLab and Bitbucket Cloud: it adds the new key, checks that it works over
            SSH, and only then removes the old one. Nothing is contacted until you add an account.
            {demo && " Demo accounts are fictional; no provider is contacted and tokens are not stored."}
          </>
        )
      }
      aside={
        <div className="flex items-center gap-1.5">
          {cloud && accounts.length > 0 && (
            <button type="button" className="btn-ghost h-8 text-[12.5px]" disabled={discovering} onClick={() => void discoverCloud()}>
              {discovering ? <LoaderCircle size={14} className="animate-spin" aria-hidden /> : <RefreshCw size={14} aria-hidden />}
              Discover VMs
            </button>
          )}
          <button type="button" className="btn-secondary h-8 text-[12.5px]" onClick={() => setEditing({ account: null, focusToken: false })}>
            <Plus size={14} aria-hidden />
            Add account
          </button>
        </div>
      }
    >
      {accountsError && (
        <div className="mb-3 flex items-start gap-3 rounded-lg border border-rose-300/60 bg-rose-50/60 px-3.5 py-2.5 text-[12.5px] dark:border-rose-400/20 dark:bg-rose-500/[0.06]">
          <span className="selectable min-w-0 flex-1 break-words text-rose-900/80 dark:text-rose-200/80">Could not read your accounts: {accountsError}</span>
          <button type="button" className="btn-secondary h-7 shrink-0 px-2.5 text-[12.5px]" onClick={() => void reloadAccounts()}>
            Try again
          </button>
        </div>
      )}
      {accounts.length === 0 ? (
        !accountsError && (
        <p className="rounded-lg border border-dashed border-zinc-300 px-4 py-5 text-center text-[13px] text-zinc-500 dark:border-zinc-700 dark:text-zinc-400">
          {cloud
            ? "No cloud accounts yet. Add one to see its VMs as hosts and to replace the key in its key list after a rotation."
            : "No accounts yet. Add one to see which accounts hold each key and to replace keys there after a rotation."}
        </p>
        )
      ) : (
        <ul className="overflow-hidden rounded-lg ring-1 ring-zinc-200/80 dark:ring-zinc-800">
          {accounts.map((v) => {
            const a = v.account;
            const keys = accountKeys[a.id];
            const c = checks[a.id];
            return (
              <li key={a.id} className="border-b border-zinc-100 px-3.5 py-3 last:border-b-0 dark:border-zinc-800/70">
                <div className="flex items-start gap-3">
                  <ProviderMark provider={a.provider} />
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                      <span className="font-medium text-zinc-900 dark:text-zinc-100">{accountLabel(a)}</span>
                      <TokenBadge view={v} />
                    </div>
                    <div className="mt-0.5 flex flex-wrap gap-x-3 text-[12px] text-zinc-500 dark:text-zinc-400">
                      <span>
                        {providerInfo(a.provider).label} · <span className="selectable font-mono">{accountHost(a)}</span>
                      </span>
                      {v.sshEndpoint && (
                        <span>
                          SSH <span className="selectable font-mono">{v.sshEndpoint}</span>
                        </span>
                      )}
                      {cloud && (
                        <span>
                          VMs log in as <span className="selectable font-mono">{accountUser(a)}</span>
                        </span>
                      )}
                      {a.username && <span className="selectable">{a.username}</span>}
                      <span>
                        {keys?.error
                          ? ""
                          : keys
                            ? plural(keys.keys.length, "SSH key")
                            : accountKeysLoading
                              ? "Listing keys…"
                              : ""}
                      </span>
                    </div>
                    {cloud && <DiscoveryLine status={cloudStatus[a.id]} discovering={discovering} />}
                    {keys?.error && v.token !== "none" && (
                      <p className="selectable mt-1.5 text-[12.5px] break-words text-rose-700 dark:text-rose-400">{keys.error}</p>
                    )}
                    {c && c !== "busy" && (
                      <p
                        className={`selectable mt-1.5 flex items-start gap-1.5 text-[12.5px] break-words ${
                          c.ok ? "text-emerald-700 dark:text-emerald-400" : "text-rose-700 dark:text-rose-400"
                        }`}
                      >
                        {c.ok ? (
                          <CircleCheck size={13} className="mt-0.5 shrink-0" aria-hidden />
                        ) : (
                          <CircleExclamationPoint size={13} className="mt-0.5 shrink-0" aria-hidden />
                        )}
                        {c.text}
                      </p>
                    )}
                    {!cloud && v.token !== "none" && (
                      <button
                        type="button"
                        className="mt-1.5 inline-flex items-center gap-1 text-[12.5px] font-medium text-accent-700 hover:underline dark:text-accent-400"
                        aria-expanded={!!expanded[a.id]}
                        onClick={() => setExpanded((e) => ({ ...e, [a.id]: !e[a.id] }))}
                      >
                        {expanded[a.id] ? <ChevronDown size={13} aria-hidden /> : <ChevronRight size={13} aria-hidden />}
                        {expanded[a.id] ? "Hide keys" : "Show keys"}
                      </button>
                    )}
                    {!cloud && expanded[a.id] && v.token !== "none" && (
                      <AccountKeyPanel view={v} list={keys} loading={accountKeysLoading} onChanged={reloadAccounts} />
                    )}
                  </div>
                  <div className="flex shrink-0 items-center gap-1">
                    {v.token === "none" ? (
                      <button type="button" className="btn-primary h-7 px-2.5 text-[12.5px]" onClick={() => setEditing({ account: v, focusToken: true })}>
                        Enter token
                      </button>
                    ) : (
                      <button type="button" className="btn-secondary h-7 px-2.5 text-[12.5px]" disabled={c === "busy"} onClick={() => void check(a.id)}>
                        {c === "busy" ? <LoaderCircle size={13} className="animate-spin" aria-hidden /> : <ShieldCheck size={13} aria-hidden />}
                        Check
                      </button>
                    )}
                    <button type="button" className="btn-icon" title="Edit" aria-label={`Edit ${accountLabel(a)}`} onClick={() => setEditing({ account: v, focusToken: false })}>
                      <Pencil size={14} />
                    </button>
                    <button type="button" className="btn-icon" title="Remove" aria-label={`Remove ${accountLabel(a)}`} onClick={() => setRemoving(v)}>
                      <Trash size={14} />
                    </button>
                  </div>
                </div>
              </li>
            );
          })}
        </ul>
      )}

      {error && <p className="selectable mt-3 text-[12.5px] text-rose-700 dark:text-rose-400">{error}</p>}

      <PermissionsTable kind={kind} />

      {editing && (
        <AccountDialog
          kind={kind}
          initial={editing.account}
          focusToken={editing.focusToken}
          onClose={() => setEditing(null)}
          onSaved={async (v, tokenGiven) => {
            setEditing(null);
            await reloadAccounts();
            if (tokenGiven) void check(v.account.id);
            if (cloud && tokenGiven) void discoverCloud();
          }}
        />
      )}

      {removing && (
        <ConfirmDialog
          title={`Remove ${accountLabel(removing.account)}?`}
          confirmLabel="Remove account"
          tone="danger"
          busy={removeBusy}
          onCancel={() => setRemoving(null)}
          onConfirm={() => void remove()}
        >
          {cloud ? (
            <p>
              rossh forgets the account and its VMs, and deletes its credentials from the system secret store. The VMs and the SSH keys in{" "}
              {providerInfo(removing.account.provider).label} are not changed.
            </p>
          ) : (
            <p>
              rossh forgets the account and deletes its token from the system secret store. The keys on{" "}
              {providerInfo(removing.account.provider).label} are not changed.
            </p>
          )}
        </ConfirmDialog>
      )}
    </SettingsSection>
  );
}

function TokenBadge({ view }: { view: AccountView }) {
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

/** DiscoveryLine says how many VMs the last discovery of a cloud account found, and when. */
function DiscoveryLine({ status, discovering }: { status?: CloudStatus; discovering: boolean }) {
  if (!status || !status.discoveredAt || status.discoveredAt.startsWith("0001-")) {
    return (
      <p className="mt-1 text-[12px] text-zinc-500 dark:text-zinc-400">
        {discovering ? "Discovering VMs…" : "VMs not discovered yet. They are listed on the next scan, or with Discover VMs."}
      </p>
    );
  }
  return (
    <>
      <p className="mt-1 text-[12px] text-zinc-500 dark:text-zinc-400">
        {plural(status.vms, "running VM")} found {formatDate(status.discoveredAt)}
        {discovering && " · discovering again…"}
      </p>
      {status.error && (
        <p className="selectable mt-1 text-[12.5px] break-words text-amber-700 dark:text-amber-400">
          {status.vms > 0 ? "The last discovery was incomplete: " : "The VMs could not be listed: "}
          {status.error}
        </p>
      )}
    </>
  );
}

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

function PermissionsTable({ only, tokenType, kind = "git" }: { only?: ProviderInfo; tokenType?: TokenTypeInfo; kind?: ProviderKind }) {
  // Git hosting providers get a row per kind of token; cloud providers one
  // row each.
  type Row = { key: string; provider: string; token: string; permissions: string };
  const rows: Row[] = tokenType
    ? [{ key: tokenType.id, provider: providerInfo(tokenType.provider).label, token: tokenType.token, permissions: tokenType.permissions }]
    : only
      ? [{ key: only.id, provider: only.label, token: only.token, permissions: only.permissions }]
      : kind === "cloud"
        ? CLOUD_PROVIDERS.map((p) => ({ key: p.id, provider: p.label, token: p.token, permissions: p.permissions }))
        : TOKEN_TYPES.map((t, i) => ({
            key: t.id,
            provider: i > 0 && TOKEN_TYPES[i - 1].provider === t.provider ? "" : providerInfo(t.provider).label,
            token: t.token,
            permissions: t.permissions,
          }));
  const single = !!(only || tokenType);
  const cloudCols = kind === "cloud" || only?.kind === "cloud";
  return (
    <div className={single ? "" : "mt-4"}>
      {!single && (
        <h3 className="mb-1.5 text-[12.5px] font-medium text-zinc-700 dark:text-zinc-300">
          {kind === "cloud" ? "Minimum permissions" : "Minimum token permissions"}
        </h3>
      )}
      <table className="w-full overflow-hidden rounded-lg text-left text-[12.5px] ring-1 ring-zinc-200/80 dark:ring-zinc-800">
        <thead className="bg-zinc-50/70 text-[11.5px] text-zinc-500 dark:bg-zinc-900 dark:text-zinc-400">
          <tr>
            <th className="px-3 py-1.5 font-medium">Provider</th>
            <th className="px-3 py-1.5 font-medium">{cloudCols ? "Credentials" : "Token"}</th>
            <th className="px-3 py-1.5 font-medium">Permissions</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.key} className="border-t border-zinc-100 dark:border-zinc-800/70">
              <td className="px-3 py-1.5 font-medium text-zinc-800 dark:text-zinc-200">{r.provider}</td>
              <td className="px-3 py-1.5 text-zinc-600 dark:text-zinc-400">{r.token}</td>
              <td className="selectable px-3 py-1.5 break-words text-zinc-600 dark:text-zinc-400">{r.permissions}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/**
 * TokenHelp lets the user pick the kind of token (where the provider has
 * several), opens the provider's token page in the browser (prefilled where
 * the provider supports it) and says what to select there. The URL is built
 * by the backend from fixed paths and the account's own base URL.
 */
function TokenHelp({
  provider,
  baseUrl,
  tokenType,
  onTokenType,
}: {
  provider: ProviderInfo;
  baseUrl: string;
  tokenType: TokenTypeInfo | undefined;
  onTokenType: (id: string) => void;
}) {
  const types = tokenTypes(provider.id);
  const [opening, setOpening] = useState(false);
  const [link, setLink] = useState<{ url: string; opened: boolean; error: string } | null>(null);

  useEffect(() => setLink(null), [provider.id, baseUrl, tokenType?.id]);

  if (!tokenType) return null;

  const open = async () => {
    setOpening(true);
    try {
      const url = await api.openTokenPage(provider.id, baseUrl.trim(), tokenType.id);
      setLink({ url, opened: true, error: "" });
    } catch (err) {
      // The browser could not be opened (or the base URL is invalid):
      // show the address, if there is one, to open by hand.
      const url = await api.tokenPageURL(provider.id, baseUrl.trim(), tokenType.id).catch(() => "");
      setLink({ url, opened: false, error: api.errorMessage(err) });
    } finally {
      setOpening(false);
    }
  };

  return (
    <div className="mt-2 rounded-lg border border-zinc-200 px-3 py-2.5 dark:border-zinc-800">
      {types.length > 1 && (
        <div className="mb-2 flex flex-wrap items-center gap-1.5" role="radiogroup" aria-label="Token type">
          <span className="mr-1 text-[12px] text-zinc-500 dark:text-zinc-400">Token type</span>
          {types.map((t) => (
            <button
              key={t.id}
              type="button"
              role="radio"
              aria-checked={tokenType.id === t.id}
              onClick={() => onTokenType(t.id)}
              className={`btn h-7 border px-2.5 text-[12.5px] ${
                tokenType.id === t.id
                  ? "border-accent-500 bg-accent-50 text-accent-800 dark:border-accent-500 dark:bg-accent-500/10 dark:text-accent-200"
                  : "border-zinc-200 text-zinc-600 hover:bg-zinc-50 dark:border-zinc-700 dark:text-zinc-300 dark:hover:bg-zinc-800"
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>
      )}
      <div className="flex flex-wrap items-center gap-2">
        <button type="button" className="btn-secondary h-7 px-2.5 text-[12.5px]" disabled={opening} onClick={() => void open()}>
          {opening ? <LoaderCircle size={13} className="animate-spin" aria-hidden /> : <ExternalLink size={13} aria-hidden />}
          Create token
        </button>
        <span className="text-[12px] text-zinc-500 dark:text-zinc-400">
          {tokenType.prefilled ? "Opens the token page with rossh's settings filled in." : "Opens the token page in your browser."}
        </span>
      </div>
      {link && (
        <div className="mt-1.5 text-[12px]">
          {link.opened ? (
            <p className="text-zinc-500 dark:text-zinc-400">Opened in your browser.</p>
          ) : (
            <p className="text-amber-700 dark:text-amber-400">
              {link.error}
              {link.url && ". Open this address yourself:"}
            </p>
          )}
          {link.url && !link.opened && (
            <div className="mt-1 flex items-center gap-1">
              <span className="selectable min-w-0 flex-1 font-mono text-[11.5px] break-all text-zinc-600 dark:text-zinc-400">{link.url}</span>
              <CopyButton text={link.url} label="Copy address" />
            </div>
          )}
        </div>
      )}
      <ol className="mt-2 list-decimal space-y-0.5 pl-4 text-[12px] text-zinc-600 dark:text-zinc-400">
        {tokenType.steps.map((st) => (
          <li key={st}>{st}</li>
        ))}
      </ol>
      {tokenType.scopes && (
        <ul className="mt-1.5 space-y-0.5 pl-4">
          {tokenType.scopes.map((sc) => (
            <li key={sc} className="flex items-center gap-1 font-mono text-[12px] text-zinc-700 dark:text-zinc-300">
              <span className="selectable">{sc}</span>
              <CopyButton text={sc} label={`Copy ${sc}`} />
            </li>
          ))}
        </ul>
      )}
      <div className="mt-2">
        <PermissionsTable tokenType={tokenType} />
      </div>
    </div>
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
 * AccountKeyPanel lists the SSH keys of a Git hosting account, says which
 * are local or rotated-out keys, and removes a key from the account after
 * confirmation. A listing that failed shows its error, never "no keys".
 */
function AccountKeyPanel({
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
    body = <p className="text-[12.5px] text-zinc-500 dark:text-zinc-400">This account has no SSH authentication keys.</p>;
  } else {
    body = (
      <ul className="divide-y divide-zinc-100 overflow-hidden rounded-lg ring-1 ring-zinc-200/80 dark:divide-zinc-800/70 dark:ring-zinc-800">
        {list.keys.map((k) => {
          const m = k.fingerprint ? list.matches[k.fingerprint] : undefined;
          const block = removalBlock(k, m, list.matchError);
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

/** normRegions turns a comma or space separated region list into a sorted, de-duplicated list. */
function normRegions(text: string): string[] {
  const out = new Set<string>();
  for (const r of text.split(/[\s,]+/)) {
    const t = r.trim().toLowerCase();
    if (t) out.add(t);
  }
  return [...out].sort();
}

function AccountDialog({
  kind,
  initial,
  focusToken,
  onClose,
  onSaved,
}: {
  kind: ProviderKind;
  initial: AccountView | null;
  focusToken: boolean;
  onClose: () => void;
  onSaved: (v: AccountView, tokenGiven: boolean) => void | Promise<void>;
}) {
  const editing = initial !== null;
  const choices = kind === "cloud" ? CLOUD_PROVIDERS : GIT_PROVIDERS;
  const [provider, setProvider] = useState<ProviderInfo["id"]>((initial?.account.provider as ProviderInfo["id"]) || choices[0].id);
  const [name, setName] = useState(initial?.account.name ?? "");
  const [baseUrl, setBaseUrl] = useState(initial?.account.baseUrl ?? "");
  const [sshHost, setSSHHost] = useState(initial?.account.sshHost ?? "");
  const [username, setUsername] = useState(initial?.account.username ?? "");
  const [defaultUser, setDefaultUser] = useState(initial?.account.defaultUser ?? "");
  const [regionsText, setRegionsText] = useState((initial?.account.regions ?? []).join(", "));
  const [accessKeyId, setAccessKeyId] = useState("");
  const [token, setToken] = useState("");
  const [chosenType, setTokenType] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const tokenRef = useRef<HTMLInputElement>(null);
  const keyIdRef = useRef<HTMLInputElement>(null);
  const info = providerInfo(provider);
  const cloud = info.kind === "cloud";
  const aws = provider === "aws";
  const types = tokenTypes(provider);
  const tokenType = types.find((t) => t.id === chosenType) ?? types[0];

  useEffect(() => {
    if (!focusToken) return;
    (aws ? keyIdRef : tokenRef).current?.focus();
  }, [focusToken, aws]);

  // The stored token is only ever sent where it was entered for: a new base
  // URL or Bitbucket email needs the token again (the backend enforces it).
  // AWS regions are endpoints of the same account and need no new key.
  const normURL = (u: string) => u.trim().replace(/\/+$/, "").toLowerCase();
  const regions = normRegions(regionsText);
  const targetChanged =
    editing &&
    ((info.baseUrlPlaceholder !== null && normURL(baseUrl) !== normURL(initial.account.baseUrl)) ||
      (provider === "bitbucket" && username.trim() !== initial.account.username));
  const tokenRequired = !editing || targetChanged;
  const credentialGiven = aws ? token.trim() !== "" || accessKeyId.trim() !== "" : token.trim() !== "";
  const tokenMissing = aws
    ? (tokenRequired || credentialGiven) && (token.trim() === "" || accessKeyId.trim() === "")
    : tokenRequired && token.trim() === "";
  const emailMissing = provider === "bitbucket" && username.trim() === "";

  const save = async () => {
    if (tokenMissing || emailMissing) return;
    setSaving(true);
    setError("");
    try {
      const v = await api.saveAccount({
        account: {
          id: initial?.account.id ?? "",
          provider: provider as api.Provider,
          name,
          baseUrl: info.baseUrlPlaceholder === null ? "" : baseUrl,
          sshHost: cloud ? "" : sshHost,
          username: provider === "bitbucket" ? username : "",
          defaultUser: cloud ? defaultUser : "",
          regions: aws ? regions : [],
          createdAt: initial?.account.createdAt ?? new Date(0).toISOString(),
        },
        token,
        accessKeyId: aws ? accessKeyId : "",
      });
      setToken("");
      setAccessKeyId("");
      await onSaved(v, credentialGiven);
    } catch (err) {
      setError(api.errorMessage(err));
      setSaving(false);
    }
  };

  const defaultSSH = baseUrl.trim() ? baseUrl.trim().replace(/^https?:\/\//, "").replace(/[/:].*$/, "") : info.defaultSSH;
  const changedWhat = provider === "bitbucket" ? "The email" : "The base URL";

  return (
    <Modal onClose={() => !saving && onClose()} labelledBy="account-title" width="max-w-xl">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void save();
        }}
      >
        <ModalBody>
          <h2 id="account-title" className="text-[15px] font-semibold text-zinc-900 dark:text-zinc-50">
            {editing ? `Edit ${accountLabel(initial.account)}` : cloud ? "Add a cloud account" : "Add a Git hosting account"}
          </h2>
          <p className="mt-1 text-[12.5px] text-zinc-500 dark:text-zinc-400">
            {cloud ? "The credentials are" : "The token is"} stored in the system secret store (Keychain, Credential Manager or Secret Service),
            never in rossh's files. {cloud ? "They are" : "It is"} sent only to this provider.
          </p>

          <div className="mt-4 space-y-3.5">
            {!editing && (
              <div>
                <span className="field-label">Provider</span>
                <div className="grid grid-cols-3 gap-1.5" role="radiogroup" aria-label="Provider">
                  {choices.map((p) => (
                    <button
                      key={p.id}
                      type="button"
                      role="radio"
                      aria-checked={provider === p.id}
                      onClick={() => setProvider(p.id)}
                      className={`btn h-9 justify-center border text-[13px] ${
                        provider === p.id
                          ? "border-accent-500 bg-accent-50 text-accent-800 dark:border-accent-500 dark:bg-accent-500/10 dark:text-accent-200"
                          : "border-zinc-200 text-zinc-600 hover:bg-zinc-50 dark:border-zinc-700 dark:text-zinc-300 dark:hover:bg-zinc-800"
                      }`}
                    >
                      {p.label}
                    </button>
                  ))}
                </div>
              </div>
            )}

            <div>
              <label htmlFor="account-name" className="field-label">
                Name
              </label>
              <input
                id="account-name"
                className="field-input"
                value={name}
                maxLength={80}
                placeholder={cloud ? `${info.label} production` : `Work ${info.label}`}
                onChange={(e) => setName(e.target.value)}
              />
              {cloud && (
                <p className="mt-1 text-[12px] text-zinc-500 dark:text-zinc-400">
                  Discovered VMs are named <span className="font-mono">{provider}:&lt;account&gt;:&lt;VM name&gt;</span>.
                </p>
              )}
            </div>

            {info.baseUrlPlaceholder !== null && (
              <div>
                <label htmlFor="account-url" className="field-label">
                  Base URL <span className="font-normal text-zinc-400">(optional)</span>
                </label>
                <input
                  id="account-url"
                  className="field-input font-mono text-[13px]"
                  spellCheck={false}
                  value={baseUrl}
                  placeholder={info.baseUrlPlaceholder}
                  onChange={(e) => setBaseUrl(e.target.value)}
                />
                <p className="mt-1 text-[12px] text-zinc-500 dark:text-zinc-400">{info.baseUrlHint}</p>
              </div>
            )}

            {provider === "bitbucket" && (
              <div>
                <label htmlFor="account-email" className="field-label">
                  Atlassian account email
                </label>
                <input
                  id="account-email"
                  className="field-input"
                  type="email"
                  spellCheck={false}
                  value={username}
                  placeholder="you@example.com"
                  onChange={(e) => setUsername(e.target.value)}
                />
                <p className="mt-1 text-[12px] text-zinc-500 dark:text-zinc-400">Bitbucket API tokens are used together with this address.</p>
              </div>
            )}

            {aws && (
              <div>
                <label htmlFor="account-regions" className="field-label">
                  Regions <span className="font-normal text-zinc-400">(optional)</span>
                </label>
                <input
                  id="account-regions"
                  className="field-input font-mono text-[13px]"
                  spellCheck={false}
                  value={regionsText}
                  placeholder="All enabled regions"
                  onChange={(e) => setRegionsText(e.target.value)}
                />
                <p className="mt-1 text-[12px] text-zinc-500 dark:text-zinc-400">
                  The regions to scan for instances and key pairs, separated by commas, such as eu-west-1, us-east-1. Leave empty for every region
                  enabled in your account.
                </p>
              </div>
            )}

            {aws && (
              <div>
                <label htmlFor="account-keyid" className="field-label">
                  Access key ID
                </label>
                <input
                  id="account-keyid"
                  ref={keyIdRef}
                  className="field-input font-mono text-[13px]"
                  autoComplete="off"
                  spellCheck={false}
                  value={accessKeyId}
                  placeholder={tokenRequired ? "AKIA…" : "Leave empty to keep the stored access key"}
                  aria-required={tokenRequired || undefined}
                  onChange={(e) => setAccessKeyId(e.target.value)}
                />
              </div>
            )}

            <div>
              <label htmlFor="account-token" className="field-label">
                {aws ? "Secret access key" : "API token"}
              </label>
              <input
                id="account-token"
                ref={tokenRef}
                className="field-input font-mono text-[13px]"
                type="password"
                autoComplete="off"
                spellCheck={false}
                value={token}
                placeholder={tokenRequired ? "" : aws ? "Leave both empty to keep the stored access key" : "Leave empty to keep the stored token"}
                aria-required={tokenRequired || undefined}
                onChange={(e) => setToken(e.target.value)}
              />
              {targetChanged && (
                <p className="mt-1 text-[12px] text-amber-700 dark:text-amber-400">
                  {changedWhat} changed, so enter the {aws ? "access key" : "token"} again. rossh only sends {aws ? "an access key" : "a token"} to
                  the address it was entered for; the stored one will be deleted.
                </p>
              )}
              {cloud ? (
                <>
                  <p className="mt-1 text-[12px] text-zinc-500 dark:text-zinc-400">Create it at {info.tokenHint}.</p>
                  <div className="mt-2">
                    <PermissionsTable only={info} />
                  </div>
                </>
              ) : (
                <TokenHelp provider={info} baseUrl={baseUrl} tokenType={tokenType} onTokenType={setTokenType} />
              )}
            </div>

            {cloud ? (
              <div>
                <label htmlFor="account-user" className="field-label">
                  Default SSH user <span className="font-normal text-zinc-400">(optional)</span>
                </label>
                <input
                  id="account-user"
                  className="field-input font-mono text-[13px]"
                  spellCheck={false}
                  value={defaultUser}
                  maxLength={32}
                  placeholder={info.defaultUser}
                  onChange={(e) => setDefaultUser(e.target.value)}
                />
                <p className="mt-1 text-[12px] text-zinc-500 dark:text-zinc-400">
                  The user rossh logs in as on this account's VMs (port 22, your default keys). Leave empty for{" "}
                  <span className="font-mono">{info.defaultUser}</span>. A VM that is also in your SSH config is used as configured there.
                </p>
              </div>
            ) : (
              <div>
                <label htmlFor="account-ssh" className="field-label">
                  SSH host <span className="font-normal text-zinc-400">(optional)</span>
                </label>
                <input
                  id="account-ssh"
                  className="field-input font-mono text-[13px]"
                  spellCheck={false}
                  value={sshHost}
                  placeholder={defaultSSH}
                  onChange={(e) => setSSHHost(e.target.value)}
                />
                <p className="mt-1 text-[12px] text-zinc-500 dark:text-zinc-400">
                  Where rossh logs in as <span className="font-mono">git</span> to check a new key, as host or host:port. Your SSH config for this
                  host applies.
                </p>
              </div>
            )}

            {error && <p className="selectable text-[12.5px] break-words text-rose-700 dark:text-rose-400">{error}</p>}
          </div>
        </ModalBody>
        <ModalFooter>
          <button type="button" className="btn-secondary" onClick={onClose} disabled={saving}>
            Cancel
          </button>
          <button type="submit" className="btn-primary min-w-28" disabled={saving || tokenMissing || emailMissing}>
            {saving && <LoaderCircle size={14} className="animate-spin" aria-hidden />}
            {editing ? "Save" : "Add account"}
          </button>
        </ModalFooter>
      </form>
    </Modal>
  );
}

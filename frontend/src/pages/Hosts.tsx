import { useState } from "react";
import { CircleExclamationPoint, Info, Plus, RefreshCw, Server, X } from "lucide-react";
import * as api from "../lib/api";
import type { ManualHost } from "../lib/api";
import { useData } from "../lib/data";
import { EmptyState } from "../components/EmptyState";
import { emptyHost, HostForm } from "../components/HostForm";
import { HostTable } from "../components/HostTable";
import { PageHeader } from "../components/Layout";

interface PageNotice {
  tone: "info" | "error";
  title: string;
  message?: string;
}

/**
 * Hosts lists every host, from ssh_config, added in rossh and discovered in
 * cloud accounts, and the Git hosting and cloud accounts, in the shared host
 * table, grouped. A row opens its details: manual hosts are edited and
 * deleted there, and an account's keys can be removed.
 */
export function Hosts() {
  const { hosts, accounts, probing, reload, loaded, demo, reloadConfig } = useData();
  const [adding, setAdding] = useState<ManualHost | null>(null);
  const [notice, setNotice] = useState<PageNotice | null>(null);
  const [reloading, setReloading] = useState(false);

  const onReload = async () => {
    setReloading(true);
    setNotice(null);
    try {
      await reloadConfig();
      if (demo) {
        setNotice({
          tone: "info",
          title: "Demo mode",
          message: "The sample hosts are built in, so there is no SSH config to reload.",
        });
      }
    } catch (err) {
      setNotice({ tone: "error", title: "Could not reload your SSH config", message: api.errorMessage(err) });
    } finally {
      setReloading(false);
    }
  };

  return (
    <>
      <PageHeader
        title="Hosts"
        subtitle="Servers from your SSH config or added here, cloud servers, and the accounts whose SSH keys rossh updates."
        actions={
          <>
            <button
              type="button"
              className="btn-secondary"
              onClick={() => void onReload()}
              disabled={probing || reloading}
              title="Read ~/.ssh/config again and check every host"
            >
              <RefreshCw size={14} className={probing || reloading ? "animate-spin" : ""} aria-hidden />
              Reload
            </button>
            <button type="button" className="btn-primary" onClick={() => setAdding(emptyHost())}>
              <Plus size={15} strokeWidth={2.25} aria-hidden />
              Add host
            </button>
          </>
        }
      />

      {notice && <Notice notice={notice} onClose={() => setNotice(null)} />}

      {hosts.length > 0 || accounts.length > 0 ? (
        <HostTable preset="management" />
      ) : (
        loaded && (
          <div className="card">
            <EmptyState
              icon={Server}
              title="No hosts yet"
              compact
              action={
                <button type="button" className="btn-secondary" onClick={() => setAdding(emptyHost())}>
                  <Plus size={15} aria-hidden />
                  Add host
                </button>
              }
            >
              Hosts you define in <span className="font-mono">~/.ssh/config</span> appear here automatically. You can also add servers that are
              not in your SSH config.
            </EmptyState>
          </div>
        )
      )}

      {adding && (
        <HostForm
          initial={adding}
          existingAliases={hosts.map((h) => h.alias)}
          onClose={() => setAdding(null)}
          onSaved={async () => {
            setAdding(null);
            await reload();
          }}
        />
      )}
    </>
  );
}

function Notice({ notice, onClose }: { notice: PageNotice; onClose: () => void }) {
  const error = notice.tone === "error";
  const Icon = error ? CircleExclamationPoint : Info;
  return (
    <div
      className={`mb-6 flex animate-fade-in items-start gap-3.5 rounded-xl border px-5 py-4 ${
        error
          ? "border-rose-300/70 bg-rose-50/80 dark:border-rose-400/25 dark:bg-rose-500/[0.07]"
          : "border-accent-300/60 bg-accent-50/70 dark:border-accent-400/25 dark:bg-accent-500/[0.07]"
      }`}
    >
      <Icon size={18} className={`mt-0.5 shrink-0 ${error ? "text-rose-600 dark:text-rose-400" : "text-accent-600 dark:text-accent-400"}`} aria-hidden />
      <div className="min-w-0 flex-1">
        <h3 className={`font-semibold ${error ? "text-rose-950 dark:text-rose-100" : "text-zinc-900 dark:text-zinc-100"}`}>{notice.title}</h3>
        {notice.message && (
          <p className={`selectable mt-0.5 text-[13px] break-words ${error ? "text-rose-900/80 dark:text-rose-200/75" : "text-zinc-600 dark:text-zinc-400"}`}>
            {notice.message}
          </p>
        )}
      </div>
      <button type="button" className="btn-icon" onClick={onClose} aria-label="Dismiss">
        <X size={15} />
      </button>
    </div>
  );
}

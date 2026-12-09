import { useState } from "react";
import { CircleCheck, Clock, FolderLock, RotateCw, ShieldAlert, ShieldCheck, Wrench, X } from "lucide-react";
import * as api from "../lib/api";
import type { Finding, LocalKey } from "../lib/api";
import { useData } from "../lib/data";
import { baseName, plural, tildePath } from "../lib/format";
import { keyAgeView, severityView, worstSeverity } from "../lib/status";
import type { StateView } from "../lib/status";
import { ConfirmDialog } from "./ConfirmDialog";
import { Banner } from "./JobDetail";
import { StatusBadge } from "./StatusBadge";

/** HealthBadge summarises a key's findings in one badge; nothing when there are none. */
export function HealthBadge({ findings }: { findings: Finding[] }) {
  if (findings.length === 0) return null;
  const worst = severityView(worstSeverity(findings.map((f) => f.severity)));
  const view: StateView = { label: plural(findings.length, "issue"), tone: worst.tone, icon: "shield" };
  return <StatusBadge view={view} title={findings.map((f) => `• ${f.message}`).join("\n")} />;
}

function SeverityPill({ severity }: { severity: string }) {
  const v = severityView(severity);
  return <StatusBadge view={{ label: v.label, tone: v.tone, icon: v.tone === "muted" ? "dot" : "alert" }} />;
}

function actionLabel(f: Finding): string {
  if (f.check === "no_passphrase") return "Rotate with a passphrase";
  if (f.check === "old") return "Rotate";
  return "Rotate to Ed25519";
}

/**
 * HealthSection lists every key health finding with its explanation and
 * action: rotating the key, or fixing file permissions after a confirmation
 * (macOS and Linux only).
 */
export function HealthSection({ keys, onRotate }: { keys: LocalKey[]; onRotate: (privatePath: string) => void }) {
  const { health, reloadHealth, demo } = useData();
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<{ ok: boolean; text: string } | null>(null);

  const findings = health.findings;
  const permFindings = findings.filter((f) => f.action === "fix_permissions");
  const canFix = health.canFixPermissions && permFindings.length > 0;

  const fix = async () => {
    setBusy(true);
    try {
      const changed = await api.fixPermissions();
      setResult({
        ok: true,
        text:
          changed.length > 0
            ? `Permissions fixed for ${changed.map((p) => tildePath(p)).join(", ")}.${demo ? " (Demo mode: nothing was changed on disk.)" : ""}`
            : "The permissions were already correct.",
      });
    } catch (err) {
      setResult({ ok: false, text: api.errorMessage(err) });
    } finally {
      setBusy(false);
      setConfirming(false);
      await reloadHealth();
    }
  };

  const keyOf = (p: string) => keys.find((k) => k.privatePath === p);

  return (
    <div className="space-y-3">
      {result && (
        <Banner
          tone={result.ok ? "ok" : "error"}
          icon={result.ok ? <CircleCheck size={18} aria-hidden /> : <ShieldAlert size={18} aria-hidden />}
          title={result.ok ? "Permissions updated" : "Could not fix permissions"}
          onClose={() => setResult(null)}
        >
          {result.text}
        </Banner>
      )}

      {findings.length === 0 ? (
        <div className="card flex items-center gap-3 px-5 py-4 text-[13px] text-zinc-600 dark:text-zinc-400">
          <ShieldCheck size={18} className="shrink-0 text-emerald-600 dark:text-emerald-400" aria-hidden />
          No problems found with your keys. Ages are checked against your reminder of {plural(health.reminderDays, "day")}.
        </div>
      ) : (
        <div className="card divide-y divide-zinc-100 overflow-hidden dark:divide-zinc-800/70">
          {findings.map((f, i) => {
            const k = keyOf(f.keyPath);
            const rotatable = !!k && k.type !== "unsupported" && !k.hardware;
            return (
              <div key={`${f.keyPath}:${f.check}:${i}`} className="flex items-start gap-4 px-5 py-3.5">
                <div className="w-20 shrink-0 pt-0.5">
                  <SeverityPill severity={f.severity} />
                </div>
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-1.5 font-mono text-[13px] font-semibold text-zinc-900 dark:text-zinc-100">
                    {f.keyPath ? (
                      baseName(f.keyPath)
                    ) : (
                      <>
                        <FolderLock size={13} className="text-zinc-400" aria-hidden /> ~/.ssh
                      </>
                    )}
                  </div>
                  <p className="mt-0.5 text-[13px] text-zinc-600 dark:text-zinc-400">{f.message}</p>
                </div>
                <div className="shrink-0">
                  {f.action === "rotate" && rotatable && (
                    <button type="button" className="btn-secondary" onClick={() => onRotate(f.keyPath)}>
                      <RotateCw size={14} aria-hidden />
                      {actionLabel(f)}
                    </button>
                  )}
                  {f.action === "fix_permissions" && canFix && (
                    <button type="button" className="btn-secondary" onClick={() => setConfirming(true)} disabled={busy}>
                      <Wrench size={14} aria-hidden />
                      Fix permissions
                    </button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}

      {confirming && (
        <ConfirmDialog
          title="Fix file permissions?"
          confirmLabel="Fix permissions"
          tone="warn"
          busy={busy}
          onConfirm={() => void fix()}
          onCancel={() => setConfirming(false)}
        >
          <p>rossh will change these modes so only you can use them:</p>
          <ul className="list-disc space-y-1 pl-5 font-mono text-[12.5px]">
            {permFindings.map((f) => (
              <li key={f.keyPath || "dir"}>
                {f.keyPath ? tildePath(f.keyPath) : "~/.ssh"}: {f.mode.toString(8).padStart(4, "0")} → {f.keyPath ? "0600" : "0700"}
              </li>
            ))}
          </ul>
          <p>Only your own files are changed. Nothing else in ~/.ssh is touched.</p>
        </ConfirmDialog>
      )}
    </div>
  );
}

/**
 * ReminderBanners shows one banner per key older than the reminder setting.
 * A dismissed reminder stays hidden until rossh is started again.
 */
export function ReminderBanners({ keys, now, onRotate }: { keys: LocalKey[]; now: Date; onRotate: (privatePath: string) => void }) {
  const { settings, dismissedReminders, dismissReminder } = useData();
  const due = keys.filter(
    (k) => !k.hardware && k.type !== "unsupported" && !dismissedReminders.includes(k.privatePath) && keyAgeView(k.modTime, now, settings.reminderDays).stale,
  );
  if (due.length === 0) return null;
  return (
    <>
      {due.map((k) => {
        const age = keyAgeView(k.modTime, now, settings.reminderDays);
        return (
          <div
            key={k.privatePath}
            className="flex animate-fade-in items-center gap-3.5 rounded-xl border border-amber-300/70 bg-amber-50/80 px-5 py-3.5 dark:border-amber-400/25 dark:bg-amber-500/[0.07]"
          >
            <Clock size={18} className="shrink-0 text-amber-600 dark:text-amber-400" aria-hidden />
            <p className="min-w-0 flex-1 text-[13.5px] text-amber-950 dark:text-amber-100">
              <span className="font-mono font-semibold">{baseName(k.privatePath)}</span> is {age.label} old. It is time to rotate it.
            </p>
            <button type="button" className="btn-primary" onClick={() => onRotate(k.privatePath)}>
              <RotateCw size={14} aria-hidden />
              Rotate
            </button>
            <button type="button" className="btn-icon" onClick={() => dismissReminder(k.privatePath)} aria-label="Dismiss until next launch" title="Dismiss until next launch">
              <X size={15} />
            </button>
          </div>
        );
      })}
    </>
  );
}

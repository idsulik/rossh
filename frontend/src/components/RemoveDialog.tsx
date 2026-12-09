import { useCallback, useState } from "react";
import { CircleExclamationPoint, Info, LoaderCircle, RotateCw, ShieldX, TriangleExclamationPoint } from "lucide-react";
import * as api from "../lib/api";
import type { AuditKey, LocalKey } from "../lib/api";
import { classView, REMOVAL_REASONS, skipHint } from "../lib/audit";
import { baseName, keyTypeLabel, plural, shortFingerprint, tildePath } from "../lib/format";
import { MAX_REASON_NOTE } from "../lib/wizard";
import { Checkbox } from "./HostPicker";
import { CopyButton } from "./KeyCard";
import { Modal, ModalBody, ModalFooter } from "./Modal";
import { StatusBadge } from "./StatusBadge";

/**
 * RemoveDialog confirms removing a key from hosts: it lists the hosts (all
 * preselected for "Revoke everywhere"), predicts guard skips, warns when the
 * key is one of the user's local keys, and takes an optional reason. On
 * confirm it starts the removal and reports the new job's ID.
 */
export function RemoveDialog({
  auditKey: k,
  initialSelected,
  everywhere,
  localKey,
  onRotateInstead,
  onStarted,
  onClose,
}: {
  auditKey: AuditKey;
  initialSelected: string[];
  /** Started as "Revoke everywhere" rather than from a selection. */
  everywhere: boolean;
  /** The local key with this fingerprint, if it is one of the user's. */
  localKey?: LocalKey;
  onRotateInstead: (keyPath: string) => void;
  onStarted: (jobId: string) => void;
  onClose: () => void;
}) {
  const [selected, setSelected] = useState<string[]>(initialSelected);
  const [reason, setReason] = useState("");
  const [reasonNote, setReasonNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const close = useCallback(() => {
    if (!busy) onClose();
  }, [busy, onClose]);

  const sel = new Set(selected);
  const toggle = (id: string) => setSelected((s) => (s.includes(id) ? s.filter((x) => x !== id) : [...s, id]));
  const likelySkipped = k.hosts.filter((h) => sel.has(h.hostId) && skipHint(h) !== "").length;
  const comment = k.comments[0] ?? "";

  const start = async () => {
    if (selected.length === 0) return;
    setBusy(true);
    setError("");
    try {
      const id = await api.startRemoval({
        fingerprint: k.fingerprint,
        // Keep the audit's host order.
        hostIds: k.hosts.filter((h) => sel.has(h.hostId)).map((h) => h.hostId),
        reason,
        reasonNote: reasonNote.trim(),
      });
      onStarted(id);
    } catch (err) {
      setError(api.errorMessage(err));
      setBusy(false);
    }
  };

  return (
    <Modal onClose={close} labelledBy="remove-title" width="max-w-2xl">
      <ModalBody>
        <div className="flex items-start gap-4">
          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-rose-50 text-rose-600 ring-1 ring-rose-200 dark:bg-rose-500/10 dark:text-rose-400 dark:ring-rose-400/20">
            <ShieldX size={19} aria-hidden />
          </div>
          <div className="min-w-0 flex-1">
            <h2 id="remove-title" className="text-[15px] font-semibold text-zinc-900 dark:text-zinc-50">
              {everywhere ? "Revoke this key everywhere?" : `Remove this key from ${plural(selected.length, "host")}?`}
            </h2>
            <div className="mt-1 flex flex-wrap items-center gap-x-2 gap-y-1 text-[12.5px] text-zinc-500 dark:text-zinc-400">
              <StatusBadge view={classView(k)} />
              <span>
                {keyTypeLabel(k.type)}
                {k.bits > 0 && k.type !== "ed25519" ? ` ${k.bits}` : ""}
              </span>
              <span className="inline-flex items-center gap-0.5 font-mono" title={k.fingerprint}>
                {shortFingerprint(k.fingerprint)}
                <CopyButton text={k.fingerprint} label="Copy fingerprint" />
              </span>
              {comment && <span className="truncate font-mono">{comment}</span>}
            </div>
          </div>
        </div>

        <div className="mt-4 space-y-3 text-[13px] text-zinc-600 dark:text-zinc-400">
          {k.class === "yours" && localKey && (
            <div className="flex items-start gap-3 rounded-lg border border-amber-300/70 bg-amber-50/80 px-4 py-3 dark:border-amber-400/25 dark:bg-amber-500/[0.07]">
              <TriangleExclamationPoint size={16} className="mt-0.5 shrink-0 text-amber-600 dark:text-amber-400" aria-hidden />
              <div className="min-w-0 flex-1 text-amber-900/90 dark:text-amber-200/80">
                <p className="font-medium text-amber-950 dark:text-amber-100">
                  This is your key <span className="font-mono">{baseName(localKey.privatePath)}</span>.
                </p>
                <p className="mt-0.5">
                  On each host, another key of yours must already work, or rossh skips that host so you are not locked out. To replace this key
                  everywhere, rotate it instead.
                </p>
              </div>
              <button type="button" className="btn-secondary shrink-0" onClick={() => onRotateInstead(localKey.privatePath)} disabled={busy}>
                <RotateCw size={14} aria-hidden />
                Rotate instead
              </button>
            </div>
          )}
          {k.class === "yours_elsewhere" && (
            <div className="flex items-start gap-3 rounded-lg border border-zinc-200 bg-zinc-50 px-4 py-3 dark:border-zinc-800 dark:bg-zinc-900/60">
              <Info size={16} className="mt-0.5 shrink-0 text-zinc-500 dark:text-zinc-400" aria-hidden />
              <p>
                This key was <span className="font-mono">{tildePath(k.formerPath)}</span> until a rotation replaced it. It is no longer on this
                computer, so it is safe to remove unless another machine or service still uses it.
              </p>
            </div>
          )}

          <p>
            {everywhere
              ? "Every host whose authorized_keys holds this key is selected."
              : "rossh removes every line with this key from the selected hosts."}{" "}
            Each host is backed up first, and the removal is kept only if a fresh sign-in with a key you hold still works.
          </p>

          <ul className="max-h-64 divide-y divide-zinc-100 overflow-y-auto rounded-lg ring-1 ring-zinc-200/80 dark:divide-zinc-800 dark:ring-zinc-800">
            {k.hosts.map((h) => {
              const checked = sel.has(h.hostId);
              const hint = skipHint(h);
              return (
                <li key={h.hostId}>
                  <label
                    className={`flex cursor-pointer items-start gap-3 px-3 py-2.5 transition-colors hover:bg-zinc-50/70 dark:hover:bg-zinc-800/30 ${
                      checked ? "bg-accent-50/40 dark:bg-accent-500/[0.04]" : ""
                    }`}
                  >
                    <input type="checkbox" className="sr-only" checked={checked} disabled={busy} onChange={() => toggle(h.hostId)} />
                    <span className="mt-0.5">
                      <Checkbox checked={checked} disabled={busy} />
                    </span>
                    <span className="min-w-0 flex-1">
                      <span className="flex items-baseline gap-2">
                        <span className="truncate font-medium text-zinc-900 dark:text-zinc-100">{h.alias}</span>
                        <span className="truncate font-mono text-[11.5px] text-zinc-500 dark:text-zinc-400">{h.endpoint}</span>
                        {h.lines > 1 && <span className="shrink-0 text-[11.5px] text-zinc-500 dark:text-zinc-400">{h.lines} lines</span>}
                      </span>
                      {h.options.length > 0 && (
                        <span className="mt-1 flex flex-wrap gap-1">
                          {h.options.map((o) => (
                            <span key={o} className="chip max-w-full truncate" title={o}>
                              {o}
                            </span>
                          ))}
                        </span>
                      )}
                      {hint && (
                        <span className="mt-0.5 block text-[12px] text-amber-700 dark:text-amber-400" title={h.unsupported || undefined}>
                          {hint}
                        </span>
                      )}
                    </span>
                  </label>
                </li>
              );
            })}
          </ul>
          {likelySkipped > 0 && (
            <p className="text-[12.5px] text-zinc-500 dark:text-zinc-400">
              {plural(likelySkipped, "selected host")} will probably be skipped. Skipped hosts are not modified and keep the key.
            </p>
          )}

          <div className="grid grid-cols-[minmax(0,2fr)_minmax(0,3fr)] gap-3 pt-1">
            <div>
              <label htmlFor="removal-reason" className="field-label">
                Reason <span className="font-normal text-zinc-400 dark:text-zinc-500">(optional)</span>
              </label>
              <select id="removal-reason" className="field-input" value={reason} onChange={(e) => setReason(e.target.value)} disabled={busy}>
                <option value="">No reason given</option>
                {REMOVAL_REASONS.map((r) => (
                  <option key={r} value={r}>
                    {r}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="removal-reason-note" className="field-label">
                Note
              </label>
              <input
                id="removal-reason-note"
                className="field-input"
                value={reasonNote}
                maxLength={MAX_REASON_NOTE}
                onChange={(e) => setReasonNote(e.target.value.slice(0, MAX_REASON_NOTE))}
                placeholder="For example, the ticket number"
                disabled={busy}
              />
            </div>
          </div>
          <p className="text-[12px] text-zinc-400 dark:text-zinc-500">The reason is recorded in History on this computer only.</p>

          {error && (
            <div className="flex items-start gap-2 rounded-lg border border-rose-300/70 bg-rose-50/80 px-3 py-2.5 text-rose-900/90 dark:border-rose-400/25 dark:bg-rose-500/[0.07] dark:text-rose-200/80">
              <CircleExclamationPoint size={15} className="mt-0.5 shrink-0 text-rose-600 dark:text-rose-400" aria-hidden />
              <span className="selectable min-w-0 break-words">{error}</span>
            </div>
          )}
        </div>
      </ModalBody>
      <ModalFooter>
        <button type="button" className="btn-secondary" onClick={close} disabled={busy} autoFocus>
          Cancel
        </button>
        <button type="button" className="btn-danger" onClick={() => void start()} disabled={busy || selected.length === 0}>
          {busy && <LoaderCircle size={14} className="animate-spin" aria-hidden />}
          Remove from {plural(selected.length, "host")}
        </button>
      </ModalFooter>
    </Modal>
  );
}

import { useCallback } from "react";
import type { ReactNode } from "react";
import { CircleExclamationPoint, LoaderCircle, TriangleExclamationPoint } from "lucide-react";
import { Modal, ModalBody, ModalFooter } from "./Modal";

/**
 * ConfirmDialog asks the user to confirm an action. The "danger" tone is for
 * actions that change servers or files in a way that is hard to undo.
 */
export function ConfirmDialog({
  title,
  children,
  confirmLabel,
  cancelLabel = "Cancel",
  tone = "default",
  busy = false,
  onConfirm,
  onCancel,
}: {
  title: string;
  children: ReactNode;
  confirmLabel: string;
  cancelLabel?: string;
  tone?: "default" | "warn" | "danger";
  busy?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  const cancel = useCallback(() => {
    if (!busy) onCancel();
  }, [busy, onCancel]);
  const Icon = tone === "default" ? CircleExclamationPoint : TriangleExclamationPoint;
  const iconTone =
    tone === "danger"
      ? "bg-rose-50 text-rose-600 ring-rose-200 dark:bg-rose-500/10 dark:text-rose-400 dark:ring-rose-400/20"
      : tone === "warn"
        ? "bg-amber-50 text-amber-600 ring-amber-200 dark:bg-amber-500/10 dark:text-amber-400 dark:ring-amber-400/20"
        : "bg-accent-50 text-accent-600 ring-accent-100 dark:bg-accent-500/10 dark:text-accent-400 dark:ring-accent-400/20";

  return (
    <Modal onClose={cancel} labelledBy="confirm-title" width="max-w-lg">
      <ModalBody>
        <div className="flex items-start gap-4">
          <div className={`flex h-10 w-10 shrink-0 items-center justify-center rounded-xl ring-1 ${iconTone}`}>
            <Icon size={19} aria-hidden />
          </div>
          <div className="min-w-0 flex-1">
            <h2 id="confirm-title" className="text-[15px] font-semibold text-zinc-900 dark:text-zinc-50">
              {title}
            </h2>
            <div className="mt-1 space-y-3 text-[13px] text-zinc-600 dark:text-zinc-400">{children}</div>
          </div>
        </div>
      </ModalBody>
      <ModalFooter>
        <button type="button" className="btn-secondary" onClick={cancel} disabled={busy} autoFocus>
          {cancelLabel}
        </button>
        <button type="button" className={tone === "danger" ? "btn-danger" : "btn-primary"} onClick={onConfirm} disabled={busy}>
          {busy && <LoaderCircle size={14} className="animate-spin" aria-hidden />}
          {confirmLabel}
        </button>
      </ModalFooter>
    </Modal>
  );
}

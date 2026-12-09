import { useEffect } from "react";
import type { ReactNode } from "react";

/**
 * Modal renders a centred dialog over a dimmed backdrop. Escape calls
 * onClose; clicking the backdrop does not, so typed input is never lost.
 * The dialog never grows past the window: taller content scrolls inside it
 * and the footer stays pinned to the bottom.
 */
export function Modal({
  children,
  onClose,
  labelledBy,
  width = "max-w-md",
}: {
  children: ReactNode;
  onClose: () => void;
  labelledBy: string;
  width?: string;
}) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-6">
      <div className="absolute inset-0 animate-fade-in bg-zinc-950/30 backdrop-blur-[2px] dark:bg-black/50" aria-hidden />
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby={labelledBy}
        className={`relative max-h-full w-full ${width} animate-pop-in overflow-y-auto overscroll-contain rounded-2xl border border-zinc-200 bg-white shadow-2xl shadow-zinc-950/10 dark:border-zinc-700/70 dark:bg-zinc-900 dark:shadow-black/40`}
      >
        {children}
      </div>
    </div>
  );
}

export function ModalBody({ children }: { children: ReactNode }) {
  return <div className="px-6 pt-6 pb-5">{children}</div>;
}

export function ModalFooter({ children }: { children: ReactNode }) {
  return (
    <div className="sticky bottom-0 flex items-center justify-end gap-2 border-t border-zinc-100 bg-zinc-50 px-6 py-3.5 dark:border-zinc-800 dark:bg-zinc-900">
      {children}
    </div>
  );
}

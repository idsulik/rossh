import { useEffect, useRef } from "react";
import type { ReactNode } from "react";
import { createPortal } from "react-dom";
import { X } from "lucide-react";
import { useDrawerSlot } from "./Layout";

/**
 * Drawer is the panel right of the page that shows one row of a table (a
 * host or an account), portalled into the layout's drawer slot so the page
 * stays usable. Escape closes it; ArrowUp and ArrowDown move to the previous
 * and next row of the table (onMove). itemKey identifies the row shown:
 * when it changes, focus stays in the drawer.
 */
export function Drawer({
  label,
  title,
  subtitle,
  itemKey,
  onClose,
  onMove,
  children,
}: {
  label: string;
  title: ReactNode;
  subtitle?: ReactNode;
  itemKey: string;
  onClose: () => void;
  onMove: (delta: number) => void;
  children: ReactNode;
}) {
  const slot = useDrawerSlot();
  const panel = useRef<HTMLElement>(null);

  // Move focus into the drawer when it opens.
  useEffect(() => {
    panel.current?.focus();
  }, []);

  // Moving to another row re-renders the body; keep focus in the drawer if
  // the focused element went away with it.
  useEffect(() => {
    if (document.activeElement === document.body) panel.current?.focus();
  }, [itemKey]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.defaultPrevented || e.altKey || e.metaKey || e.ctrlKey) return;
      // A dialog over the page handles its own keys.
      if (document.querySelector('[aria-modal="true"]')) return;
      const t = e.target instanceof HTMLElement ? e.target : null;
      if (t?.closest("input, textarea, select, [contenteditable='true']")) return;
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
      } else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        e.preventDefault();
        onMove(e.key === "ArrowDown" ? 1 : -1);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose, onMove]);

  if (!slot) return null;

  return createPortal(
    <aside
      ref={panel}
      role="dialog"
      aria-label={label}
      tabIndex={-1}
      className="flex h-full w-[420px] max-w-[90vw] animate-fade-in flex-col border-l border-zinc-200 bg-white shadow-2xl shadow-zinc-900/15 outline-none dark:border-zinc-800 dark:bg-zinc-900 dark:shadow-black/50"
    >
      <header className="flex items-start gap-3 border-b border-zinc-200/80 px-5 pt-5 pb-4 dark:border-zinc-800">
        <div className="min-w-0 flex-1">
          <h2 className="truncate text-[16px] font-semibold text-zinc-900 dark:text-zinc-50">{title}</h2>
          {subtitle && <p className="selectable truncate font-mono text-[12.5px] text-zinc-500 dark:text-zinc-400">{subtitle}</p>}
        </div>
        <button type="button" className="btn-icon shrink-0" onClick={onClose} aria-label="Close details">
          <X size={16} />
        </button>
      </header>
      <div className="min-h-0 flex-1 overflow-y-auto">{children}</div>
      <footer className="border-t border-zinc-200/80 px-5 py-2 text-[11.5px] text-zinc-400 dark:border-zinc-800 dark:text-zinc-500">
        <kbd className="font-sans">↑</kbd> <kbd className="font-sans">↓</kbd> previous / next row · <kbd className="font-sans">Esc</kbd> close
      </footer>
    </aside>,
    slot,
  );
}

/** DrawerSection is a titled block of a drawer's body. */
export function DrawerSection({ title, aside, children }: { title: string; aside?: ReactNode; children: ReactNode }) {
  return (
    <section>
      <div className="mb-2 flex min-h-7 items-center justify-between gap-3">
        <h3 className="text-[12px] font-semibold tracking-wide text-zinc-500 uppercase dark:text-zinc-400">{title}</h3>
        {aside}
      </div>
      {children}
    </section>
  );
}

/** DrawerRow is one label and value of a drawer's detail list. */
export function DrawerRow({ label, mono = false, children }: { label: string; mono?: boolean; children: ReactNode }) {
  return (
    <>
      <dt className="text-zinc-400 dark:text-zinc-500">{label}</dt>
      <dd className={`selectable min-w-0 break-words text-zinc-700 dark:text-zinc-300 ${mono ? "font-mono" : ""}`}>{children}</dd>
    </>
  );
}

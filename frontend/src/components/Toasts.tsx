// Toasts are short, self-dismissing messages in the corner of the window,
// for the outcome of quick actions such as opening a terminal.

import { createContext, useCallback, useContext, useMemo, useRef, useState } from "react";
import type { ReactNode } from "react";
import { CircleCheck, CircleExclamationPoint, Info, X } from "lucide-react";

type Tone = "ok" | "info" | "error";

interface Toast {
  id: number;
  tone: Tone;
  title: string;
  body?: string;
}

const ToastContext = createContext<((t: Omit<Toast, "id">) => void) | null>(null);

const TONES: Record<Tone, { box: string; icon: ReactNode }> = {
  ok: {
    box: "border-emerald-300/70 dark:border-emerald-400/25",
    icon: <CircleCheck size={17} className="text-emerald-600 dark:text-emerald-400" aria-hidden />,
  },
  info: {
    box: "border-accent-300/70 dark:border-accent-400/25",
    icon: <Info size={17} className="text-accent-600 dark:text-accent-400" aria-hidden />,
  },
  error: {
    box: "border-rose-300/70 dark:border-rose-400/25",
    icon: <CircleExclamationPoint size={17} className="text-rose-600 dark:text-rose-400" aria-hidden />,
  },
};

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const next = useRef(1);

  const dismiss = useCallback((id: number) => setToasts((ts) => ts.filter((t) => t.id !== id)), []);
  const show = useCallback(
    (t: Omit<Toast, "id">) => {
      const id = next.current++;
      setToasts((ts) => [...ts.slice(-2), { ...t, id }]);
      setTimeout(() => dismiss(id), t.tone === "error" ? 9000 : 5000);
    },
    [dismiss],
  );
  const value = useMemo(() => show, [show]);

  return (
    <ToastContext.Provider value={value}>
      {children}
      <div className="pointer-events-none fixed right-5 bottom-5 z-50 flex w-96 flex-col gap-2" aria-live="polite">
        {toasts.map((t) => (
          <div
            key={t.id}
            role={t.tone === "error" ? "alert" : "status"}
            className={`pointer-events-auto flex animate-pop-in items-start gap-3 rounded-xl border bg-white px-4 py-3 shadow-lg shadow-zinc-900/10 dark:bg-zinc-900 dark:shadow-black/40 ${TONES[t.tone].box}`}
          >
            <span className="mt-0.5 shrink-0">{TONES[t.tone].icon}</span>
            <div className="min-w-0 flex-1">
              <div className="text-[13.5px] font-medium text-zinc-900 dark:text-zinc-100">{t.title}</div>
              {t.body && <div className="selectable mt-0.5 text-[12.5px] break-words text-zinc-600 dark:text-zinc-400">{t.body}</div>}
            </div>
            <button type="button" className="btn-icon -mt-0.5 -mr-1.5 h-6 w-6" onClick={() => dismiss(t.id)} aria-label="Dismiss">
              <X size={14} />
            </button>
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
}

/** useToast returns a function that shows a toast. */
export function useToast(): (t: Omit<Toast, "id">) => void {
  const ctx = useContext(ToastContext);
  if (!ctx) throw new Error("useToast must be used inside ToastProvider");
  return ctx;
}

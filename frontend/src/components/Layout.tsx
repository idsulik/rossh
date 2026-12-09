import { createContext, useContext, useState } from "react";
import type { ReactNode } from "react";
import { Sidebar } from "./Sidebar";

const DrawerSlotContext = createContext<HTMLElement | null>(null);

/**
 * useDrawerSlot returns the element a side drawer portals into: an overlay
 * pinned to the right edge, so opening it never shifts the page layout.
 */
export function useDrawerSlot(): HTMLElement | null {
  return useContext(DrawerSlotContext);
}

export function Layout({ children }: { children: ReactNode }) {
  const [slot, setSlot] = useState<HTMLElement | null>(null);
  return (
    <div className="relative flex h-full overflow-hidden">
      <Sidebar />
      <DrawerSlotContext.Provider value={slot}>
        <main className="min-w-0 flex-1 overflow-y-auto">
          <div className="mx-auto max-w-6xl px-8 pt-7 pb-12">{children}</div>
        </main>
      </DrawerSlotContext.Provider>
      <div ref={setSlot} className="absolute inset-y-0 right-0 z-30 flex" />
    </div>
  );
}

/** PageHeader is the title row at the top of every screen. */
export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: ReactNode; actions?: ReactNode }) {
  return (
    <header className="mb-6 flex items-end justify-between gap-6">
      <div className="min-w-0">
        <h1 className="text-[22px] font-semibold tracking-tight text-zinc-900 dark:text-zinc-50">{title}</h1>
        {subtitle && <p className="mt-0.5 text-[13.5px] text-zinc-500 dark:text-zinc-400">{subtitle}</p>}
      </div>
      {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
    </header>
  );
}

/** SectionTitle introduces a block of content within a screen. */
export function SectionTitle({ children, aside }: { children: ReactNode; aside?: ReactNode }) {
  return (
    <div className="mb-3 flex items-center justify-between gap-4">
      <h2 className="text-[13px] font-semibold tracking-wide text-zinc-500 uppercase dark:text-zinc-400">{children}</h2>
      {aside}
    </div>
  );
}

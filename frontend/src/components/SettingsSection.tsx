import type { ReactNode } from "react";
import type { LucideIcon } from "lucide-react";

/** SettingsSection is one topic card on the Settings page. */
export function SettingsSection({
  icon: Icon,
  title,
  description,
  aside,
  children,
}: {
  icon: LucideIcon;
  title: string;
  description: ReactNode;
  /** Shown at the right of the heading, such as an "Add" button. */
  aside?: ReactNode;
  children: ReactNode;
}) {
  return (
    <section className="card p-5">
      <div className="flex items-start gap-3">
        <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-accent-50 text-accent-600 ring-1 ring-accent-100 dark:bg-accent-500/10 dark:text-accent-400 dark:ring-accent-400/20">
          <Icon size={16} aria-hidden />
        </div>
        <div className="min-w-0 flex-1">
          <h2 className="font-semibold text-zinc-900 dark:text-zinc-100">{title}</h2>
          <p className="mt-0.5 text-[12.5px] text-zinc-500 dark:text-zinc-400">{description}</p>
        </div>
        {aside && <div className="shrink-0">{aside}</div>}
      </div>
      <div className="mt-4">{children}</div>
    </section>
  );
}

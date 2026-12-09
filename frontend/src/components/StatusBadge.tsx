import {
  Ban,
  Check,
  CircleSlash,
  CircleDot,
  CircleMinus,
  Clock,
  Globe,
  KeyRound,
  LoaderCircle,
  Pause,
  Route,
  ShieldAlert,
  ShieldQuestion,
  TriangleExclamationPoint,
  Undo2,
  X,
} from "lucide-react";
import type { StateView, StatusIcon, Tone } from "../lib/status";

const TONES: Record<Tone, string> = {
  ok: "bg-emerald-50 text-emerald-700 ring-emerald-600/15 dark:bg-emerald-500/10 dark:text-emerald-300 dark:ring-emerald-400/20",
  warn: "bg-amber-50 text-amber-800 ring-amber-600/20 dark:bg-amber-500/10 dark:text-amber-300 dark:ring-amber-400/20",
  error: "bg-rose-50 text-rose-700 ring-rose-600/15 dark:bg-rose-500/10 dark:text-rose-300 dark:ring-rose-400/20",
  muted: "bg-zinc-100 text-zinc-600 ring-zinc-500/15 dark:bg-zinc-800 dark:text-zinc-400 dark:ring-zinc-400/15",
  progress: "bg-accent-50 text-accent-700 ring-accent-600/15 dark:bg-accent-500/10 dark:text-accent-300 dark:ring-accent-400/20",
};

const ICONS: Record<StatusIcon, typeof Check> = {
  check: Check,
  alert: TriangleExclamationPoint,
  x: X,
  minus: CircleMinus,
  spinner: LoaderCircle,
  undo: Undo2,
  pause: Pause,
  dot: CircleDot,
  clock: Clock,
  ban: Ban,
  globe: Globe,
  route: Route,
  key: KeyRound,
  shield: ShieldAlert,
  shieldQuestion: ShieldQuestion,
  skip: CircleSlash,
};

export function toneText(tone: Tone): string {
  return {
    ok: "text-emerald-600 dark:text-emerald-400",
    warn: "text-amber-600 dark:text-amber-400",
    error: "text-rose-600 dark:text-rose-400",
    muted: "text-zinc-500 dark:text-zinc-400",
    progress: "text-accent-600 dark:text-accent-400",
  }[tone];
}

export function StatusBadge({ view, title }: { view: StateView; title?: string }) {
  const Icon = ICONS[view.icon];
  return (
    <span
      title={title}
      className={`inline-flex h-6 items-center gap-1 rounded-full px-2 text-[12px] font-medium whitespace-nowrap ring-1 ring-inset ${TONES[view.tone]}`}
    >
      <Icon size={12} strokeWidth={2.5} className={view.icon === "spinner" ? "animate-spin" : ""} aria-hidden />
      {view.label}
    </span>
  );
}

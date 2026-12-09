import { StickyNote } from "lucide-react";
import type { HostResult } from "../lib/api";
import { errorDetail, isConnectionFailure, probeView } from "../lib/status";
import { StatusBadge } from "./StatusBadge";

/**
 * ProbeStatus shows a host's probe badge with a one-line detail under it.
 * For a failed connection the detail is a short form of the error (the full
 * text is in the tooltip), and the host's note, if any, follows as a hint
 * such as "Requires VPN".
 */
export function ProbeStatus({
  result,
  probing,
  note = "",
  align = "start",
  lines = 1,
  tooltips = true,
}: {
  result?: HostResult;
  probing: boolean;
  note?: string;
  align?: "start" | "end";
  /** Lines shown for an unsupported reason. */
  lines?: 1 | 2 | 3;
  /** Show the full text as a native tooltip. Off in the host table, whose drawer shows it. */
  tooltips?: boolean;
}) {
  const view = probeView(result, probing);
  const failed = isConnectionFailure(result);
  const full = tooltips ? result?.unsupported || result?.error || "" : "";
  const detail = failed ? errorDetail(result!.error, result!.errorKind) : result?.unsupported || "";
  const clamp = failed ? "truncate" : { 1: "truncate", 2: "line-clamp-2", 3: "line-clamp-3" }[lines];
  const items = align === "end" ? "items-end text-right" : "items-start";

  return (
    <div className={`flex min-w-0 flex-col gap-1 ${items}`}>
      <StatusBadge view={view} title={full || undefined} />
      {detail && (
        <div className={`selectable max-w-full font-mono text-[11.5px] leading-snug text-zinc-500 dark:text-zinc-400 ${clamp}`} title={full || undefined}>
          {failed ? detail : <span className="font-sans text-[12px]">{detail}</span>}
        </div>
      )}
      {failed && note && <NoteHint note={note} hint tooltip={tooltips} />}
    </div>
  );
}

/**
 * NoteHint shows a host note as a subtle icon plus text. With hint, it is
 * tinted to read as advice next to a connection error.
 */
export function NoteHint({
  note,
  hint = false,
  tooltip = true,
  className = "",
}: {
  note: string;
  hint?: boolean;
  tooltip?: boolean;
  className?: string;
}) {
  const tone = hint ? "text-amber-700 dark:text-amber-400/90" : "text-zinc-500 dark:text-zinc-400";
  return (
    <div className={`flex max-w-full items-center gap-1 text-[12px] ${tone} ${className}`} title={tooltip ? note : undefined}>
      <StickyNote size={11} className="shrink-0" aria-hidden />
      <span className="truncate">{note}</span>
    </div>
  );
}

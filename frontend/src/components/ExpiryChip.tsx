import { Clock } from "lucide-react";
import { expiryLabel } from "../lib/grant";

/** ExpiryChip shows "expires YYYY-MM-DD" or "expired" for a key line with expiry-time. */
export function ExpiryChip({ expires, expired, label }: { expires: string; expired: boolean; label?: string }) {
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11.5px] font-medium ring-1 ${
        expired
          ? "bg-rose-50 text-rose-700 ring-rose-200 dark:bg-rose-500/10 dark:text-rose-300 dark:ring-rose-400/25"
          : "bg-amber-50 text-amber-800 ring-amber-200 dark:bg-amber-500/10 dark:text-amber-300 dark:ring-amber-400/25"
      }`}
      title={expired ? "This key no longer works here; remove the expired line to tidy up." : "The key stops working on this date (server time)."}
    >
      <Clock size={11} aria-hidden />
      {label ?? (expired ? "expired" : expiryLabel({ date: expires, expired }))}
    </span>
  );
}

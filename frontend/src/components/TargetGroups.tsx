import type { ReactNode } from "react";
import { Settings } from "lucide-react";
import { holderLabel } from "../lib/accounts";
import { ProviderMark } from "./AccountKeyPanel";

// TargetGroups.tsx holds the pieces every list of hosts and accounts shares,
// so they look the same everywhere (Overview, Hosts, the rotation and grant
// wizards, a job's progress): one list with a header row per group
// (Servers, Cloud servers, Accounts; see lib/groups.ts), and the same
// account name rendering.

const GROUP_ROW = "bg-zinc-50/50 dark:bg-zinc-900/60";

/** GroupHeading is a group's label and how many rows it has. */
function GroupHeading({ label, count }: { label: string; count: number }) {
  return (
    <span className="flex items-center gap-2 text-[11.5px] font-semibold tracking-wide text-zinc-500 uppercase dark:text-zinc-400">
      {label}
      <span className="font-medium text-zinc-400 tabular-nums dark:text-zinc-500">{count}</span>
    </span>
  );
}

/** GroupHeaderRow introduces a group of rows in a table, spanning all its columns. */
export function GroupHeaderRow({ label, count, cols, aside }: { label: string; count: number; cols: number; aside?: ReactNode }) {
  return (
    <tr className={GROUP_ROW}>
      <th colSpan={cols} scope="colgroup" className="px-5 py-1.5 text-left font-normal">
        <div className="flex min-h-6 items-center justify-between gap-3">
          <GroupHeading label={label} count={count} />
          {aside}
        </div>
      </th>
    </tr>
  );
}

/** GroupHeaderItem is GroupHeaderRow for a list (the wizards' pickers). */
export function GroupHeaderItem({ label, count, aside }: { label: string; count: number; aside?: ReactNode }) {
  return (
    <li className={`flex min-h-9 items-center justify-between gap-3 px-5 py-1.5 ${GROUP_ROW}`}>
      <GroupHeading label={label} count={count} />
      {aside}
    </li>
  );
}

/** ManageAccountsButton opens the account settings from the Accounts group header. */
export function ManageAccountsButton({ onClick }: { onClick: () => void }) {
  return (
    <button type="button" className="btn-ghost h-6 px-1.5 text-[12px] font-normal tracking-normal normal-case" onClick={onClick}>
      <Settings size={12} aria-hidden />
      Manage accounts
    </button>
  );
}

/** AccountName is an account's provider mark and name, such as "GitHub · work". */
export function AccountName({ provider, name }: { provider: string; name: string }) {
  return (
    <span className="flex min-w-0 items-center gap-2">
      <ProviderMark provider={provider} size="sm" />
      <span className="min-w-0 truncate font-medium text-zinc-900 dark:text-zinc-100">{holderLabel({ name, provider })}</span>
    </span>
  );
}

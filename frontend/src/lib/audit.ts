// audit.ts holds the rules of the Audit screen and the removal dialog:
// classification labels, fingerprint parsing, filtering and the hints that
// predict when the engine's lockout guards will skip a host. No React here.

import type { AuditHost, AuditKey } from "./api";
import type { StateView } from "./status";

/** Reasons offered for a removal. Like rotation reasons, they are recorded in the job only. */
export const REMOVAL_REASONS = [
  "Team member left",
  "Key may be compromised",
  "Lost or replaced device",
  "Key no longer used",
  "Security policy",
  "Other",
] as const;

export type AuditFilter = "all" | "unknown";
export type AuditSort = "most" | "fewest";

/** classView is the badge for a key's classification. */
export function classView(k: AuditKey): StateView {
  switch (k.class) {
    case "yours":
      return { label: "Yours", tone: "ok", icon: "key" };
    case "yours_elsewhere":
      return { label: "Yours, not on this machine", tone: "progress", icon: "key" };
    default:
      return { label: "Unknown", tone: "warn", icon: "shieldQuestion" };
  }
}

const FP = /SHA256:[A-Za-z0-9+/]{43}/;
const BARE = /^[A-Za-z0-9+/]{43}=?$/;

/**
 * normalizeFingerprint finds a SHA256 fingerprint in pasted text, such as
 * "SHA256:…", the output of `ssh-keygen -lf` or the bare base64 hash. It
 * returns "SHA256:<hash>" or "" when there is none.
 */
export function normalizeFingerprint(input: string): string {
  const t = input.trim();
  const m = FP.exec(t);
  if (m) return m[0];
  if (BARE.test(t)) return `SHA256:${t.replace(/=$/, "")}`;
  return "";
}

/** filterAndSort applies the Audit filter, search text and host-count order. */
export function filterAndSort(keys: AuditKey[], filter: AuditFilter, sort: AuditSort, query: string): AuditKey[] {
  const q = query.trim().toLowerCase();
  const out = keys.filter((k) => {
    if (filter === "unknown" && k.class !== "unknown") return false;
    if (!q) return true;
    return (
      k.fingerprint.toLowerCase().includes(q) ||
      k.comments.some((c) => c.toLowerCase().includes(q)) ||
      k.hosts.some((h) => h.alias.toLowerCase().includes(q))
    );
  });
  out.sort((a, b) => (sort === "most" ? b.hosts.length - a.hosts.length : a.hosts.length - b.hosts.length));
  return out;
}

/**
 * skipHint predicts, from the latest probe, whether the engine's lockout
 * guards will skip a host when this key is removed, and why. It returns ""
 * when nothing suggests a skip. The engine decides on a fresh connection, so
 * this is a hint, never a promise.
 */
export function skipHint(h: AuditHost): string {
  if (h.authedWith) return "rossh signs in to this host with this key, so the host will be skipped.";
  if (h.otherKeys === 0) return "It is the only key in this file, so the host will be skipped.";
  if (h.unsupported) return "rossh can't confirm which key it signs in with here, so the host will likely be skipped.";
  if (h.otherLocal === 0) return "None of your local keys is in this file, so the host may be skipped.";
  return "";
}

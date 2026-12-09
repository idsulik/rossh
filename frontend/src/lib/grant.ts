// grant.ts holds the rules of the "Grant access" wizard and the expiry
// labels of the Audit screen: input checks that mirror the backend's (the
// backend checks again), expiry parsing and labels. No React here.

import type { GrantKey, HostJob, Job } from "./api";
import { plural, shortFingerprint } from "./format";

/** Longest comment of a granted line (rotation.MaxGrantCommentLength). */
export const MAX_GRANT_COMMENT = 200;
/** Longest grant label (rotation.MaxReasonNoteLength). */
export const MAX_GRANT_LABEL = 200;
/** GitHub's rule for logins (gitprov.ValidGitHubLogin). */
const GITHUB_LOGIN = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/;
const FROM_PATTERN = /^!?[A-Za-z0-9.:*?/_%-]+$/;

export type KeySource = "paste" | "file" | "github";

/** githubLoginIssue explains why a GitHub login is not valid, or returns "". */
export function githubLoginIssue(login: string): string {
  const t = login.trim();
  if (t === "") return "Enter a GitHub login.";
  if (!GITHUB_LOGIN.test(t)) return "A GitHub login has letters, digits and single hyphens, at most 39 characters, and does not start with a hyphen.";
  return "";
}

/** fromIssue checks a from= pattern list as the backend does, or returns "". */
export function fromIssue(from: string): string {
  if (from === "") return "Enter at least one host or address pattern.";
  if (/["'\\]/.test(from)) return "Quotes and backslashes are not allowed.";
  if (/\s/.test(from)) return "Spaces and line breaks are not allowed; separate patterns with commas.";
  if (from.length > 1024) return "The list is too long.";
  for (const p of from.split(",")) {
    if (p === "") return "Remove the empty pattern (an extra comma).";
    if (!FROM_PATTERN.test(p)) return `"${p}" is not a host or address pattern.`;
  }
  return "";
}

/** localDate renders a date as YYYY-MM-DD in local time. */
export function localDate(d: Date): string {
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
}

/** tomorrow is the earliest expiry date a grant accepts. */
export function tomorrow(now: Date): string {
  const d = new Date(now.getFullYear(), now.getMonth(), now.getDate() + 1);
  return localDate(d);
}

/** expiryIssue checks an expiry date (YYYY-MM-DD, after today), or returns "". */
export function expiryIssue(date: string, now: Date): string {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) return "Pick a date.";
  if (date < tomorrow(now)) return "The date must be in the future.";
  return "";
}

/** commentIssue checks a comment for a granted line, or returns "". */
export function commentIssue(comment: string): string {
  if (/[\u0000-\u001f\u007f]/.test(comment)) return "Use a single line of text.";
  if ([...comment].length > MAX_GRANT_COMMENT) return `At most ${MAX_GRANT_COMMENT} characters.`;
  return "";
}

/** keyLabel names a parsed key for display: "ed25519", "rsa 4096". */
export function keyBitsLabel(k: { type: string; bits: number }): string {
  return k.bits > 0 && k.type !== "ed25519" && !k.type.endsWith("ed25519") ? `${k.type} ${k.bits}` : k.type;
}

/** isPrivateKeyError reports whether a parse failed because the text was a private key. */
export function isPrivateKeyError(message: string): boolean {
  return /private key/i.test(message);
}

/** grantable lists the keys that may be granted. */
export function grantable(keys: GrantKey[]): GrantKey[] {
  return keys.filter((k) => !k.problem);
}

export interface Expiry {
  /** YYYY-MM-DD */
  date: string;
  expired: boolean;
}

/**
 * expiryOf reads the expiry-time option of an authorized_keys options field
 * (YYYYMMDD[HHMM[SS]][Z]), or returns null when there is none. It is judged
 * in this computer's time zone; the server's may differ by a few hours.
 */
export function expiryOf(options: string, now: Date): Expiry | null {
  const m = /(?:^|,)expiry-time="?(\d{8})(\d{4})?(\d{2})?(Z)?"?/i.exec(options);
  if (!m) return null;
  const v = m[1];
  const y = Number(v.slice(0, 4));
  const mo = Number(v.slice(4, 6));
  const d = Number(v.slice(6, 8));
  const hh = m[2] ? Number(m[2].slice(0, 2)) : 0;
  const mm = m[2] ? Number(m[2].slice(2, 4)) : 0;
  const ss = m[3] ? Number(m[3]) : 0;
  const at = m[4] ? new Date(Date.UTC(y, mo - 1, d, hh, mm, ss)) : new Date(y, mo - 1, d, hh, mm, ss);
  if (Number.isNaN(at.getTime())) return null;
  return { date: `${v.slice(0, 4)}-${v.slice(4, 6)}-${v.slice(6, 8)}`, expired: at.getTime() <= now.getTime() };
}

/** expiryLabel is "expires YYYY-MM-DD" or "expired". */
export function expiryLabel(e: { date: string; expired: boolean }): string {
  return e.expired ? `expired ${e.date}` : `expires ${e.date}`;
}

/** grantWho names who a grant job is for: its label, else the first key's comment, else its fingerprint. */
export function grantWho(job: Job): string {
  const g = job.grant;
  if (!g) return "keys";
  if (g.label) return g.label;
  const k = g.keys?.[0];
  if (!k) return "keys";
  return k.comment || shortFingerprint(k.fingerprint);
}

/** grantAdded reports whether rossh added (or may have added) lines to a host of a grant. */
export function grantAdded(h: HostJob): boolean {
  return (h.grantLines ?? []).length > 0 && (h.state === "done" || h.state === "partial" || h.state === "granting");
}

/** grantKeysSummary is "1 key" or "2 keys (casey@laptop, …)". */
export function grantKeysSummary(job: Job): string {
  const ks = job.grant?.keys ?? [];
  return plural(ks.length, "key");
}

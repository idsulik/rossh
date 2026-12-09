// status.ts maps backend states to what the UI shows. It has no
// dependencies on React or the bindings so it stays easy to reason about.

export type Tone = "ok" | "warn" | "error" | "muted" | "progress";

/** Icon names understood by StatusBadge. */
export type StatusIcon =
  | "check"
  | "alert"
  | "x"
  | "minus"
  | "spinner"
  | "undo"
  | "pause"
  | "dot"
  | "clock"
  | "ban"
  | "globe"
  | "route"
  | "key"
  | "shield"
  | "shieldQuestion"
  | "skip";

export interface StateView {
  label: string;
  tone: Tone;
  icon: StatusIcon;
}

const HOST_STATES: Record<string, StateView> = {
  pending: { label: "Pending", tone: "progress", icon: "spinner" },
  backed_up: { label: "Backed up", tone: "progress", icon: "spinner" },
  new_added: { label: "New key added", tone: "progress", icon: "spinner" },
  verified: { label: "Verified", tone: "progress", icon: "spinner" },
  done: { label: "Done", tone: "ok", icon: "check" },
  partial: { label: "Partial", tone: "warn", icon: "alert" },
  failed: { label: "Failed", tone: "error", icon: "x" },
  unsupported: { label: "Unsupported", tone: "muted", icon: "minus" },
  rolled_back: { label: "Rolled back", tone: "muted", icon: "undo" },
  // Remove jobs.
  removing: { label: "Removing", tone: "progress", icon: "spinner" },
  // A lockout guard refused, or the key was not in the file. The reason is
  // the host's error, shown next to the badge.
  skipped: { label: "Skipped", tone: "muted", icon: "skip" },
  // Grant jobs.
  granting: { label: "Granting", tone: "progress", icon: "spinner" },
  already_present: { label: "Already present", tone: "ok", icon: "check" },
  present_different: { label: "Already present (different options)", tone: "warn", icon: "alert" },
};

/** States after which a host can still be moving forward in a job. */
const INTERRUPTIBLE = new Set(["new_added", "verified", "removing", "granting"]);

/**
 * hostStateView describes a host's state within a job. A host that stopped
 * in a non-terminal state with an error was interrupted: in a rotation, the
 * new key is (or may be) on the server, but the old one has not been
 * removed yet; in a removal, the removal is not confirmed yet.
 */
export function hostStateView(state: string, error = ""): StateView {
  if (INTERRUPTIBLE.has(state) && error.trim() !== "") {
    return { label: "Interrupted", tone: "warn", icon: "pause" };
  }
  return HOST_STATES[state] ?? { label: state ? humanize(state) : "Unknown", tone: "muted", icon: "dot" };
}

const JOB_STATES: Record<string, StateView> = {
  running: { label: "Running", tone: "progress", icon: "spinner" },
  awaiting_finalize: { label: "Ready to finish", tone: "progress", icon: "dot" },
  finalized: { label: "Finished", tone: "ok", icon: "check" },
  reverted: { label: "Reverted", tone: "muted", icon: "undo" },
  // Remove and grant jobs: every host has run once. There is nothing to finish.
  completed: { label: "Completed", tone: "ok", icon: "check" },
};

/** jobStateView describes a job state on its own; jobs.ts refines it with the job's hosts. */
export function jobStateView(state: string): StateView {
  return JOB_STATES[state] ?? { label: state ? humanize(state) : "Unknown", tone: "muted", icon: "dot" };
}

function humanize(s: string): string {
  const t = s.replace(/_/g, " ");
  return t.charAt(0).toUpperCase() + t.slice(1);
}

const DAY_MS = 24 * 60 * 60 * 1000;
export const STALE_AFTER_DAYS = 365;

/**
 * keyAgeView describes how old a key file is. A key older than staleAfter
 * days (the reminder setting, 365 by default) is stale. An unparseable or
 * zero time gives "Unknown" and is not stale.
 */
export function keyAgeView(modTime: string, now: Date, staleAfter = STALE_AFTER_DAYS): { label: string; stale: boolean } {
  const t = Date.parse(modTime);
  if (Number.isNaN(t) || new Date(t).getUTCFullYear() <= 1) {
    return { label: "Unknown", stale: false };
  }
  const days = Math.max(0, Math.floor((now.getTime() - t) / DAY_MS));
  return { label: ageLabel(days), stale: days > staleAfter };
}

/** severityView describes a key health finding's severity. */
export function severityView(severity: string): { label: string; tone: Tone; rank: number } {
  switch (severity) {
    case "high":
      return { label: "High", tone: "error", rank: 0 };
    case "medium":
      return { label: "Medium", tone: "warn", rank: 1 };
    default:
      return { label: "Low", tone: "muted", rank: 2 };
  }
}

/** worstSeverity returns the most severe of the given severities, or "". */
export function worstSeverity(severities: string[]): string {
  let best = "";
  for (const s of severities) {
    if (best === "" || severityView(s).rank < severityView(best).rank) best = s;
  }
  return best;
}

/** reminderLabel describes a reminder threshold in days ("1 year", "90 days"). */
export function reminderLabel(days: number): string {
  if (days % 365 === 0) return plural(days / 365, "year");
  return plural(days, "day");
}

function ageLabel(days: number): string {
  if (days < 1) return "Today";
  if (days < 60) return plural(days, "day");
  const months = Math.floor(days / 30.44);
  if (months < 24) return plural(months, "month");
  return plural(Math.floor(days / 365.25), "year");
}

function plural(n: number, unit: string): string {
  return `${n} ${unit}${n === 1 ? "" : "s"}`;
}

export interface ProbeLike {
  reachable: boolean;
  unsupported: string;
  error: string;
  /** probe.ErrorKind*: why the connection failed, or "". */
  errorKind?: string;
}

/** Badges for the connection error kinds reported by the probe. */
const ERROR_KINDS: Record<string, StateView> = {
  timeout: { label: "Timeout", tone: "warn", icon: "clock" },
  refused: { label: "Refused", tone: "error", icon: "ban" },
  dns: { label: "DNS", tone: "warn", icon: "globe" },
  no_route: { label: "No route", tone: "warn", icon: "route" },
  auth_failed: { label: "Auth failed", tone: "error", icon: "key" },
  hostkey_mismatch: { label: "Host key changed", tone: "error", icon: "shield" },
  hostkey_rejected: { label: "Host key not trusted", tone: "warn", icon: "shieldQuestion" },
  passphrase_cancelled: { label: "Passphrase cancelled", tone: "muted", icon: "key" },
  error: { label: "Error", tone: "error", icon: "x" },
};

/** errorKindView gives the badge for an error kind; unknown kinds read "Error". */
export function errorKindView(kind: string): StateView {
  return ERROR_KINDS[kind] ?? ERROR_KINDS.error;
}

/**
 * probeView describes a host's probe result on the Overview and Hosts
 * screens. result is undefined while the host has not been checked yet.
 */
export function probeView(result: ProbeLike | undefined, probing: boolean): StateView {
  if (!result) {
    return probing
      ? { label: "Checking", tone: "progress", icon: "spinner" }
      : { label: "Not checked", tone: "muted", icon: "dot" };
  }
  if (result.unsupported) return { label: "Unsupported", tone: "muted", icon: "minus" };
  const kind = result.errorKind ?? "";
  if (!result.reachable) return kind ? errorKindView(kind) : { label: "Unreachable", tone: "error", icon: "x" };
  if (result.error) {
    // Logged in, then failed while reading authorized_keys.
    return kind && kind !== "error" ? errorKindView(kind) : { label: "Read failed", tone: "warn", icon: "alert" };
  }
  return { label: "Ready", tone: "ok", icon: "check" };
}

/** Whether a probe result is a failed connection (not an unsupported host). */
export function isConnectionFailure(result: ProbeLike | undefined): boolean {
  return !!result && !result.unsupported && !!result.error;
}

// Pieces of Go error chains that repeat what the target or the badge
// already says.
const NOISE = [
  /^ssh$/,
  /^handshake failed$/,
  /^dial tcp(?: \S+)?$/,
  /^connect$/,
  /^lookup \S+(?: on \S+)?$/,
  /^read tcp \S+->\S+$/,
  // Already said by the badge.
  /^host key mismatch$/,
  /^host key not trusted by user$/,
];
const TARGET = /^(?:ssh |connect to )?(\S+:\d+)(?: through jump host)?$/;

/**
 * errorDetail turns a connection error into one short line, such as
 * "203.0.113.7:22 · no response within 20s": the target first, then the
 * cause, without the layers of prefixes Go error chains carry. The full
 * text belongs in a tooltip.
 */
export function errorDetail(error: string, kind = ""): string {
  const lines = error.trim().split("\n").map((l) => l.trim()).filter(Boolean);
  // A joined error lists the failed login first and the reasons keys were
  // skipped after it; a cancelled passphrase is one of the latter.
  const first = (kind === "passphrase_cancelled" && lines.find((l) => /passphrase/i.test(l))) || lines[0] || "";
  if (!first) return "";
  let target = "";
  const rest: string[] = [];
  for (const raw of first.split(": ")) {
    const seg = raw.replace(/^ssh: /, "").trim();
    if (!seg) continue;
    const m = TARGET.exec(seg);
    if (m) {
      if (!target) target = m[1];
      continue;
    }
    if (NOISE.some((re) => re.test(seg))) continue;
    rest.push(seg);
  }
  // The watchdog's "no response within 20s" is followed by its cause,
  // "i/o timeout", which adds nothing.
  if (rest.length > 1 && rest[rest.length - 1] === "i/o timeout" && rest.some((r) => r.startsWith("no response within"))) {
    rest.pop();
  }
  // Advice after a semicolon ("; the host may have been reinstalled…")
  // belongs in the tooltip.
  let cause = rest.join(": ").split("; ")[0];
  if (cause === "i/o timeout") cause = "connection timed out";
  if (/unable to authenticate|no supported methods remain/.test(cause)) cause = "none of the offered keys was accepted";
  if (!cause) return target || first;
  return target ? `${target} · ${cause}` : cause;
}

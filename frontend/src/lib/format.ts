// Small display helpers shared by the screens.

import type { HostConfig, LocalKey } from "./api";

const HOME = /^(\/Users\/[^/]+|\/home\/[^/]+|\/root|[A-Za-z]:\\Users\\[^\\]+)(?=[/\\]|$)/;

/** tildePath replaces the home directory prefix of a path with "~". */
export function tildePath(p: string): string {
  return p.replace(HOME, "~");
}

/** baseName returns the last element of a slash or backslash separated path. */
export function baseName(p: string): string {
  const parts = p.split(/[/\\]/);
  return parts[parts.length - 1] || p;
}

/** shortFingerprint shortens "SHA256:abc...xyz" for compact display. */
export function shortFingerprint(fp: string): string {
  const [algo, hash] = fp.includes(":") ? fp.split(/:(.*)/s, 2) : ["", fp];
  if (!hash || hash.length <= 16) return fp;
  return `${algo ? algo + ":" : ""}${hash.slice(0, 8)}…${hash.slice(-6)}`;
}

const TYPE_LABELS: Record<string, string> = {
  ed25519: "Ed25519",
  rsa: "RSA",
  ecdsa: "ECDSA",
  "sk-ed25519": "Ed25519-SK",
  "sk-ecdsa": "ECDSA-SK",
  "ssh-dss": "DSA",
  unsupported: "Unsupported",
};

export function keyTypeLabel(type: string): string {
  return TYPE_LABELS[type] ?? type.toUpperCase();
}

/** keyName gives the file name of the local key with this fingerprint. */
export function keyName(fp: string, keys: LocalKey[]): string {
  const k = keys.find((k) => k.fingerprint === fp);
  return k ? baseName(k.privatePath) : shortFingerprint(fp);
}

/** loginLabel formats a host as user@hostname[:port]. */
export function loginLabel(c: HostConfig): string {
  const host = c.HostName || c.Alias;
  const user = c.User ? `${c.User}@` : "";
  const port = c.Port && c.Port !== 22 ? `:${c.Port}` : "";
  return `${user}${host}${port}`;
}

export function formatDate(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

export function formatTime(d: Date): string {
  return d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
}

export function plural(n: number, one: string, many = one + "s"): string {
  return `${n} ${n === 1 ? one : many}`;
}

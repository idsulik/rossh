// groups.ts holds how hosts and accounts are grouped wherever they are
// listed together: the Hosts screen, the rotation wizard and a job's
// progress. It has no React or binding dependencies.

import { plural } from "./format";

/** The groups targets are listed in, in this order. */
export type TargetGroup = "servers" | "cloud" | "accounts";

export const TARGET_GROUPS: TargetGroup[] = ["servers", "cloud", "accounts"];

export const GROUP_LABELS: Record<TargetGroup, string> = {
  servers: "Servers",
  cloud: "Cloud servers",
  accounts: "Accounts",
};

/** IDs of hosts discovered from cloud accounts start with this (inventory.CloudIDPrefix). */
export const CLOUD_HOST_PREFIX = "cloud:";

/**
 * hostGroup says whether a host is a regular server (from ~/.ssh/config or
 * added in rossh) or a cloud server (discovered from a cloud account). A
 * cloud VM that is also in the SSH config is a regular server: it is listed
 * once, under its config alias, with an "also in" tag.
 */
export function hostGroup(id: string): "servers" | "cloud" {
  return id.startsWith(CLOUD_HOST_PREFIX) ? "cloud" : "servers";
}

/** targetsLabel counts hosts and accounts together: "3 hosts", "1 account" or "3 hosts, 1 account". */
export function targetsLabel(hosts: number, accounts: number): string {
  if (accounts === 0) return plural(hosts, "host");
  if (hosts === 0) return plural(accounts, "account");
  return `${plural(hosts, "host")}, ${plural(accounts, "account")}`;
}

/** targetsNoun names what a count of targets counts: "hosts", "accounts" or "hosts and accounts". */
export function targetsNoun(hosts: number, accounts: number): string {
  if (accounts === 0) return "hosts";
  if (hosts === 0) return "accounts";
  return "hosts and accounts";
}

/** A non-empty group of hosts, in the order of TARGET_GROUPS. */
export interface HostGroupOf<T> {
  group: "servers" | "cloud";
  items: T[];
}

/**
 * groupHosts splits hosts (of any shape) into servers and cloud servers,
 * keeping their order within each group, and leaves out empty groups.
 * Accounts, when a list has them, follow as the last group.
 */
export function groupHosts<T>(items: T[], idOf: (item: T) => string): HostGroupOf<T>[] {
  const out: HostGroupOf<T>[] = [
    { group: "servers", items: items.filter((x) => hostGroup(idOf(x)) === "servers") },
    { group: "cloud", items: items.filter((x) => hostGroup(idOf(x)) === "cloud") },
  ];
  return out.filter((g) => g.items.length > 0);
}

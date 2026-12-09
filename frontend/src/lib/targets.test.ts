import { describe, expect, it } from "vitest";
import type { AccountJob, Job } from "./api";
import { groupHosts, hostGroup, targetsLabel } from "./groups";
import { canRetryAccount, canRollbackAccount, nonTargetAccounts, notDoneAccounts, outcomeCounts } from "./jobs";
import { accountOptions, canAdvance, initialWizardState, wizardReducer } from "./wizard";
import type { WizardAccountInput, WizardState } from "./wizard";

const key = { privatePath: "/home/u/.ssh/id_rsa", type: "rsa", fingerprint: "SHA256:old", hardware: false };
const host = { id: "web1", alias: "web1", endpoint: "web1:22", duplicateOf: "" };
const plans: WizardAccountInput[] = [
  { id: "gh", name: "work", label: "GitHub · work", provider: "github", kind: "git", holds: true, selectable: true, reason: "" },
  { id: "gl", name: "GitLab", label: "GitLab", provider: "gitlab", kind: "git", holds: false, selectable: false, reason: "" },
  { id: "aws", name: "prod", label: "AWS · prod", provider: "aws", kind: "cloud", holds: false, selectable: false, reason: "Its keys could not be listed: boom" },
];

function atHosts(hostId?: string): WizardState {
  return initialWizardState({ keys: [key], hosts: [host], results: {}, keyPath: key.privatePath, hostId });
}

describe("wizard account targets", () => {
  it("preselects the accounts that hold the key and blocks the others with a reason", () => {
    const s = wizardReducer(atHosts(), { type: "accounts", keyPath: key.privatePath, accounts: plans, error: "" });
    expect(s.selectedAccounts).toEqual(["gh"]);
    const opts = accountOptions(s);
    expect(opts.find((o) => o.id === "gl")?.blockedReason).toBe("Does not have this key");
    expect(opts.find((o) => o.id === "aws")?.blockedReason).toContain("could not be listed");
    // Not selectable accounts cannot be toggled on.
    expect(wizardReducer(s, { type: "toggleAccount", accountId: "aws" }).selectedAccounts).toEqual(["gh"]);
  });

  it("allows a rotation with only accounts selected", () => {
    let s = wizardReducer(atHosts(), { type: "accounts", keyPath: key.privatePath, accounts: plans, error: "" });
    expect(s.selected).toEqual([]); // the host does not trust the key (no probe result)
    expect(canAdvance(s)).toBe(true);
    s = wizardReducer(s, { type: "toggleAccount", accountId: "gh" });
    expect(canAdvance(s)).toBe(false);
  });

  it("does not confirm the selection while the accounts are being listed", () => {
    const trusting = initialWizardState({
      keys: [key],
      hosts: [host],
      results: { web1: { reachable: true, trustedLocal: [key.fingerprint], unsupported: "", error: "" } },
      keyPath: key.privatePath,
    });
    expect(canAdvance(trusting)).toBe(true);
    const loading = wizardReducer(trusting, { type: "accountsLoading", keyPath: key.privatePath });
    expect(canAdvance(loading)).toBe(false);
    expect(wizardReducer(loading, { type: "next" }).step).toBe("hosts");
    // A failed listing unblocks Continue and keeps the error to show.
    const failed = wizardReducer(loading, { type: "accounts", keyPath: key.privatePath, accounts: [], error: "offline" });
    expect(canAdvance(failed)).toBe(true);
    expect(failed.accountsError).toBe("offline");
  });

  it("adds holders from a listing that arrives later, unless the user changed the account selection", () => {
    const trusting = initialWizardState({
      keys: [key],
      hosts: [host],
      results: { web1: { reachable: true, trustedLocal: [key.fingerprint], unsupported: "", error: "" } },
      keyPath: key.privatePath,
    });
    // First listing: no account holds the key yet; the user moves on.
    let s = wizardReducer(trusting, { type: "accounts", keyPath: key.privatePath, accounts: plans.slice(1), error: "" });
    s = wizardReducer(s, { type: "next" });
    expect(s.step).toBe("options");
    // The account list reloads and GitHub now holds the key: it is added.
    s = wizardReducer(s, { type: "accounts", keyPath: key.privatePath, accounts: plans, error: "" });
    expect(s.selectedAccounts).toEqual(["gh"]);

    // A selection changed by hand is kept as it is.
    let t = wizardReducer(trusting, { type: "accounts", keyPath: key.privatePath, accounts: plans.slice(1), error: "" });
    t = wizardReducer(t, { type: "selectNone" });
    t = wizardReducer(t, { type: "toggleHost", hostId: "web1" });
    t = wizardReducer(t, { type: "accounts", keyPath: key.privatePath, accounts: plans, error: "" });
    expect(t.selectedAccounts).toEqual([]);
  });

  it("ignores a listing for another key and does not preselect for one host", () => {
    const s = atHosts("web1");
    expect(wizardReducer(s, { type: "accounts", keyPath: "/other", accounts: plans, error: "" }).accounts).toBeNull();
    expect(wizardReducer(s, { type: "accounts", keyPath: key.privatePath, accounts: plans, error: "" }).selectedAccounts).toEqual([]);
  });
});

function account(state: string, extra: Partial<AccountJob> = {}): AccountJob {
  return {
    accountId: "gh",
    provider: "github" as AccountJob["provider"],
    kind: "git" as AccountJob["kind"],
    name: "work",
    state: state as AccountJob["state"],
    error: "",
    oldPublicKey: "",
    oldKeys: [],
    verified: false,
    keptNewKey: false,
    updatedAt: "",
    ...extra,
  };
}

function job(state: string, accounts: AccountJob[]): Job {
  return { id: "j", kind: "rotate", state, hosts: [], accounts, oldKey: { privatePath: key.privatePath } } as unknown as Job;
}

describe("job account targets", () => {
  it("offers Retry and Rollback like a host", () => {
    const failed = account("failed", { newTitle: "rossh" });
    expect(canRetryAccount(job("awaiting_finalize", [failed]), failed)).toBe(true);
    expect(canRollbackAccount(job("awaiting_finalize", [failed]), failed)).toBe(true);
    const done = account("done");
    expect(canRetryAccount(job("awaiting_finalize", [done]), done)).toBe(false);
    const untouched = account("pending", { error: "interrupted" });
    expect(canRollbackAccount(job("awaiting_finalize", [untouched]), untouched)).toBe(false);
    expect(canRetryAccount(job("finalized", [failed]), failed)).toBe(false);
  });

  it("counts accounts with the hosts", () => {
    const j = job("awaiting_finalize", [account("done"), account("failed", { accountId: "gl" })]);
    expect(outcomeCounts(j).done).toBe(1);
    expect(outcomeCounts(j).failed).toBe(1);
    expect(notDoneAccounts(j).map((a) => a.accountId)).toEqual(["gl"]);
  });

  it("keeps only accounts that were not targets for the post-rotation replacement", () => {
    const views = [{ account: { id: "gh" } }, { account: { id: "do" } }] as Parameters<typeof nonTargetAccounts>[1];
    expect(nonTargetAccounts(job("finalized", [account("done")]), views).map((v) => v.account.id)).toEqual(["do"]);
  });
});

describe("groups", () => {
  it("labels and groups targets", () => {
    expect(targetsLabel(3, 1)).toBe("3 hosts, 1 account");
    expect(targetsLabel(0, 2)).toBe("2 accounts");
    expect(targetsLabel(1, 0)).toBe("1 host");
    expect(hostGroup("cloud:acc:vm")).toBe("cloud");
    expect(hostGroup("web1")).toBe("servers");
    const ids = ["cloud:a:1", "web1", "cloud:a:2", "db"];
    expect(groupHosts(ids, (x) => x)).toEqual([
      { group: "servers", items: ["web1", "db"] },
      { group: "cloud", items: ["cloud:a:1", "cloud:a:2"] },
    ]);
    expect(groupHosts(["web1"], (x) => x).map((g) => g.group)).toEqual(["servers"]);
  });
});

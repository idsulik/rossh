// api.ts is the only module that talks to the generated Wails bindings.
// Every other module imports types and functions from here, so the rest of
// the UI never depends on the binding layout.

import { Clipboard, Events } from "@wailsio/runtime";
import { App } from "../../bindings/github.com/idsulik/rossh/app";
import * as Ev from "../../bindings/events";
import type {
  AccountCheck,
  AccountInput,
  AccountKeyList as RawAccountKeyList,
  AccountView,
  AuditReport as RawAuditReport,
  CloudStatus,
  ConfigLocation,
  HealthReport as RawHealthReport,
  Prompt,
  TerminalResult,
} from "../../bindings/github.com/idsulik/rossh/app";
import type {
  AuditHost as RawAuditHost,
  AuditKey as RawAuditKey,
  AuditUnread,
  KeyMatch,
} from "../../bindings/github.com/idsulik/rossh/internal/core";
import type { Option as TerminalOption } from "../../bindings/github.com/idsulik/rossh/internal/terminal";
import type { Account, KeyRemoval } from "../../bindings/github.com/idsulik/rossh/internal/accounts";
import { Provider } from "../../bindings/github.com/idsulik/rossh/internal/accounts";
import type { Key as GitKey, Removal, Replacement } from "../../bindings/github.com/idsulik/rossh/internal/gitprov";
import type { KeyChange as CloudKeyChange, Replacement as CloudReplacement } from "../../bindings/github.com/idsulik/rossh/internal/cloud";
import { RemovalOutcome, ReplaceState, TokenType } from "../../bindings/github.com/idsulik/rossh/internal/gitprov";
import { Location as TokenLocation } from "../../bindings/github.com/idsulik/rossh/internal/secrets";
import type { Finding } from "../../bindings/github.com/idsulik/rossh/internal/health";
import { Severity } from "../../bindings/github.com/idsulik/rossh/internal/health";
import type { Settings } from "../../bindings/github.com/idsulik/rossh/internal/settings";
import { PromptKind } from "../../bindings/github.com/idsulik/rossh/app";
import type { CloudRef, Host, ManualHost } from "../../bindings/github.com/idsulik/rossh/internal/inventory";
import { Source } from "../../bindings/github.com/idsulik/rossh/internal/inventory";
import type { LocalKey } from "../../bindings/github.com/idsulik/rossh/internal/keys";
import { KeyType } from "../../bindings/github.com/idsulik/rossh/internal/keys";
import type { HostResult, KeyEntry, Matrix } from "../../bindings/github.com/idsulik/rossh/internal/probe";
import type {
  AccountJob,
  AccountKeyRef,
  AccountPlan as RawAccountPlan,
  AccountPlanStep,
  FinalizeRecord,
  GrantedKey,
  GrantKey,
  GrantKeyInput,
  GrantPreview as RawGrantPreview,
  GrantPreviewHost as RawGrantPreviewHost,
  GrantRecord,
  GrantRequest,
  HostJob,
  Job,
  KeyRef,
  Preview as RawPreview,
  PreviewHost as RawPreviewHost,
  PreviewLine,
  PreviewLocal as RawPreviewLocal,
  RemoveRequest,
  StartRequest,
} from "../../bindings/github.com/idsulik/rossh/internal/rotation";
import { AccountKind, HostState, JobKind, JobState } from "../../bindings/github.com/idsulik/rossh/internal/rotation";
import type { Edit, HostConfig } from "../../bindings/github.com/idsulik/rossh/internal/sshconfig";

export type {
  Account,
  AccountCheck,
  AccountJob,
  AccountKeyRef,
  AccountPlanStep,
  AccountInput,
  AccountView,
  AuditUnread,
  CloudKeyChange,
  CloudRef,
  CloudReplacement,
  CloudStatus,
  ConfigLocation,
  Edit,
  FinalizeRecord,
  Finding,
  GitKey,
  GrantedKey,
  GrantKey,
  GrantKeyInput,
  GrantRecord,
  GrantRequest,
  Host,
  HostConfig,
  HostJob,
  HostResult,
  Job,
  KeyEntry,
  KeyMatch,
  KeyRef,
  KeyRemoval,
  LocalKey,
  ManualHost,
  Matrix,
  PreviewLine,
  Prompt,
  Removal,
  RemoveRequest,
  Replacement,
  Settings,
  StartRequest,
  TerminalOption,
  TerminalResult,
};
export { AccountKind, HostState, JobKind, JobState, KeyType, PromptKind, Provider, RemovalOutcome, ReplaceState, Severity, Source, TokenLocation, TokenType };

/** Event names emitted by the backend. */
export const EVENTS = {
  probeHost: Ev.ProbeHost,
  probeDone: Ev.ProbeDone,
  jobUpdate: Ev.JobUpdate,
  prompt: Ev.Prompt,
  promptDone: Ev.PromptDone,
} as const;

function list<T>(v: (T | null)[] | null | undefined): T[] {
  return (v ?? []).filter((x): x is T => x != null);
}

// ---- keys and hosts ----

export async function listKeys(): Promise<LocalKey[]> {
  return list(await App.ListKeys());
}

export async function listHosts(): Promise<Host[]> {
  return list(await App.ListHosts());
}

export async function listManualHosts(): Promise<ManualHost[]> {
  return list(await App.ListManualHosts());
}

export function saveManualHost(h: ManualHost): Promise<ManualHost> {
  return App.SaveManualHost(h);
}

export function deleteManualHost(id: string): Promise<void> {
  return App.DeleteManualHost(id);
}

/** Longest host note, in characters (inventory.MaxNoteLength). */
export const MAX_NOTE_LENGTH = 200;

function record<T>(v: { [_ in string]?: T } | null | undefined): Record<string, T> {
  const out: Record<string, T> = {};
  for (const [k, x] of Object.entries(v ?? {})) if (x != null) out[k] = x;
  return out;
}

export async function listHostNotes(): Promise<Record<string, string>> {
  return record(await App.ListHostNotes());
}

export function setHostNote(hostID: string, note: string): Promise<void> {
  return App.SetHostNote(hostID, note);
}

export async function configLocations(): Promise<Record<string, ConfigLocation>> {
  return record(await App.ConfigLocations());
}

export function openHostInEditor(hostID: string): Promise<void> {
  return App.OpenHostInEditor(hostID);
}

export function reloadConfig(): Promise<void> {
  return App.ReloadConfig();
}

// ---- probe ----

export function startProbe(): Promise<void> {
  return App.StartProbe();
}

export function isProbing(): Promise<boolean> {
  return App.IsProbing();
}

/**
 * probeHost checks one host again and returns its result plus those of its
 * other aliases (the same server). It is refused while a full probe runs.
 */
export async function probeHost(hostId: string): Promise<HostResult[]> {
  return list(await App.ProbeHost(hostId));
}

// ---- rotation ----

export function startRotation(req: StartRequest): Promise<string> {
  return App.StartRotation(req);
}

/** startRemoval starts removing a key from the given hosts and returns the job ID once the job is saved. */
export function startRemoval(req: RemoveRequest): Promise<string> {
  return App.StartRemoval(req);
}

/** PreviewHost is rotation.PreviewHost with its lines never null. */
export type PreviewHost = Omit<RawPreviewHost, "lines"> & { lines: PreviewLine[] };
/** PreviewLocal is rotation.PreviewLocal with its slices never null. */
export type PreviewLocal = Omit<RawPreviewLocal, "configEdits" | "manualHosts"> & { configEdits: Edit[]; manualHosts: string[] };
/** AccountPlan is rotation.AccountPlan with its slices never null. */
export type AccountPlan = Omit<RawAccountPlan, "oldKeys" | "uncheckedRegions" | "steps"> & {
  oldKeys: AccountKeyRef[];
  uncheckedRegions: string[];
  steps: AccountPlanStep[];
};
/** Preview is rotation.Preview with its slices never null. */
export type Preview = Omit<RawPreview, "hosts" | "accounts" | "local" | "warnings"> & {
  hosts: PreviewHost[];
  accounts: AccountPlan[];
  local: PreviewLocal;
  warnings: string[];
};

/** Account plan statuses (rotation.AccountHolds, AccountNotHeld, AccountUnknown). */
export const ACCOUNT_HOLDS = "holds";
export const ACCOUNT_NOT_HELD = "not_held";
export const ACCOUNT_UNKNOWN = "unknown";

function accountPlan(p: RawAccountPlan): AccountPlan {
  return { ...p, oldKeys: list(p.oldKeys), uncheckedRegions: list(p.uncheckedRegions), steps: list(p.steps) };
}

/**
 * rotationAccounts lists every configured account as a possible target of
 * rotating the key at keyPath, from fresh listings of the providers' keys
 * (read-only). Accounts whose listing holds the key are selectable; the
 * others carry the reason they are not.
 */
export async function rotationAccounts(keyPath: string): Promise<AccountPlan[]> {
  return list(await App.RotationAccounts(keyPath)).map(accountPlan);
}

/** NEW_KEY_PLACEHOLDER stands for the new public key in previewed lines (rotation.NewKeyPlaceholder). */
export const NEW_KEY_PLACEHOLDER = "<new public key>";

/**
 * previewRotation is a dry run of startRotation: the lines each host would
 * gain and lose, from the latest probe, and the local changes finishing
 * would make. Nothing is changed and no host is contacted.
 */
export async function previewRotation(req: StartRequest): Promise<Preview> {
  const p = await App.PreviewRotation(req);
  return {
    ...p,
    hosts: list(p.hosts).map((h) => ({ ...h, lines: list(h.lines) })),
    accounts: list(p.accounts).map(accountPlan),
    local: { ...p.local, configEdits: list(p.local.configEdits), manualHosts: list(p.local.manualHosts) },
    warnings: list(p.warnings),
  };
}

// ---- grant access ----

/**
 * parseGrantKeys reads the public keys in pasted text or a .pub file's
 * contents. Keys that may not be granted carry a problem. A private key is
 * refused; the backend never keeps or logs it.
 */
export async function parseGrantKeys(text: string): Promise<GrantKey[]> {
  return list(await App.ParseGrantKeys(text));
}

/**
 * fetchGitHubKeys fetches the public keys GitHub publishes for a login
 * (github.com/<login>.keys), without a token. Call it only when the user
 * asks for it.
 */
export async function fetchGitHubKeys(login: string): Promise<GrantKey[]> {
  return list(await App.FetchGitHubKeys(login));
}

/** GrantPreviewHost is rotation.GrantPreviewHost with its lines never null. */
export type GrantPreviewHost = Omit<RawGrantPreviewHost, "lines"> & { lines: PreviewLine[] };
/** GrantPreview is rotation.GrantPreview with its slices never null. */
export type GrantPreview = Omit<RawGrantPreview, "keys" | "hosts" | "warnings"> & {
  keys: GrantedKey[];
  hosts: GrantPreviewHost[];
  warnings: string[];
};

/**
 * previewGrant is a dry run of startGrant: the exact lines each host would
 * get, from the latest probe. Nothing is changed and no host is contacted.
 */
export async function previewGrant(req: GrantRequest): Promise<GrantPreview> {
  const p = await App.PreviewGrant(req);
  return {
    ...p,
    keys: list(p.keys),
    hosts: list(p.hosts).map((h) => ({ ...h, lines: list(h.lines) })),
    warnings: list(p.warnings),
  };
}

/** startGrant starts adding public keys to the given hosts and returns the job ID once the job is saved. */
export function startGrant(req: GrantRequest): Promise<string> {
  return App.StartGrant(req);
}

export function resumeJob(id: string): Promise<void> {
  return App.ResumeJob(id);
}

export function retryHosts(jobID: string, hostIDs: string[]): Promise<void> {
  return App.RetryHosts(jobID, hostIDs);
}

/** retryTargets runs the rotation again for the given hosts, then the given accounts. Done targets are skipped. */
export function retryTargets(jobID: string, hostIDs: string[], accountIDs: string[]): Promise<void> {
  return App.RetryTargets(jobID, hostIDs, accountIDs);
}

/** retryAccounts runs the rotation again for the given account targets. */
export function retryAccounts(jobID: string, accountIDs: string[]): Promise<void> {
  return App.RetryAccounts(jobID, accountIDs);
}

/**
 * rollbackAccount rolls one account target back: the old key is added again
 * if it is missing, and the new key is removed (kept after the rotation was
 * finished, so the account holds both).
 */
export function rollbackAccount(jobID: string, accountID: string): Promise<void> {
  return App.RollbackAccount(jobID, accountID);
}

export function finalizeJob(jobID: string, force: boolean): Promise<void> {
  return App.FinalizeJob(jobID, force);
}

export function rollbackHost(jobID: string, hostID: string): Promise<void> {
  return App.RollbackHost(jobID, hostID);
}

export function revertJob(jobID: string): Promise<void> {
  return App.RevertJob(jobID);
}

export function cleanupBackups(jobID: string): Promise<void> {
  return App.CleanupBackups(jobID);
}

export function deleteArchivedKey(jobID: string): Promise<void> {
  return App.DeleteArchivedKey(jobID);
}

export async function listJobs(): Promise<Job[]> {
  return list(await App.ListJobs());
}

export async function resumableJobs(): Promise<Job[]> {
  return list(await App.ResumableJobs());
}

// ---- audit ----

/** AuditHost is core.AuditHost with its slices never null. */
export type AuditHost = Omit<RawAuditHost, "options"> & { options: string[] };
/** AuditKey is core.AuditKey with its slices never null. */
export type AuditKey = Omit<RawAuditKey, "comments" | "options" | "hosts"> & {
  comments: string[];
  options: string[];
  hosts: AuditHost[];
};
/** AuditReport is app.AuditReport with its slices never null. */
export type AuditReport = Omit<RawAuditReport, "keys" | "unread"> & { keys: AuditKey[]; unread: AuditUnread[] };

/** audit groups the keys found by the latest probe by key. Null slices come back as []. */
export async function audit(): Promise<AuditReport> {
  const r = await App.Audit();
  return {
    ...r,
    keys: list(r.keys).map((k) => ({
      ...k,
      comments: list(k.comments),
      options: list(k.options),
      hosts: list(k.hosts).map((h) => ({ ...h, options: list(h.options) })),
    })),
    unread: list(r.unread),
  };
}

// ---- settings and key health ----

/** Default key age, in days, after which rossh suggests a rotation (settings.DefaultReminderDays). */
export const DEFAULT_REMINDER_DAYS = 365;
/** Longest reminder threshold, in days (settings.MaxReminderDays). */
export const MAX_REMINDER_DAYS = 3650;

export function getSettings(): Promise<Settings> {
  return App.GetSettings();
}

/** saveSettings checks and stores the settings and returns them as stored. */
export function saveSettings(s: Settings): Promise<Settings> {
  return App.SaveSettings(s);
}

/** HealthReport is app.HealthReport with its findings never null. */
export type HealthReport = Omit<RawHealthReport, "findings"> & { findings: Finding[] };

export async function keyHealth(): Promise<HealthReport> {
  const r = await App.KeyHealth();
  return { ...r, findings: list(r.findings) };
}

/** fixPermissions tightens ~/.ssh and private key modes (Unix only) and returns the paths it changed. */
export async function fixPermissions(): Promise<string[]> {
  return list(await App.FixPermissions());
}

// ---- terminal ----

/** openTerminal opens an ssh session to a host in the user's terminal. In demo mode nothing is launched and the result carries a notice. */
export function openTerminal(hostId: string): Promise<TerminalResult> {
  return App.OpenTerminal(hostId);
}

/** terminalOptions lists the named terminals of this system, besides automatic and custom. */
export async function terminalOptions(): Promise<TerminalOption[]> {
  return list(await App.TerminalOptions());
}

// ---- Git hosting accounts ----

export async function listAccounts(): Promise<AccountView[]> {
  return list(await App.ListAccounts());
}

/**
 * saveAccount adds (empty ID) or edits an account. A non-empty token is
 * stored in the system secret store (or in memory when there is none); an
 * empty token keeps the stored one when editing.
 */
export function saveAccount(input: AccountInput): Promise<AccountView> {
  return App.SaveAccount(input);
}

/** deleteAccount removes an account and its token. Keys on the provider are not changed. */
export function deleteAccount(id: string): Promise<void> {
  return App.DeleteAccount(id);
}

/** checkAccount asks the provider who the account's token belongs to. */
export function checkAccount(id: string): Promise<AccountCheck> {
  return App.CheckAccount(id);
}

/**
 * AccountKeyList is app.AccountKeyList with its keys and matches never
 * null. matches says, by fingerprint, what each key is to this machine.
 */
export type AccountKeyList = Omit<RawAccountKeyList, "keys" | "matches"> & { keys: GitKey[]; matches: Record<string, KeyMatch> };

/** accountKeys lists the SSH keys on every account; an account that cannot be listed carries an error. */
export async function accountKeys(): Promise<AccountKeyList[]> {
  return list(await App.AccountKeys()).map((l) => ({ ...l, keys: list(l.keys), matches: record(l.matches) }));
}

/**
 * removeAccountKey removes one key from a Git hosting account. The backend
 * refuses local keys and signing keys, and lists the account's keys again
 * to check the fingerprint before it deletes. A key that is already gone
 * counts as removed. Every attempt is recorded (keyRemovals).
 */
export function removeAccountKey(accountId: string, keyId: string, fingerprint: string): Promise<Removal> {
  return App.RemoveAccountKey(accountId, keyId, fingerprint);
}

/** keyRemovals returns the history of keys removed from accounts, newest first. */
export async function keyRemovals(): Promise<KeyRemoval[]> {
  return list(await App.KeyRemovals());
}

/**
 * openTokenPage opens the provider's token page (prefilled where it can
 * be) in the system browser and returns its URL. When the browser cannot
 * be opened it rejects with an error; tokenPageURL then gives the URL to
 * show.
 */
export function openTokenPage(provider: string, baseUrl: string, tokenType: string): Promise<string> {
  return App.OpenTokenPage(provider as Provider, baseUrl, tokenType as TokenType);
}

/** tokenPageURL is the URL openTokenPage opens. Nothing is contacted. */
export function tokenPageURL(provider: string, baseUrl: string, tokenType: string): Promise<string> {
  return App.TokenPageURL(provider as Provider, baseUrl, tokenType as TokenType);
}

/**
 * replaceOnAccount replaces a finished rotation's old key with the new one
 * on an account: add, verify over SSH, then delete the old key. The outcome
 * is also recorded in the job.
 */
export function replaceOnAccount(jobID: string, accountID: string): Promise<Replacement> {
  return App.ReplaceOnAccount(jobID, accountID);
}

// ---- cloud accounts ----

/**
 * discoverCloudHosts lists the running VMs of every cloud account and keeps
 * them as inventory hosts. Without cloud accounts nothing is contacted.
 */
export async function discoverCloudHosts(): Promise<CloudStatus[]> {
  return list(await App.DiscoverCloudHosts());
}

/** cloudDiscoveries reports the last discovery of each cloud account, without contacting any provider. */
export async function cloudDiscoveries(): Promise<CloudStatus[]> {
  return list(await App.CloudDiscoveries());
}

/**
 * replaceOnCloudAccount imports a finished rotation's new key into a cloud
 * account's key list (for AWS, in each region that has the old key pair)
 * and deletes the old key. It only affects VMs created later. The outcome
 * is also recorded in the job.
 */
export function replaceOnCloudAccount(jobID: string, accountID: string): Promise<CloudReplacement> {
  return App.ReplaceOnCloudAccount(jobID, accountID);
}

// ---- prompts and misc ----

export function answerPrompt(id: string, accept: boolean, secret: string): Promise<void> {
  return App.AnswerPrompt(id, accept, secret);
}

export function isDemo(): Promise<boolean> {
  return App.IsDemo();
}

/**
 * onEvent subscribes to a backend event and returns a function that
 * unsubscribes.
 */
export function onEvent<T>(name: string, cb: (data: T) => void): () => void {
  return Events.On(name, (e) => cb(e.data as T));
}

/** copyText puts text on the system clipboard. */
export async function copyText(text: string): Promise<void> {
  try {
    await Clipboard.SetText(text);
  } catch {
    await navigator.clipboard.writeText(text);
  }
}

/** errorMessage turns a rejected binding call into display text. */
export function errorMessage(err: unknown): string {
  if (err instanceof Error) return err.message;
  if (typeof err === "string") return err;
  return "Something went wrong.";
}

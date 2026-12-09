// accounts.ts holds what the UI says about Git hosting and cloud providers
// and accounts: labels, the minimum token permissions, and replacement
// states.

import type { StateView } from "./status";

export type ProviderKind = "git" | "cloud";

export interface ProviderInfo {
  id: "github" | "gitlab" | "bitbucket" | "hetzner" | "digitalocean" | "aws";
  kind: ProviderKind;
  label: string;
  /** Token kind, as the provider calls it. */
  token: string;
  /** Minimum permissions the token needs. */
  permissions: string;
  /** Where the token is created. */
  tokenHint: string;
  /** Base URL field: placeholder, or null when the provider has none. */
  baseUrlPlaceholder: string | null;
  baseUrlHint: string;
  /** Default SSH endpoint, for the SSH host field's placeholder (Git hosting). */
  defaultSSH: string;
  /** Default login user of discovered VMs (cloud). */
  defaultUser: string;
  /** API address, for display (cloud). */
  api: string;
}

export const PROVIDERS: ProviderInfo[] = [
  {
    id: "github",
    kind: "git",
    label: "GitHub",
    token: "fine-grained or classic PAT",
    permissions: "“Git SSH keys: read & write” / classic admin:public_key",
    tokenHint: "GitHub › Settings › Developer settings › Personal access tokens",
    baseUrlPlaceholder: "https://github.example.com",
    baseUrlHint: "Leave empty for github.com. Enter your server's address for GitHub Enterprise Server.",
    defaultSSH: "github.com",
    defaultUser: "",
    api: "",
  },
  {
    id: "gitlab",
    kind: "git",
    label: "GitLab",
    token: "fine-grained or legacy personal access token",
    permissions: "User permissions › SSH Key: Create, Read, Delete · User: Read / legacy api",
    tokenHint: "GitLab › Preferences › Access tokens",
    baseUrlPlaceholder: "https://gitlab.example.com",
    baseUrlHint: "Leave empty for gitlab.com. Enter your instance's address for a self-managed GitLab.",
    defaultSSH: "gitlab.com",
    defaultUser: "",
    api: "",
  },
  {
    id: "bitbucket",
    kind: "git",
    label: "Bitbucket Cloud",
    token: "API token with scopes",
    permissions: "read:user:bitbucket, read:ssh-key:bitbucket, write:ssh-key:bitbucket, delete:ssh-key:bitbucket",
    tokenHint: "Atlassian account › Security › API tokens. rossh also reads your account, to find your user ID.",
    baseUrlPlaceholder: null,
    baseUrlHint: "Bitbucket Cloud only.",
    defaultSSH: "bitbucket.org",
    defaultUser: "",
    api: "",
  },
  {
    id: "hetzner",
    kind: "cloud",
    label: "Hetzner Cloud",
    token: "project API token",
    permissions: "Read & Write",
    tokenHint: "Hetzner Cloud Console › your project › Security › API tokens",
    baseUrlPlaceholder: null,
    baseUrlHint: "",
    defaultSSH: "",
    defaultUser: "root",
    api: "api.hetzner.cloud",
  },
  {
    id: "digitalocean",
    kind: "cloud",
    label: "DigitalOcean",
    token: "personal access token",
    permissions: "droplet:read, ssh_key:read, ssh_key:create, ssh_key:delete",
    tokenHint: "DigitalOcean Control Panel › API › Tokens (custom scopes)",
    baseUrlPlaceholder: null,
    baseUrlHint: "",
    defaultSSH: "",
    defaultUser: "root",
    api: "api.digitalocean.com",
  },
  {
    id: "aws",
    kind: "cloud",
    label: "AWS",
    token: "access key ID + secret (entered in rossh)",
    permissions: "ec2:DescribeRegions, ec2:DescribeInstances, ec2:DescribeKeyPairs, ec2:ImportKeyPair, ec2:DeleteKeyPair",
    tokenHint: "IAM › Users › your user › Security credentials › Access keys. rossh never reads ~/.aws or AWS_* variables",
    baseUrlPlaceholder: null,
    baseUrlHint: "",
    defaultSSH: "",
    defaultUser: "ec2-user",
    api: "EC2 API",
  },
];

export const GIT_PROVIDERS = PROVIDERS.filter((p) => p.kind === "git");

/** A kind of token a Git hosting provider issues (gitprov.TokenType). */
export interface TokenTypeInfo {
  /** The gitprov.TokenType value. */
  id: string;
  provider: ProviderInfo["id"];
  /** Label in the token type choice. */
  label: string;
  /** Token kind, for the permissions table. */
  token: string;
  /** Minimum permissions this kind of token needs. */
  permissions: string;
  /** Whether rossh's link fills in the name and permissions. */
  prefilled: boolean;
  /** What to do on the provider's page. */
  steps: string[];
  /** Scope names to select, shown copyable. */
  scopes?: string[];
}

export const TOKEN_TYPES: TokenTypeInfo[] = [
  {
    id: "github_fine_grained",
    provider: "github",
    label: "Fine-grained (recommended)",
    token: "fine-grained PAT",
    permissions: "Account permissions › “Git SSH keys”: Read and write",
    prefilled: true,
    steps: [
      "The page opens with the name rossh, a 90-day expiration and “Git SSH keys: Read and write” already selected.",
      "Check them, then select Generate token and paste the token here.",
    ],
  },
  {
    id: "github_classic",
    provider: "github",
    label: "Classic",
    token: "classic PAT",
    permissions: "admin:public_key",
    prefilled: true,
    steps: [
      "The page opens with the note rossh and the admin:public_key scope already selected.",
      "Choose an expiration, select Generate token and paste the token here.",
    ],
  },
  {
    id: "gitlab_fine_grained",
    provider: "gitlab",
    label: "Fine-grained (recommended)",
    token: "fine-grained personal access token",
    permissions: "User permissions › SSH Key: Create, Read, Delete · User: Read",
    prefilled: false,
    steps: [
      "The page opens the fine-grained token form (GitLab 19.2 or later). Name the token rossh.",
      "Under User permissions (not System Access), add SSH Key (Create, Read and Delete) and User (Read), and nothing else.",
      "Create the token and paste it here.",
    ],
  },
  {
    id: "gitlab_personal",
    provider: "gitlab",
    label: "Legacy",
    token: "legacy personal access token",
    permissions: "api: full access to your account's API (no narrower legacy scope can manage SSH keys)",
    prefilled: true,
    steps: [
      "Use this only if your GitLab is older than 19.2. Groups that enforce fine-grained tokens reject legacy ones.",
      "The page opens with the name rossh and the api scope already selected.",
      "Set an expiration date, create the token and paste it here.",
    ],
  },
  {
    id: "bitbucket_api",
    provider: "bitbucket",
    label: "API token with scopes",
    token: "API token with scopes",
    permissions: "read:user:bitbucket, read:ssh-key:bitbucket, write:ssh-key:bitbucket, delete:ssh-key:bitbucket",
    prefilled: false,
    steps: [
      "Select Create API token with scopes, name it rossh and pick an expiry date.",
      "Choose Bitbucket as the app, then select the scopes below.",
      "Create the token and paste it here, with your Atlassian account email above.",
    ],
    scopes: ["read:user:bitbucket", "read:ssh-key:bitbucket", "write:ssh-key:bitbucket", "delete:ssh-key:bitbucket"],
  },
];

/** tokenTypes lists the token kinds of a Git hosting provider, the recommended first. */
export function tokenTypes(provider: string): TokenTypeInfo[] {
  return TOKEN_TYPES.filter((t) => t.provider === provider);
}

/** usageLabel describes a GitLab key's usage type ("" for other providers). */
export function usageLabel(usage: string | undefined): string {
  switch (usage) {
    case "auth":
      return "Authentication";
    case "signing":
      return "Signing";
    case "auth_and_signing":
      return "Authentication & signing";
    default:
      return usage ?? "";
  }
}

/** isSigningUsage reports whether a GitLab key is also used to sign commits, which rossh never removes. */
export function isSigningUsage(usage: string | undefined): boolean {
  return usage === "signing" || usage === "auth_and_signing";
}

/** Key match classes (core.Audit* constants). */
export const MATCH_LOCAL = "yours";
export const MATCH_ROTATED_OUT = "yours_elsewhere";
export const CLOUD_PROVIDERS = PROVIDERS.filter((p) => p.kind === "cloud");

/** isCloud reports whether a provider ID names a cloud provider. */
export function isCloud(provider: string): boolean {
  return provider === "hetzner" || provider === "digitalocean" || provider === "aws";
}

/** accountUser is the login user of a cloud account's discovered VMs. */
export function accountUser(a: { provider: string; defaultUser?: string }): string {
  return a.defaultUser || providerInfo(a.provider).defaultUser;
}

export function providerInfo(id: string): ProviderInfo {
  return PROVIDERS.find((p) => p.id === id) ?? PROVIDERS[0];
}

/** accountLabel is an account's display name, or its provider's. */
export function accountLabel(a: { name: string; provider: string }): string {
  return a.name || providerInfo(a.provider).label;
}

/** holderLabel names an account with its provider, such as "GitHub · work". */
export function holderLabel(a: { name: string; provider: string }): string {
  const provider = providerInfo(a.provider).label;
  const name = accountLabel(a);
  return name === provider ? provider : `${provider} · ${name}`;
}

/** accountHost is the address an account talks to, for display. */
export function accountHost(a: { provider: string; baseUrl: string; regions?: string[] | null }): string {
  if (a.baseUrl) return a.baseUrl.replace(/^https:\/\//, "");
  if (a.provider === "aws") return a.regions && a.regions.length > 0 ? a.regions.join(", ") : "all enabled regions";
  return (
    { github: "github.com", gitlab: "gitlab.com", bitbucket: "bitbucket.org", hetzner: "api.hetzner.cloud", digitalocean: "api.digitalocean.com" }[
      a.provider
    ] ?? a.provider
  );
}

const REPLACE_STATES: Record<string, StateView> = {
  adding: { label: "Adding new key", tone: "progress", icon: "spinner" },
  verifying: { label: "Verifying", tone: "progress", icon: "spinner" },
  removing: { label: "Removing old key", tone: "progress", icon: "spinner" },
  done: { label: "Replaced", tone: "ok", icon: "check" },
  partial: { label: "Partial", tone: "warn", icon: "alert" },
  failed: { label: "Failed", tone: "error", icon: "x" },
  not_found: { label: "Old key not found", tone: "muted", icon: "minus" },
};

export function replaceStateView(state: string): StateView {
  return REPLACE_STATES[state] ?? { label: state || "Unknown", tone: "muted", icon: "dot" };
}

/** A replacement state that is still moving (the app may have been closed mid-way). */
export function replaceInProgress(state: string): boolean {
  return state === "adding" || state === "verifying" || state === "removing";
}

const REMOVAL_OUTCOMES: Record<string, StateView> = {
  removed: { label: "Removed", tone: "ok", icon: "check" },
  already_gone: { label: "Already gone", tone: "muted", icon: "minus" },
  refused: { label: "Refused", tone: "warn", icon: "alert" },
  failed: { label: "Failed", tone: "error", icon: "x" },
};

/** removalOutcomeView describes the outcome of removing a key from an account. */
export function removalOutcomeView(outcome: string): StateView {
  return REMOVAL_OUTCOMES[outcome] ?? { label: outcome || "Unknown", tone: "muted", icon: "dot" };
}

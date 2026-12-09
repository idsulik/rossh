// data.tsx holds the app-wide inventory state: local keys, hosts, the live
// probe results and resumable jobs. The provider starts a probe on launch.

import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
import type { ReactNode } from "react";
import * as api from "./api";
import type { AccountKeyList, AccountView, CloudStatus, HealthReport, Host, HostResult, Job, LocalKey, Matrix, Settings } from "./api";

interface DataState {
  demo: boolean;
  loaded: boolean;
  loadError: string;
  keys: LocalKey[];
  hosts: Host[];
  results: Record<string, HostResult>;
  probing: boolean;
  probeError: string;
  lastProbe: Date | null;
  /** When each host's current result arrived, by host ID. */
  checkedAt: Record<string, Date>;
  resumable: Job[];
  /** Host notes by host ID. */
  notes: Record<string, string>;
  /** The user's settings (defaults until loaded). */
  settings: Settings;
  /** Key health findings for the local keys. */
  health: HealthReport;
  /** Private paths whose age reminder was dismissed in this session. */
  dismissedReminders: string[];
  /** saveSettings stores the settings, then refreshes the key health (the age threshold may have changed). */
  saveSettings: (s: Settings) => Promise<Settings>;
  reloadHealth: () => Promise<void>;
  /** dismissReminder hides a key's age reminder until rossh is started again. */
  dismissReminder: (privatePath: string) => void;
  reload: () => Promise<void>;
  /** setNote stores (or, when empty, removes) a host's note. */
  setNote: (hostId: string, note: string) => Promise<void>;
  /**
   * reloadConfig reads ssh_config again and rescans. In demo mode the
   * backend does nothing and the results are kept.
   */
  reloadConfig: () => Promise<void>;
  rescan: () => Promise<void>;
  /** recheckHost probes one host (and its other aliases) again and stores the results. */
  recheckHost: (hostId: string) => Promise<void>;
  reloadResumable: () => Promise<void>;
  /** Git hosting accounts configured in rossh. */
  accounts: AccountView[];
  /** The SSH keys on each account, by account ID (from the providers' APIs). */
  accountKeys: Record<string, AccountKeyList>;
  /** accountKeysLoading is set while the accounts' keys are being listed. */
  accountKeysLoading: boolean;
  /** accountsError is why the account list could not be read, or "". */
  accountsError: string;
  /**
   * reloadAccounts reads the account list and, when there are accounts,
   * lists their keys. No provider is contacted while there are none.
   */
  reloadAccounts: () => Promise<void>;
  /** The last VM discovery of each cloud account, by account ID. */
  cloudStatus: Record<string, CloudStatus>;
  /** discovering is set while the cloud accounts' VMs are being listed. */
  discovering: boolean;
  /**
   * discoverCloud lists the cloud accounts' VMs again and refreshes the
   * hosts. Without cloud accounts nothing is contacted.
   */
  discoverCloud: () => Promise<void>;
}

const DataContext = createContext<DataState | null>(null);

export function DataProvider({ children }: { children: ReactNode }) {
  const [demo, setDemo] = useState(false);
  const [loaded, setLoaded] = useState(false);
  const [loadError, setLoadError] = useState("");
  const [keys, setKeys] = useState<LocalKey[]>([]);
  const [hosts, setHosts] = useState<Host[]>([]);
  const [results, setResults] = useState<Record<string, HostResult>>({});
  const [probing, setProbing] = useState(false);
  const [probeError, setProbeError] = useState("");
  const [lastProbe, setLastProbe] = useState<Date | null>(null);
  const [checkedAt, setCheckedAt] = useState<Record<string, Date>>({});
  const [resumable, setResumable] = useState<Job[]>([]);
  const [notes, setNotes] = useState<Record<string, string>>({});
  const [settings, setSettings] = useState<Settings>({ reminderDays: api.DEFAULT_REMINDER_DAYS, terminal: "auto", terminalTemplate: "" });
  const [health, setHealth] = useState<HealthReport>({ findings: [], canFixPermissions: false, reminderDays: api.DEFAULT_REMINDER_DAYS });
  const [dismissedReminders, setDismissed] = useState<string[]>([]);
  const [accounts, setAccounts] = useState<AccountView[]>([]);
  const [accountKeys, setAccountKeys] = useState<Record<string, AccountKeyList>>({});
  const [accountKeysLoading, setAccountKeysLoading] = useState(false);
  const [accountsError, setAccountsError] = useState("");
  const [cloudStatus, setCloudStatus] = useState<Record<string, CloudStatus>>({});
  const [discovering, setDiscovering] = useState(false);
  const started = useRef(false);

  const reloadAccounts = useCallback(async () => {
    let list: AccountView[] = [];
    try {
      list = await api.listAccounts();
      setAccounts(list);
      setAccountsError("");
    } catch (err) {
      // Keep the accounts known so far: an unreadable list is not "no
      // accounts", and must never read as "no account holds this key".
      setAccountsError(api.errorMessage(err));
      return;
    }
    if (list.length === 0) {
      setAccountKeys({});
      return;
    }
    setAccountKeysLoading(true);
    try {
      const out: Record<string, AccountKeyList> = {};
      for (const l of await api.accountKeys()) out[l.accountId] = l;
      setAccountKeys(out);
    } catch (err) {
      // Every account is unchecked now; say why on each.
      const msg = api.errorMessage(err);
      const out: Record<string, AccountKeyList> = {};
      for (const a of list) out[a.account.id] = { accountId: a.account.id, keys: [], error: msg, matches: {}, matchError: "" };
      setAccountKeys(out);
    } finally {
      setAccountKeysLoading(false);
    }
  }, []);

  const reloadHealth = useCallback(async () => {
    try {
      setHealth(await api.keyHealth());
    } catch {
      // Health checks are advisory; the keys still show without them.
    }
  }, []);

  const saveSettings = useCallback(
    async (s: Settings) => {
      const saved = await api.saveSettings(s);
      setSettings(saved);
      await reloadHealth();
      return saved;
    },
    [reloadHealth],
  );

  const dismissReminder = useCallback((privatePath: string) => {
    setDismissed((prev) => (prev.includes(privatePath) ? prev : [...prev, privatePath]));
  }, []);

  const reloadResumable = useCallback(async () => {
    try {
      setResumable(await api.resumableJobs());
    } catch {
      setResumable([]);
    }
  }, []);

  const storeCloudStatus = useCallback((list: CloudStatus[]) => {
    const out: Record<string, CloudStatus> = {};
    for (const st of list) out[st.accountId] = st;
    setCloudStatus(out);
  }, []);

  /**
   * runDiscovery lists the cloud VMs and, when there are cloud accounts,
   * reloads the hosts. It never throws: a failure is kept per account.
   */
  const runDiscovery = useCallback(async () => {
    setDiscovering(true);
    try {
      const list = await api.discoverCloudHosts();
      if (list.length > 0) {
        setCloudStatus((prev) => {
          const out = { ...prev };
          for (const st of list) out[st.accountId] = st;
          return out;
        });
        setHosts(await api.listHosts());
      }
    } catch {
      // Discovery is best effort; the hosts of the last discovery stay.
    } finally {
      setDiscovering(false);
    }
  }, []);

  const reload = useCallback(async () => {
    try {
      api.cloudDiscoveries().then(storeCloudStatus, () => undefined);
      const [k, h] = await Promise.all([api.listKeys(), api.listHosts()]);
      setKeys(k);
      setHosts(h);
      setLoadError("");
    } catch (err) {
      setLoadError(api.errorMessage(err));
    } finally {
      setLoaded(true);
    }
    try {
      setNotes(await api.listHostNotes());
    } catch {
      // Notes are a convenience; the hosts still show without them.
    }
    try {
      setSettings(await api.getSettings());
    } catch {
      // Keep the defaults.
    }
    await reloadHealth();
    await reloadResumable();
  }, [reloadResumable, reloadHealth, storeCloudStatus]);

  const setNote = useCallback(async (hostId: string, note: string) => {
    await api.setHostNote(hostId, note);
    setNotes(await api.listHostNotes());
  }, []);

  const rescan = useCallback(async () => {
    setProbeError("");
    try {
      await reload();
      setResults({});
      setCheckedAt({});
      // Cloud VMs are listed first, so the probe covers them. The hosts of
      // the last discovery show in the meantime.
      setProbing(true);
      await runDiscovery();
      await api.startProbe();
      setProbing(true);
    } catch (err) {
      if (await api.isProbing().catch(() => false)) {
        setProbing(true);
      } else {
        setProbing(false);
        setProbeError(api.errorMessage(err));
      }
    }
    void reloadAccounts();
  }, [reload, reloadAccounts, runDiscovery]);

  const discoverCloud = useCallback(async () => {
    await runDiscovery();
  }, [runDiscovery]);

  const recheckHost = useCallback(async (hostId: string) => {
    const rs = await api.probeHost(hostId);
    const now = new Date();
    setResults((prev) => {
      const next = { ...prev };
      for (const r of rs) next[r.hostId] = r;
      return next;
    });
    setCheckedAt((prev) => {
      const next = { ...prev };
      for (const r of rs) next[r.hostId] = now;
      return next;
    });
  }, []);

  const reloadConfig = useCallback(async () => {
    if (demo) {
      await api.reloadConfig();
      return;
    }
    setProbeError("");
    setResults({});
    setCheckedAt({});
    try {
      await api.reloadConfig();
      setProbing(true);
    } finally {
      await reload();
    }
  }, [demo, reload]);

  useEffect(() => {
    const offHost = api.onEvent<HostResult>(api.EVENTS.probeHost, (r) => {
      setProbing(true);
      setResults((prev) => ({ ...prev, [r.hostId]: r }));
      setCheckedAt((prev) => ({ ...prev, [r.hostId]: new Date() }));
    });
    const offDone = api.onEvent<Matrix>(api.EVENTS.probeDone, (m) => {
      const next: Record<string, HostResult> = {};
      for (const r of m.hosts ?? []) next[r.hostId] = r;
      setResults(next);
      const now = new Date();
      setCheckedAt((prev) => {
        const at: Record<string, Date> = {};
        for (const id of Object.keys(next)) at[id] = prev[id] ?? now;
        return at;
      });
      if (m.keys) setKeys(m.keys);
      setProbing(false);
      setLastProbe(now);
      void reloadHealth();
    });
    return () => {
      offHost();
      offDone();
    };
  }, [reloadHealth]);

  useEffect(() => {
    if (started.current) return;
    started.current = true;
    api.isDemo().then(setDemo, () => setDemo(false));
    void rescan();
  }, [rescan]);

  const value = useMemo<DataState>(
    () => ({
      demo,
      loaded,
      loadError,
      keys,
      hosts,
      results,
      probing,
      probeError,
      lastProbe,
      checkedAt,
      resumable,
      notes,
      settings,
      health,
      dismissedReminders,
      saveSettings,
      reloadHealth,
      dismissReminder,
      reload,
      setNote,
      reloadConfig,
      rescan,
      recheckHost,
      reloadResumable,
      accounts,
      accountKeys,
      accountKeysLoading,
      accountsError,
      reloadAccounts,
      cloudStatus,
      discovering,
      discoverCloud,
    }),
    [
      demo,
      loaded,
      loadError,
      keys,
      hosts,
      results,
      probing,
      probeError,
      lastProbe,
      checkedAt,
      resumable,
      notes,
      settings,
      health,
      dismissedReminders,
      saveSettings,
      reloadHealth,
      dismissReminder,
      reload,
      setNote,
      reloadConfig,
      rescan,
      recheckHost,
      reloadResumable,
      accounts,
      accountKeys,
      accountKeysLoading,
      accountsError,
      reloadAccounts,
      cloudStatus,
      discovering,
      discoverCloud,
    ],
  );

  return <DataContext.Provider value={value}>{children}</DataContext.Provider>;
}

export function useData(): DataState {
  const ctx = useContext(DataContext);
  if (!ctx) throw new Error("useData must be used inside DataProvider");
  return ctx;
}

/** trustCount counts the distinct servers whose authorized_keys hold fp. */
export function trustCount(fp: string, hosts: Host[], results: Record<string, HostResult>): number {
  return hosts.filter((h) => !h.duplicateOf && results[h.id]?.trustedLocal?.includes(fp)).length;
}

/** Which accounts hold a key, as far as is known. */
export interface KeyAccounts {
  /** Accounts whose key list holds the key. */
  holders: AccountView[];
  /** Accounts whose keys could not be listed (or not yet), with the reason. */
  unchecked: { view: AccountView; error: string }[];
  /** Why the account list itself could not be read, or "". */
  error: string;
}

/**
 * keyAccounts says which accounts hold fp. An account whose listing failed
 * is never counted as not holding it: it is reported as unchecked.
 */
export function keyAccounts(fp: string, accounts: AccountView[], keys: Record<string, AccountKeyList>, error = ""): KeyAccounts {
  const out: KeyAccounts = { holders: [], unchecked: [], error };
  for (const a of accounts) {
    const l = keys[a.account.id];
    if (!l || l.error) {
      out.unchecked.push({ view: a, error: l?.error || "Not checked yet." });
    } else if (fp && l.keys.some((k) => k.fingerprint === fp)) {
      out.holders.push(a);
    }
  }
  return out;
}

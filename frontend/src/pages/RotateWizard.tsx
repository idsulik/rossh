import { useCallback, useEffect, useMemo, useReducer, useRef, useState } from "react";
import type { ReactNode } from "react";
import {
  ArrowLeft,
  ArrowRight,
  Check,
  CircleExclamationPoint,
  Info,
  KeyRound,
  ListClock,
  LoaderCircle,
  Lock,
  RotateCw,
  Server,
  ShieldCheck,
  Usb,
} from "lucide-react";
import * as api from "../lib/api";
import type { Job, LocalKey } from "../lib/api";
import { trustCount, useData } from "../lib/data";
import { holderLabel } from "../lib/accounts";
import { baseName, keyTypeLabel, plural, tildePath } from "../lib/format";
import { targetsLabel } from "../lib/groups";
import { isCancelled, useLiveJob } from "../lib/jobs";
import { useRouter } from "../lib/router";
import { keyAgeView } from "../lib/status";
import {
  accountOptions,
  canAdvance,
  canStart,
  chosenKey,
  initialWizardState,
  keyBlockedReason,
  MAX_REASON_NOTE,
  newKeyFileName,
  passphraseIssue,
  ROTATION_REASONS,
  RSA_BITS,
  stateHostOptions,
  stepIndex,
  typeChangeCreatesNewFile,
  wizardReducer,
} from "../lib/wizard";
import type { NewKeyType, WizardAccountInput, WizardHostInput, WizardKey, WizardStep } from "../lib/wizard";
import { EmptyState } from "../components/EmptyState";
import { HostPicker } from "../components/HostPicker";
import { Banner, JobDetail } from "../components/JobDetail";
import { PageHeader } from "../components/Layout";
import { PreviewStep } from "../components/RotationPreview";

const STEPS: { step: WizardStep; label: string }[] = [
  { step: "key", label: "Key" },
  { step: "hosts", label: "Hosts" },
  { step: "options", label: "Options" },
  { step: "preview", label: "Preview" },
  { step: "running", label: "Rotate" },
  { step: "result", label: "Result" },
];

const UNFINISHED_REASON = "An unfinished rotation of this key is in History. Finish or revert it first.";

export function RotateWizard({ keyPath, hostId }: { keyPath?: string; hostId?: string }) {
  const data = useData();
  const { navigate } = useRouter();
  const [unfinished, setUnfinished] = useState<Job[]>([]);

  const wizardKeys = useMemo<WizardKey[]>(
    () =>
      data.keys.map((k) => ({
        privatePath: k.privatePath,
        type: k.type,
        fingerprint: k.fingerprint,
        hardware: k.hardware,
        blockedReason: unfinished.some((j) => j.oldKey.privatePath === k.privatePath) ? UNFINISHED_REASON : undefined,
      })),
    [data.keys, unfinished],
  );
  const wizardHosts = useMemo<WizardHostInput[]>(
    () => data.hosts.map((h) => ({ id: h.id, alias: h.alias, endpoint: h.endpoint, duplicateOf: h.duplicateOf })),
    [data.hosts],
  );

  const [state, dispatch] = useReducer(wizardReducer, undefined, () =>
    initialWizardState({ keys: wizardKeys, hosts: wizardHosts, results: data.results, keyPath, hostId }),
  );

  useEffect(() => {
    dispatch({ type: "inventory", keys: wizardKeys, hosts: wizardHosts, results: data.results });
  }, [wizardKeys, wizardHosts, data.results]);

  // The accounts are listed again (read-only) for the chosen key, and when
  // the account list changes, while the rotation is being set up.
  const settingUp = state.step === "key" || state.step === "hosts" || state.step === "options" || state.step === "preview";
  useEffect(() => {
    if (!state.keyPath || !settingUp) return;
    let live = true;
    const keyPath = state.keyPath;
    const views = data.accounts;
    // Without accounts the listing returns at once; don't block on it.
    if (views.length > 0 || data.accountsError) dispatch({ type: "accountsLoading", keyPath });
    api.rotationAccounts(keyPath).then(
      (plans) => {
        if (!live) return;
        const accounts: WizardAccountInput[] = plans.map((p) => {
          const noToken = views.find((v) => v.account.id === p.accountId)?.token === "none";
          return {
            id: p.accountId,
            name: p.name,
            label: holderLabel({ name: p.name, provider: p.provider }),
            provider: p.provider,
            kind: p.kind,
            holds: p.status === api.ACCOUNT_HOLDS,
            selectable: p.selectable,
            // An account that does not hold the key needs no other reason.
            reason: noToken && !p.selectable ? "No token is saved for this account. Enter it in Settings." : p.status === api.ACCOUNT_NOT_HELD ? "" : p.reason,
          };
        });
        dispatch({ type: "accounts", keyPath, accounts, error: "" });
      },
      (err) => live && dispatch({ type: "accounts", keyPath, accounts: [], error: api.errorMessage(err) }),
    );
    return () => {
      live = false;
    };
  }, [state.keyPath, settingUp, data.accounts, data.accountsError]);

  // Keys with a rotation that is still running or waiting to be finished
  // cannot be rotated again. Reload the list whenever the key step is shown.
  useEffect(() => {
    if (state.step !== "key" && state.step !== "hosts") return;
    let live = true;
    api
      .listJobs()
      .then((jobs) => {
        if (live) setUnfinished(jobs.filter((j) => j.state === "running" || j.state === "awaiting_finalize"));
      })
      .catch(() => undefined);
    return () => {
      live = false;
    };
  }, [state.step]);

  const [job, refreshJob] = useLiveJob(state.jobId);
  const ended = useRef(false);
  useEffect(() => {
    if (state.step === "running" && job && job.state !== "running" && !ended.current) {
      ended.current = true;
      dispatch({ type: "runEnded" });
      void data.rescan();
    }
  }, [state.step, job, data]);

  const key = data.keys.find((k) => k.privatePath === state.keyPath);

  // The preview is computed from the latest probe whenever the preview step
  // is shown, and again if the selection or the probe results change.
  const [preview, setPreview] = useState<{ loading: boolean; data: api.Preview | null; error: string }>({ loading: false, data: null, error: "" });
  const selectedKey = `${state.selected.join("\n")}\n--\n${state.selectedAccounts.join("\n")}`;
  useEffect(() => {
    if (state.step !== "preview") return;
    let live = true;
    setPreview((p) => ({ ...p, loading: true, error: "" }));
    api
      .previewRotation({
        keyPath: state.keyPath,
        hostIds: state.selected,
        accountIds: state.selectedAccounts,
        newType: state.newType as api.KeyType,
        bits: state.newType === "rsa" ? RSA_BITS : 0,
        passphrase: "",
        reason: "",
        reasonNote: "",
      })
      .then(
        (data) => live && setPreview({ loading: false, data, error: "" }),
        (err) => live && setPreview({ loading: false, data: null, error: api.errorMessage(err) }),
      );
    return () => {
      live = false;
    };
  }, [state.step, state.keyPath, selectedKey, state.newType, data.lastProbe]);

  const start = useCallback(async () => {
    if (!canStart(state)) return;
    dispatch({ type: "starting" });
    try {
      const id = await api.startRotation({
        keyPath: state.keyPath,
        hostIds: state.selected,
        accountIds: state.selectedAccounts,
        newType: state.newType as api.KeyType,
        bits: state.newType === "rsa" ? RSA_BITS : 0,
        passphrase: state.passphrase,
        reason: state.reason,
        reasonNote: state.reasonNote.trim(),
      });
      ended.current = false;
      dispatch({ type: "started", jobId: id });
    } catch (err) {
      dispatch({
        type: "startFailed",
        error: isCancelled(err) ? "The passphrase prompt was cancelled, so the rotation did not start." : api.errorMessage(err),
      });
    }
  }, [state]);

  const subtitle = {
    key: "Choose the key to replace.",
    hosts: "Choose the servers and accounts that should switch to the new key.",
    options: "Choose how the new key is made.",
    preview: "Review what will change before anything does.",
    running: "Each server and account keeps the old key until the new one is in place.",
    result: "Review the outcome on each server and account.",
  }[state.step];

  return (
    <>
      <PageHeader
        title={key && state.step !== "key" ? `Rotate ${baseName(key.privatePath)}` : "Rotate a key"}
        subtitle={subtitle}
        actions={
          (state.step === "running" || state.step === "result") && (
            <button type="button" className="btn-ghost" onClick={() => navigate({ page: "history", jobId: state.jobId })}>
              <ListClock size={14} aria-hidden />
              Open in History
            </button>
          )
        }
      />

      <Stepper current={state.step} onGoto={(step) => dispatch({ type: "goto", step })} locked={state.starting} />

      <div className="mt-6">
        {state.step === "key" && (
          <KeyStep
            keys={data.keys}
            wizardKeys={wizardKeys}
            selected={state.keyPath}
            loaded={data.loaded}
            onSelect={(p) => dispatch({ type: "selectKey", keyPath: p })}
            onOpenHistory={() => navigate({ page: "history" })}
          />
        )}

        {state.step === "hosts" && key && (
          <HostsStep
            keyName={baseName(key.privatePath)}
            onAddHost={() => navigate({ page: "hosts" })}
            picker={
              <HostPicker
                options={stateHostOptions(state)}
                selected={state.selected}
                results={data.results}
                probing={data.probing}
                notes={data.notes}
                keyName={baseName(key.privatePath)}
                accounts={{
                  options: accountOptions(state),
                  selected: state.selectedAccounts,
                  loading: state.accountsLoading,
                  error: state.accountsError,
                  onToggle: (id) => dispatch({ type: "toggleAccount", accountId: id }),
                  onManage: () => navigate({ page: "settings" }),
                }}
                onToggle={(id) => dispatch({ type: "toggleHost", hostId: id })}
                onSelectAll={() => dispatch({ type: "selectAll" })}
                onSelectTrusting={() => dispatch({ type: "selectTrusting" })}
                onSelectNone={() => dispatch({ type: "selectNone" })}
              />
            }
            hasTargets={state.hosts.length > 0 || data.accounts.length > 0}
            untrustedSelected={stateHostOptions(state).filter((o) => state.selected.includes(o.id) && !o.trusts && data.results[o.id]?.reachable).length}
          />
        )}

        {state.step === "options" && key && (
          <OptionsStep
            localKey={key}
            allKeys={data.keys}
            hostAliases={stateHostOptions(state)
              .filter((o) => state.selected.includes(o.id))
              .map((o) => o.alias)}
            accountLabels={accountOptions(state)
              .filter((a) => state.selectedAccounts.includes(a.id))
              .map((a) => a.label)}
            newType={state.newType}
            passphrase={state.passphrase}
            confirm={state.confirm}
            reason={state.reason}
            reasonNote={state.reasonNote}
            onReason={(v) => dispatch({ type: "setReason", value: v })}
            onReasonNote={(v) => dispatch({ type: "setReasonNote", value: v })}
            onType={(t) => dispatch({ type: "setType", newType: t })}
            onPassphrase={(v) => dispatch({ type: "setPassphrase", value: v })}
            onConfirm={(v) => dispatch({ type: "setConfirm", value: v })}
            onSubmit={() => dispatch({ type: "next" })}
          />
        )}

        {state.step === "preview" && key && (
          <PreviewStep
            keyName={baseName(key.privatePath)}
            loading={preview.loading}
            preview={preview.data}
            error={preview.error}
            probing={data.probing}
            onRescan={() => void data.rescan()}
          />
        )}

        {(state.step === "running" || state.step === "result") &&
          (job ? (
            <JobDetail job={job} refresh={refreshJob} showChecklist={state.step === "result"} />
          ) : (
            <div className="card flex items-center justify-center gap-2 py-16 text-[13px] text-zinc-500 dark:text-zinc-400">
              <LoaderCircle size={15} className="animate-spin" aria-hidden /> Preparing the rotation…
            </div>
          ))}

        {state.startError && (
          <div className="mt-5">
            <Banner tone="error" icon={<CircleExclamationPoint size={18} aria-hidden />} title="The rotation did not start">
              {state.startError}
            </Banner>
          </div>
        )}
      </div>

      {(state.step === "key" || state.step === "hosts" || state.step === "options" || state.step === "preview") && (
        <WizardFooter
          backLabel={state.step === "key" ? undefined : "Back"}
          onBack={() => dispatch({ type: "back" })}
          next={
            state.step === "preview" ? (
              <button type="button" className="btn-primary min-w-36" onClick={() => void start()} disabled={!canStart(state)}>
                {state.starting ? <LoaderCircle size={14} className="animate-spin" aria-hidden /> : <RotateCw size={14} aria-hidden />}
                {state.starting ? "Starting" : "Start rotation"}
              </button>
            ) : (
              <button type="button" className="btn-primary min-w-28" onClick={() => dispatch({ type: "next" })} disabled={!canAdvance(state)}>
                {state.step === "options" ? "Preview changes" : "Continue"}
                <ArrowRight size={14} aria-hidden />
              </button>
            )
          }
          hint={
            state.accountsLoading && (state.step === "hosts" || state.step === "preview")
              ? "Checking which accounts hold this key…"
              : footerHint(state.step, state.selected.length, state.selectedAccounts.length, chosenKey(state) ? baseName(state.keyPath) : "")
          }
          busy={state.starting}
          hintLoading={state.accountsLoading && (state.step === "hosts" || state.step === "preview")}
        />
      )}

      {state.step === "result" && (
        <div className="mt-6 flex items-center justify-end gap-2">
          <button type="button" className="btn-secondary" onClick={() => navigate({ page: "overview" })}>
            Back to Overview
          </button>
          <button
            type="button"
            className="btn-secondary"
            onClick={() => {
              ended.current = false;
              dispatch({ type: "reset" });
            }}
          >
            <RotateCw size={14} aria-hidden />
            Rotate another key
          </button>
        </div>
      )}
    </>
  );
}

function footerHint(step: WizardStep, hosts: number, accounts: number, keyName: string): string {
  switch (step) {
    case "key":
      return keyName ? `${keyName} selected` : "Select a key to continue";
    case "hosts":
      return hosts + accounts > 0 ? `${targetsLabel(hosts, accounts)} selected` : "Select at least one host or account";
    case "options":
      return "Next, review the exact changes before anything is touched.";
    case "preview":
      return "Nothing on this computer changes until you finish the rotation.";
    default:
      return "";
  }
}

function Stepper({ current, onGoto, locked }: { current: WizardStep; onGoto: (s: "key" | "hosts" | "options") => void; locked: boolean }) {
  const cur = stepIndex(current);
  const canGoBack = cur <= stepIndex("preview") && !locked;
  return (
    <ol className="flex items-center gap-2" aria-label="Steps">
      {STEPS.map(({ step, label }, i) => {
        const done = i < cur;
        const active = i === cur;
        const clickable = done && canGoBack && (step === "key" || step === "hosts" || step === "options");
        return (
          <li key={step} className="flex flex-1 items-center gap-2 last:flex-none">
            <button
              type="button"
              disabled={!clickable}
              onClick={() => clickable && onGoto(step as "key" | "hosts" | "options")}
              aria-current={active ? "step" : undefined}
              className={`flex items-center gap-2 rounded-full py-1 pr-3 pl-1 text-[13px] font-medium transition-colors ${
                clickable ? "hover:bg-zinc-100 dark:hover:bg-zinc-800/70" : "cursor-default"
              } ${active ? "text-zinc-900 dark:text-zinc-50" : done ? "text-zinc-700 dark:text-zinc-300" : "text-zinc-400 dark:text-zinc-500"}`}
            >
              <span
                className={`flex h-6 w-6 items-center justify-center rounded-full text-[12px] font-semibold tabular-nums ring-1 transition-colors ${
                  active
                    ? "bg-accent-600 text-white ring-accent-600 dark:bg-accent-500 dark:ring-accent-500"
                    : done
                      ? "bg-accent-50 text-accent-700 ring-accent-200 dark:bg-accent-500/15 dark:text-accent-300 dark:ring-accent-400/30"
                      : "bg-white text-zinc-400 ring-zinc-200 dark:bg-zinc-900 dark:text-zinc-500 dark:ring-zinc-700"
                }`}
              >
                {done ? <Check size={12} strokeWidth={3} /> : i + 1}
              </span>
              {label}
            </button>
            {i < STEPS.length - 1 && (
              <span className={`h-px flex-1 ${i < cur ? "bg-accent-300 dark:bg-accent-500/40" : "bg-zinc-200 dark:bg-zinc-800"}`} aria-hidden />
            )}
          </li>
        );
      })}
    </ol>
  );
}

function WizardFooter({
  backLabel,
  onBack,
  next,
  hint,
  busy,
  hintLoading = false,
}: {
  backLabel?: string;
  onBack: () => void;
  next: ReactNode;
  hint: string;
  busy: boolean;
  /** Show a spinner with the hint (the accounts are being listed). */
  hintLoading?: boolean;
}) {
  return (
    <div className="mt-6 flex items-center gap-3 border-t border-zinc-200/80 pt-5 dark:border-zinc-800">
      {backLabel && (
        <button type="button" className="btn-ghost" onClick={onBack} disabled={busy}>
          <ArrowLeft size={14} aria-hidden />
          {backLabel}
        </button>
      )}
      <span className="ml-auto inline-flex items-center gap-1.5 text-[12.5px] text-zinc-500 dark:text-zinc-400">
        {hintLoading && <LoaderCircle size={13} className="animate-spin" aria-hidden />}
        {hint}
      </span>
      {next}
    </div>
  );
}

// ---- Key ----

function KeyStep({
  keys,
  wizardKeys,
  selected,
  loaded,
  onSelect,
  onOpenHistory,
}: {
  keys: LocalKey[];
  wizardKeys: WizardKey[];
  selected: string;
  loaded: boolean;
  onSelect: (path: string) => void;
  onOpenHistory: () => void;
}) {
  const { hosts, results, probing, settings } = useData();
  const [now] = useState(() => new Date());
  const haveResults = Object.keys(results).length > 0;

  if (keys.length === 0) {
    return loaded ? (
      <div className="card">
        <EmptyState icon={KeyRound} title="No SSH keys found">
          rossh looks for private keys in <span className="font-mono">~/.ssh</span>. Create one with{" "}
          <span className="font-mono">ssh-keygen</span>, then rescan from the Overview.
        </EmptyState>
      </div>
    ) : (
      <div className="card flex items-center justify-center gap-2 py-16 text-[13px] text-zinc-500 dark:text-zinc-400">
        <LoaderCircle size={15} className="animate-spin" aria-hidden /> Loading your keys…
      </div>
    );
  }

  return (
    <div className="grid grid-cols-2 gap-3" role="radiogroup" aria-label="Key to rotate">
      {keys.map((k) => {
        const wk = wizardKeys.find((w) => w.privatePath === k.privatePath);
        const reason = wk ? keyBlockedReason(wk) : "";
        const disabled = reason !== "";
        const active = selected === k.privatePath;
        const age = keyAgeView(k.modTime, now, settings.reminderDays);
        const count = probing || !haveResults ? null : trustCount(k.fingerprint, hosts, results);
        return (
          <div
            key={k.privatePath}
            role="radio"
            aria-checked={active}
            aria-disabled={disabled}
            tabIndex={disabled ? -1 : 0}
            title={disabled ? reason : undefined}
            onClick={() => !disabled && onSelect(k.privatePath)}
            onKeyDown={(e) => {
              if (!disabled && (e.key === " " || e.key === "Enter")) {
                e.preventDefault();
                onSelect(k.privatePath);
              }
            }}
            className={`card relative flex gap-3.5 p-4 transition-all ${
              disabled
                ? "cursor-not-allowed opacity-60"
                : active
                  ? "cursor-pointer border-accent-500 ring-2 ring-accent-500/25 dark:border-accent-500"
                  : "cursor-pointer hover:border-zinc-300 dark:hover:border-zinc-700"
            }`}
          >
            <span
              aria-hidden
              className={`mt-0.5 flex h-[18px] w-[18px] shrink-0 items-center justify-center rounded-full border transition-colors ${
                active ? "border-accent-600 bg-accent-600 dark:border-accent-500 dark:bg-accent-500" : "border-zinc-300 dark:border-zinc-600"
              }`}
            >
              {active && <span className="h-1.5 w-1.5 rounded-full bg-white" />}
            </span>
            <div className="min-w-0 flex-1">
              <div className="flex items-center gap-2">
                <span className="truncate font-mono text-[14px] font-semibold text-zinc-900 dark:text-zinc-50">{baseName(k.privatePath)}</span>
                {age.stale && !disabled && (
                  <span className="inline-flex h-5 shrink-0 items-center rounded-full bg-amber-50 px-1.5 text-[11.5px] font-medium text-amber-800 ring-1 ring-amber-600/20 ring-inset dark:bg-amber-500/10 dark:text-amber-300 dark:ring-amber-400/20">
                    Rotation due
                  </span>
                )}
              </div>
              <div className="truncate font-mono text-[12px] text-zinc-500 dark:text-zinc-400">{tildePath(k.privatePath)}</div>
              <div className="mt-2.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[12.5px] text-zinc-600 dark:text-zinc-400">
                <span>
                  {keyTypeLabel(k.type)}
                  {k.bits > 0 && k.type === "rsa" && ` ${k.bits}`}
                </span>
                <span className="text-zinc-300 dark:text-zinc-600">·</span>
                <span>{age.label} old</span>
                <span className="text-zinc-300 dark:text-zinc-600">·</span>
                <span>{count === null ? "Checking hosts" : `On ${plural(count, "host")}`}</span>
                {k.encrypted && (
                  <span className="inline-flex items-center gap-1 text-zinc-500 dark:text-zinc-400" title="Protected by a passphrase">
                    <Lock size={11} aria-hidden /> Passphrase
                  </span>
                )}
              </div>
              {disabled && (
                <div className="mt-2.5 flex items-start gap-1.5 text-[12.5px] text-zinc-600 dark:text-zinc-400">
                  {k.hardware ? <Usb size={13} className="mt-0.5 shrink-0" aria-hidden /> : <Info size={13} className="mt-0.5 shrink-0" aria-hidden />}
                  <span>
                    {reason}
                    {reason === UNFINISHED_REASON && (
                      <button
                        type="button"
                        className="ml-1.5 font-medium text-accent-700 hover:underline dark:text-accent-400"
                        onClick={(e) => {
                          e.stopPropagation();
                          onOpenHistory();
                        }}
                      >
                        Open History
                      </button>
                    )}
                  </span>
                </div>
              )}
            </div>
          </div>
        );
      })}
    </div>
  );
}

// ---- Hosts ----

function HostsStep({
  keyName,
  picker,
  hasTargets,
  untrustedSelected,
  onAddHost,
}: {
  keyName: string;
  picker: ReactNode;
  hasTargets: boolean;
  untrustedSelected: number;
  onAddHost: () => void;
}) {
  if (!hasTargets) {
    return (
      <div className="card">
        <EmptyState
          icon={Server}
          title="No hosts yet"
          action={
            <button type="button" className="btn-primary" onClick={onAddHost}>
              Add a host
            </button>
          }
        >
          Hosts come from <span className="font-mono">~/.ssh/config</span>. You can also add servers in rossh, or add Git hosting and cloud
          accounts in Settings.
        </EmptyState>
      </div>
    );
  }
  return (
    <div className="space-y-3">
      <p className="text-[13px] text-zinc-600 dark:text-zinc-400">
        Hosts whose authorized_keys contain <span className="font-mono text-zinc-800 dark:text-zinc-200">{keyName}</span> and accounts
        whose key list holds it are selected. Aliases of the same server, unsupported hosts and accounts without this key can't be
        selected. Hosts are rotated first, then accounts.
      </p>
      {picker}
      {untrustedSelected > 0 && (
        <p className="flex items-start gap-1.5 text-[12.5px] text-zinc-500 dark:text-zinc-400">
          <Info size={13} className="mt-0.5 shrink-0" aria-hidden />
          {keyName} was not found on {plural(untrustedSelected, "selected host")}. rossh leaves such hosts untouched and marks them Unsupported.
        </p>
      )}
    </div>
  );
}

// ---- Options ----

const TYPES: { type: NewKeyType; title: string; badge?: string; body: string }[] = [
  {
    type: "ed25519",
    title: "Ed25519",
    badge: "Recommended",
    body: "Modern, fast and compact. Supported by OpenSSH 6.5 and later and by every major Git host.",
  },
  {
    type: "rsa",
    title: "RSA 4096",
    body: "For older servers and tools that don't accept Ed25519 keys yet.",
  },
];

function OptionsStep({
  localKey,
  allKeys,
  hostAliases,
  accountLabels,
  newType,
  passphrase,
  confirm,
  reason,
  reasonNote,
  onReason,
  onReasonNote,
  onType,
  onPassphrase,
  onConfirm,
  onSubmit,
}: {
  localKey: LocalKey;
  allKeys: LocalKey[];
  hostAliases: string[];
  accountLabels: string[];
  newType: NewKeyType;
  passphrase: string;
  confirm: string;
  reason: string;
  reasonNote: string;
  onReason: (v: string) => void;
  onReasonNote: (v: string) => void;
  onType: (t: NewKeyType) => void;
  onPassphrase: (v: string) => void;
  onConfirm: (v: string) => void;
  onSubmit: () => void;
}) {
  const [now] = useState(() => new Date());
  const oldName = baseName(localKey.privatePath);
  const createsFile = typeChangeCreatesNewFile(localKey.privatePath, localKey.type, newType);
  const newName = createsFile ? newKeyFileName(newType, allKeys.map((k) => k.privatePath), localKey.privatePath, now) : oldName;
  const dir = localKey.privatePath.slice(0, localKey.privatePath.length - oldName.length);
  const newPath = tildePath(dir + newName);
  const issue = passphraseIssue(passphrase, confirm);
  const showMismatch = issue !== "" && confirm.length > 0;

  return (
    <form
      className="grid grid-cols-[minmax(0,1fr)_300px] gap-5"
      onSubmit={(e) => {
        e.preventDefault();
        onSubmit();
      }}
    >
      <div className="space-y-5">
        <section className="card p-5">
          <h2 className="font-semibold text-zinc-900 dark:text-zinc-100">Key type</h2>
          <div className="mt-3 grid grid-cols-2 gap-3" role="radiogroup" aria-label="Key type">
            {TYPES.map((t) => {
              const active = newType === t.type;
              return (
                <button
                  key={t.type}
                  type="button"
                  role="radio"
                  aria-checked={active}
                  onClick={() => onType(t.type)}
                  className={`rounded-xl border p-4 text-left transition-all ${
                    active
                      ? "border-accent-500 bg-accent-50/50 ring-2 ring-accent-500/20 dark:border-accent-500 dark:bg-accent-500/[0.06]"
                      : "border-zinc-200 hover:border-zinc-300 dark:border-zinc-700 dark:hover:border-zinc-600"
                  }`}
                >
                  <span className="flex items-center gap-2">
                    <span
                      aria-hidden
                      className={`flex h-4 w-4 items-center justify-center rounded-full border ${
                        active ? "border-accent-600 bg-accent-600 dark:border-accent-500 dark:bg-accent-500" : "border-zinc-300 dark:border-zinc-600"
                      }`}
                    >
                      {active && <span className="h-1.5 w-1.5 rounded-full bg-white" />}
                    </span>
                    <span className="font-semibold text-zinc-900 dark:text-zinc-100">{t.title}</span>
                    {t.badge && (
                      <span className="rounded-full bg-emerald-50 px-1.5 py-px text-[11px] font-medium text-emerald-700 ring-1 ring-emerald-600/15 dark:bg-emerald-500/10 dark:text-emerald-300 dark:ring-emerald-400/20">
                        {t.badge}
                      </span>
                    )}
                  </span>
                  <span className="mt-1.5 block text-[12.5px] leading-snug text-zinc-500 dark:text-zinc-400">{t.body}</span>
                </button>
              );
            })}
          </div>
          <FileNote createsFile={createsFile} oldName={oldName} newName={newName} newPath={newPath} newType={newType} />
        </section>

        <section className="card p-5">
          <h2 className="font-semibold text-zinc-900 dark:text-zinc-100">Passphrase</h2>
          <p className="mt-0.5 text-[12.5px] text-zinc-500 dark:text-zinc-400">
            Recommended. A passphrase protects the new key if this computer is lost or compromised. Leave both fields empty for a key without
            one.
          </p>
          <div className="mt-3.5 grid grid-cols-2 gap-3">
            <div>
              <label htmlFor="new-passphrase" className="field-label">
                Passphrase
              </label>
              <input
                id="new-passphrase"
                type="password"
                autoComplete="new-password"
                spellCheck={false}
                className="field-input"
                value={passphrase}
                onChange={(e) => onPassphrase(e.target.value)}
              />
            </div>
            <div>
              <label htmlFor="confirm-passphrase" className="field-label">
                Confirm passphrase
              </label>
              <input
                id="confirm-passphrase"
                type="password"
                autoComplete="new-password"
                spellCheck={false}
                className={`field-input ${showMismatch ? "border-rose-400 dark:border-rose-500/70" : ""}`}
                value={confirm}
                onChange={(e) => onConfirm(e.target.value)}
                aria-invalid={showMismatch || undefined}
                aria-describedby={showMismatch ? "passphrase-error" : undefined}
              />
            </div>
          </div>
          {showMismatch ? (
            <p id="passphrase-error" className="mt-2 text-[12.5px] text-rose-600 dark:text-rose-400">
              {issue}
            </p>
          ) : (
            <p className="mt-2 text-[12px] text-zinc-400 dark:text-zinc-500">The passphrase is used once to encrypt the key. rossh never stores it.</p>
          )}
        </section>

        <section className="card p-5">
          <h2 className="font-semibold text-zinc-900 dark:text-zinc-100">
            Reason <span className="font-normal text-zinc-400 dark:text-zinc-500">(optional)</span>
          </h2>
          <p className="mt-0.5 text-[12.5px] text-zinc-500 dark:text-zinc-400">
            Recorded in History on this computer only. It is never written to your servers.
          </p>
          <div className="mt-3.5 grid grid-cols-[minmax(0,2fr)_minmax(0,3fr)] gap-3">
            <div>
              <label htmlFor="rotation-reason" className="field-label">
                Reason
              </label>
              <select id="rotation-reason" className="field-input" value={reason} onChange={(e) => onReason(e.target.value)}>
                <option value="">No reason given</option>
                {ROTATION_REASONS.map((r) => (
                  <option key={r} value={r}>
                    {r}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="rotation-reason-note" className="field-label">
                Note
              </label>
              <input
                id="rotation-reason-note"
                className="field-input"
                value={reasonNote}
                maxLength={MAX_REASON_NOTE}
                onChange={(e) => onReasonNote(e.target.value)}
                placeholder="For example, the ticket number"
              />
            </div>
          </div>
          {reasonNote.length > MAX_REASON_NOTE - 40 && (
            <p className="mt-2 text-[12px] text-zinc-400 tabular-nums dark:text-zinc-500">{MAX_REASON_NOTE - reasonNote.length} characters left</p>
          )}
        </section>
        <button type="submit" className="hidden" aria-hidden tabIndex={-1} />
      </div>

      <aside className="card h-fit p-5">
        <h2 className="text-[13px] font-semibold tracking-wide text-zinc-500 uppercase dark:text-zinc-400">Summary</h2>
        <dl className="mt-3 space-y-3 text-[13px]">
          <div>
            <dt className="text-[12px] text-zinc-500 dark:text-zinc-400">Replacing</dt>
            <dd className="font-mono text-zinc-900 dark:text-zinc-100">
              {oldName}{" "}
              <span className="font-sans text-zinc-500 dark:text-zinc-400">
                ({keyTypeLabel(localKey.type)}
                {localKey.type === "rsa" && localKey.bits > 0 ? ` ${localKey.bits}` : ""})
              </span>
            </dd>
          </div>
          <div>
            <dt className="text-[12px] text-zinc-500 dark:text-zinc-400">New key</dt>
            <dd className="font-mono text-zinc-900 dark:text-zinc-100">
              {newName}{" "}
              <span className="font-sans text-zinc-500 dark:text-zinc-400">({newType === "rsa" ? "RSA 4096" : "Ed25519"})</span>
            </dd>
          </div>
          {hostAliases.length > 0 && (
            <div>
              <dt className="text-[12px] text-zinc-500 dark:text-zinc-400">On {plural(hostAliases.length, "host")}</dt>
              <dd className="mt-1 flex flex-wrap gap-1">
                {hostAliases.map((a) => (
                  <span key={a} className="chip">
                    {a}
                  </span>
                ))}
              </dd>
            </div>
          )}
          {accountLabels.length > 0 && (
            <div>
              <dt className="text-[12px] text-zinc-500 dark:text-zinc-400">On {plural(accountLabels.length, "account")}</dt>
              <dd className="mt-1 flex flex-wrap gap-1">
                {accountLabels.map((a) => (
                  <span key={a} className="chip max-w-full truncate">
                    {a}
                  </span>
                ))}
              </dd>
            </div>
          )}
          {reason && (
            <div>
              <dt className="text-[12px] text-zinc-500 dark:text-zinc-400">Reason</dt>
              <dd className="text-zinc-900 dark:text-zinc-100">{reason}</dd>
            </div>
          )}
        </dl>
        {hostAliases.length > 0 && (
          <div className="mt-5 border-t border-zinc-100 pt-4 dark:border-zinc-800">
            <h3 className="flex items-center gap-1.5 text-[12.5px] font-medium text-zinc-700 dark:text-zinc-300">
              <ShieldCheck size={14} className="text-emerald-600 dark:text-emerald-400" aria-hidden />
              On each host, rossh will
            </h3>
            <ol className="mt-2 list-decimal space-y-1 pl-5 text-[12.5px] text-zinc-500 marker:text-zinc-400 dark:text-zinc-400">
              <li>Back up authorized_keys</li>
              <li>Add the new key</li>
              <li>Sign in again using only the new key</li>
              <li>Remove the old key once that works</li>
            </ol>
          </div>
        )}
        {accountLabels.length > 0 && (
          <div className="mt-5 border-t border-zinc-100 pt-4 dark:border-zinc-800">
            <h3 className="flex items-center gap-1.5 text-[12.5px] font-medium text-zinc-700 dark:text-zinc-300">
              <ShieldCheck size={14} className="text-emerald-600 dark:text-emerald-400" aria-hidden />
              {hostAliases.length > 0 ? "Then, on each account" : "On each account, rossh will"}
            </h3>
            <ul className="mt-2 list-disc space-y-1 pl-5 text-[12.5px] text-zinc-500 marker:text-zinc-400 dark:text-zinc-400">
              <li>Git hosting: add the new key, verify it with an SSH login, then remove the old key</li>
              <li>Cloud: replace the old key in the SSH key list (per region on AWS)</li>
            </ul>
          </div>
        )}
      </aside>
    </form>
  );
}

function FileNote({
  createsFile,
  oldName,
  newName,
  newPath,
  newType,
}: {
  createsFile: boolean;
  oldName: string;
  newName: string;
  newPath: string;
  newType: NewKeyType;
}) {
  if (!createsFile) {
    return (
      <p className="mt-3.5 flex items-start gap-1.5 text-[12.5px] text-zinc-500 dark:text-zinc-400">
        <Info size={13} className="mt-0.5 shrink-0" aria-hidden />
        When you finish, the new key replaces {oldName} in place. The file name stays the same.
      </p>
    );
  }
  const dated = newName !== `id_${newType}`;
  return (
    <div className="mt-3.5 flex items-start gap-2 rounded-lg border border-accent-200/80 bg-accent-50/60 px-3.5 py-3 text-[12.5px] text-accent-950/80 dark:border-accent-400/20 dark:bg-accent-500/[0.07] dark:text-accent-100/80">
      <Info size={14} className="mt-0.5 shrink-0 text-accent-600 dark:text-accent-400" aria-hidden />
      <span>
        This creates a new file. Because <span className="font-mono">{oldName}</span> is named after the old key type, the new key is saved as{" "}
        <span className="selectable font-mono font-medium">{newPath}</span> when you finish, and {oldName} is archived.{" "}
        {dated
          ? `The default name id_${newType} is already taken, so rossh adds IdentityFile lines to your SSH config where needed and lists every change.`
          : "OpenSSH looks for this name on its own, so your SSH config doesn't need to change."}
      </span>
    </div>
  );
}

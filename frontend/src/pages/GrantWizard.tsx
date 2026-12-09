import { useEffect, useMemo, useRef, useState } from "react";
import type { ReactNode } from "react";
import {
  ArrowLeft,
  ArrowRight,
  Check,
  ChevronDown,
  ChevronRight,
  CircleExclamationPoint,
  ClipboardPaste,
  FileKey,
  FileUp,
  Info,
  ListClock,
  LoaderCircle,
  RefreshCw,
  UserPlus,
} from "lucide-react";
import * as api from "../lib/api";
import type { GrantKey, GrantPreview, GrantPreviewHost, GrantRequest } from "../lib/api";
import { useData } from "../lib/data";
import { formatDate, keyTypeLabel, plural, shortFingerprint } from "../lib/format";
import {
  commentIssue,
  expiryIssue,
  fromIssue,
  githubLoginIssue,
  isPrivateKeyError,
  MAX_GRANT_COMMENT,
  MAX_GRANT_LABEL,
  tomorrow,
} from "../lib/grant";
import type { KeySource } from "../lib/grant";
import { useLiveJob } from "../lib/jobs";
import { useRouter } from "../lib/router";
import type { StateView } from "../lib/status";
import type { HostOption } from "../lib/wizard";
import { Checkbox, HostPicker } from "../components/HostPicker";
import { Banner, JobDetail } from "../components/JobDetail";
import { CopyButton } from "../components/KeyCard";
import { PageHeader } from "../components/Layout";
import { LineDiff } from "../components/RotationPreview";
import { StatusBadge } from "../components/StatusBadge";

type Step = "keys" | "options" | "hosts" | "preview" | "running" | "result";

const STEPS: { step: Step; label: string }[] = [
  { step: "keys", label: "Keys" },
  { step: "options", label: "Options" },
  { step: "hosts", label: "Hosts" },
  { step: "preview", label: "Preview" },
  { step: "running", label: "Grant" },
  { step: "result", label: "Result" },
];

const MAX_FILE = 256 * 1024;

const OUTCOMES: Record<string, StateView> = {
  change: { label: "Will add", tone: "progress", icon: "dot" },
  already_present: { label: "Already present", tone: "ok", icon: "check" },
  present_different: { label: "Different options", tone: "warn", icon: "alert" },
  skip: { label: "Will be skipped", tone: "muted", icon: "skip" },
  unsupported: { label: "Unsupported", tone: "muted", icon: "minus" },
  unknown: { label: "Not read", tone: "warn", icon: "shieldQuestion" },
};

/**
 * GrantWizard gives someone access to chosen hosts: their public keys come
 * from pasted text, a .pub file or a GitHub login; optional restrictions are
 * an expiry date and a from= list. The preview shows the exact line each
 * host gets; the run and its result (Retry, Rollback, Revert) are the job's
 * own view.
 */
export function GrantWizard({ hostId }: { hostId?: string }) {
  const data = useData();
  const { navigate } = useRouter();
  const [step, setStep] = useState<Step>("keys");

  // Keys.
  const [source, setSource] = useState<KeySource>("paste");
  const [pasteText, setPasteText] = useState("");
  const [login, setLogin] = useState("");
  const [importedLogin, setImportedLogin] = useState("");
  const [keySource, setKeySource] = useState<KeySource>("paste");
  const [offered, setOffered] = useState<GrantKey[]>([]);
  const [chosen, setChosen] = useState<Record<string, boolean>>({});
  const [comments, setComments] = useState<Record<string, string>>({});
  const [reading, setReading] = useState(false);
  const [keyError, setKeyError] = useState("");
  const fileInput = useRef<HTMLInputElement>(null);

  // Options.
  const now = useMemo(() => new Date(), []);
  const [expiresOn, setExpiresOn] = useState(false);
  const [expires, setExpires] = useState("");
  const [fromOn, setFromOn] = useState(false);
  const [from, setFrom] = useState("");
  const [label, setLabel] = useState("");

  // Hosts.
  const [selected, setSelected] = useState<string[]>(hostId ? [hostId] : []);

  // Run.
  const [jobId, setJobId] = useState("");
  const [starting, setStarting] = useState(false);
  const [startError, setStartError] = useState("");
  const [job, refreshJob] = useLiveJob(jobId);
  const ended = useRef(false);
  useEffect(() => {
    if (step === "running" && job && job.state !== "running" && !ended.current) {
      ended.current = true;
      setStep("result");
      void data.rescan();
    }
  }, [step, job, data]);

  const keys = offered.filter((k) => !k.problem && chosen[k.fingerprint]);
  const chosenFps = keys.map((k) => k.fingerprint);
  const commentProblems = keys.map((k) => commentIssue(comments[k.fingerprint] ?? "")).filter(Boolean);
  const expiryProblem = expiresOn ? expiryIssue(expires, now) : "";
  const fromProblem = fromOn ? fromIssue(from) : "";

  const aliasOf = (id: string) => data.hosts.find((h) => h.id === id)?.alias ?? id;
  const hostOptions: HostOption[] = useMemo(
    () =>
      data.hosts.map((h) => {
        const r = data.results[h.id];
        let blockedReason = "";
        if (h.duplicateOf) blockedReason = `Same server as ${aliasOf(h.duplicateOf)}`;
        else if (r?.unsupported) blockedReason = r.unsupported;
        else if (r && (!r.reachable || r.error)) blockedReason = `Could not connect: ${r.error || "the host is unreachable"}`;
        const has = chosenFps.length > 0 && chosenFps.every((fp) => (r?.keys ?? []).some((k) => k.fingerprint === fp));
        return {
          id: h.id,
          alias: h.alias,
          endpoint: h.endpoint,
          trusts: has,
          selectable: blockedReason === "",
          blockedReason,
          duplicateOfAlias: h.duplicateOf ? aliasOf(h.duplicateOf) : "",
        };
      }),
    [data.hosts, data.results, chosenFps.join(",")],
  );
  const selectable = new Set(hostOptions.filter((o) => o.selectable).map((o) => o.id));
  const selectedHosts = selected.filter((id) => selectable.has(id));

  const request = (): GrantRequest => ({
    keys: keys.map((k) => ({ publicKey: k.publicKey, comment: (comments[k.fingerprint] ?? "").trim() })),
    hostIds: selectedHosts,
    expires: expiresOn ? expires : "",
    from: fromOn ? from : "",
    label: label.trim(),
    source: keySource,
    githubLogin: keySource === "github" ? importedLogin : "",
  });

  // The preview is computed from the latest probe whenever the preview
  // step is shown, and again if the probe results change.
  const [preview, setPreview] = useState<{ loading: boolean; data: GrantPreview | null; error: string }>({ loading: false, data: null, error: "" });
  useEffect(() => {
    if (step !== "preview") return;
    let live = true;
    setPreview((p) => ({ ...p, loading: true, error: "" }));
    api.previewGrant(request()).then(
      (d) => live && setPreview({ loading: false, data: d, error: "" }),
      (err) => live && setPreview({ loading: false, data: null, error: api.errorMessage(err) }),
    );
    return () => {
      live = false;
    };
  }, [step, data.lastProbe]);

  const takeKeys = (ks: GrantKey[], src: KeySource, gh = "") => {
    setOffered(ks);
    setKeySource(src);
    setImportedLogin(gh);
    const usable = ks.filter((k) => !k.problem);
    setChosen(Object.fromEntries(usable.map((k) => [k.fingerprint, usable.length === 1])));
    setComments(Object.fromEntries(ks.map((k) => [k.fingerprint, k.comment])));
  };

  const failKeys = (err: unknown) => {
    const msg = api.errorMessage(err);
    // Never keep a private key on screen.
    if (isPrivateKeyError(msg)) setPasteText("");
    setKeyError(msg);
    setOffered([]);
  };

  const readPasted = async () => {
    setReading(true);
    setKeyError("");
    try {
      takeKeys(await api.parseGrantKeys(pasteText), "paste");
    } catch (err) {
      failKeys(err);
    } finally {
      setReading(false);
    }
  };

  const readFile = async (f: File | undefined) => {
    if (!f) return;
    setKeyError("");
    if (f.size > MAX_FILE) {
      setKeyError("That file is too large to be a public key file.");
      return;
    }
    setReading(true);
    try {
      takeKeys(await api.parseGrantKeys(await f.text()), "file");
    } catch (err) {
      failKeys(err);
    } finally {
      setReading(false);
      if (fileInput.current) fileInput.current.value = "";
    }
  };

  const importGitHub = async () => {
    const issue = githubLoginIssue(login);
    if (issue) {
      setKeyError(issue);
      return;
    }
    setReading(true);
    setKeyError("");
    try {
      takeKeys(await api.fetchGitHubKeys(login.trim()), "github", login.trim());
    } catch (err) {
      failKeys(err);
    } finally {
      setReading(false);
    }
  };

  const start = async () => {
    setStarting(true);
    setStartError("");
    try {
      const id = await api.startGrant(request());
      ended.current = false;
      setJobId(id);
      setStep("running");
    } catch (err) {
      setStartError(api.errorMessage(err));
    } finally {
      setStarting(false);
    }
  };

  const canAdvance =
    (step === "keys" && keys.length > 0 && commentProblems.length === 0) ||
    (step === "options" && !expiryProblem && !fromProblem) ||
    (step === "hosts" && selectedHosts.length > 0);
  const next = () => setStep(step === "keys" ? "options" : step === "options" ? "hosts" : "preview");
  const back = () => setStep(step === "preview" ? "hosts" : step === "hosts" ? "options" : "keys");

  const subtitle = {
    keys: "Whose access is this? Give their public key, a .pub file or a GitHub login.",
    options: "Optionally limit how long, and from where, the keys may sign in.",
    hosts: "Choose the servers to give access to.",
    preview: "Review the exact line each server gets before anything changes.",
    running: "Each server keeps every existing line; one line per key is added.",
    result: "Review the outcome on each server.",
  }[step];

  return (
    <>
      <PageHeader
        title="Grant access"
        subtitle={subtitle}
        actions={
          (step === "running" || step === "result") && (
            <button type="button" className="btn-ghost" onClick={() => navigate({ page: "history", jobId })}>
              <ListClock size={14} aria-hidden />
              Open in History
            </button>
          )
        }
      />

      <Stepper current={step} />

      <div className="mt-6">
        {step === "keys" && (
          <div className="space-y-5">
            <div className="inline-flex rounded-lg bg-zinc-100 p-0.5 ring-1 ring-zinc-200/80 dark:bg-zinc-800/60 dark:ring-zinc-700/60" role="tablist">
              {(
                [
                  ["paste", "Paste a key", ClipboardPaste],
                  ["file", "A .pub file", FileUp],
                  ["github", "From GitHub", UserPlus],
                ] as const
              ).map(([s, text, Icon]) => (
                <button
                  key={s}
                  type="button"
                  role="tab"
                  aria-selected={source === s}
                  onClick={() => {
                    setSource(s);
                    setKeyError("");
                  }}
                  className={`inline-flex h-7 items-center gap-1.5 rounded-md px-2.5 text-[12.5px] font-medium transition-colors ${
                    source === s
                      ? "bg-white text-zinc-900 shadow-[0_1px_2px_rgba(0,0,0,0.06)] dark:bg-zinc-700 dark:text-zinc-50"
                      : "text-zinc-600 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-100"
                  }`}
                >
                  <Icon size={13} aria-hidden />
                  {text}
                </button>
              ))}
            </div>

            <div className="card p-5">
              {source === "paste" && (
                <>
                  <label htmlFor="grant-paste" className="field-label">
                    Public key(s), one per line
                  </label>
                  <textarea
                    id="grant-paste"
                    className="field-input h-28 resize-y py-2 font-mono text-[12.5px]"
                    value={pasteText}
                    onChange={(e) => setPasteText(e.target.value)}
                    placeholder="ssh-ed25519 AAAA… name@laptop"
                    spellCheck={false}
                    autoComplete="off"
                  />
                  <div className="mt-3 flex items-center gap-3">
                    <button type="button" className="btn-primary" onClick={() => void readPasted()} disabled={reading || pasteText.trim() === ""}>
                      {reading && <LoaderCircle size={14} className="animate-spin" aria-hidden />}
                      Read keys
                    </button>
                    <span className="text-[12.5px] text-zinc-500 dark:text-zinc-400">Only public keys. A private key is refused and never kept.</span>
                  </div>
                </>
              )}
              {source === "file" && (
                <div className="flex items-center gap-3">
                  <input ref={fileInput} type="file" accept=".pub,text/plain" className="sr-only" onChange={(e) => void readFile(e.target.files?.[0])} />
                  <button type="button" className="btn-primary" onClick={() => fileInput.current?.click()} disabled={reading}>
                    {reading ? <LoaderCircle size={14} className="animate-spin" aria-hidden /> : <FileKey size={14} aria-hidden />}
                    Choose a .pub file
                  </button>
                  <span className="text-[12.5px] text-zinc-500 dark:text-zinc-400">The file is read on this computer. Nothing is uploaded.</span>
                </div>
              )}
              {source === "github" && (
                <>
                  <label htmlFor="grant-github" className="field-label">
                    GitHub login
                  </label>
                  <div className="flex gap-2">
                    <input
                      id="grant-github"
                      className="field-input font-mono text-[13px]"
                      value={login}
                      onChange={(e) => setLogin(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") void importGitHub();
                      }}
                      placeholder="octocat"
                      spellCheck={false}
                      autoComplete="off"
                    />
                    <button type="button" className="btn-primary h-9" onClick={() => void importGitHub()} disabled={reading || login.trim() === ""}>
                      {reading && <LoaderCircle size={14} className="animate-spin" aria-hidden />}
                      Import keys
                    </button>
                  </div>
                  <p className="mt-2 text-[12.5px] text-zinc-500 dark:text-zinc-400">
                    rossh asks github.com for this user&apos;s public keys only when you click Import. No token or account is used.
                  </p>
                </>
              )}
              {keyError && <p className="selectable mt-3 text-[12.5px] text-rose-700 dark:text-rose-400">{keyError}</p>}
            </div>

            {offered.length > 0 && (
              <section>
                <h2 className="mb-2 text-[13px] font-semibold tracking-wide text-zinc-500 uppercase dark:text-zinc-400">
                  {plural(offered.length, "key")} found{keySource === "github" ? ` for ${importedLogin}` : ""}
                </h2>
                <ul className="card divide-y divide-zinc-100 overflow-hidden dark:divide-zinc-800/70">
                  {offered.map((k) => {
                    const ok = !k.problem;
                    const checked = ok && !!chosen[k.fingerprint];
                    const issue = checked ? commentIssue(comments[k.fingerprint] ?? "") : "";
                    return (
                      <li key={k.fingerprint} className={`flex items-start gap-3 px-5 py-3 ${ok ? "" : "opacity-70"}`}>
                        <label className={`mt-1 ${ok ? "cursor-pointer" : "cursor-not-allowed"}`}>
                          <input
                            type="checkbox"
                            className="sr-only"
                            checked={checked}
                            disabled={!ok}
                            onChange={() => setChosen((c) => ({ ...c, [k.fingerprint]: !c[k.fingerprint] }))}
                            aria-label={`Grant ${k.comment || shortFingerprint(k.fingerprint)}`}
                          />
                          <Checkbox checked={checked} disabled={!ok} />
                        </label>
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-x-2 text-[12.5px] text-zinc-500 dark:text-zinc-400">
                            <span>
                              {keyTypeLabel(k.type)}
                              {k.bits > 0 && k.type !== "ed25519" ? ` ${k.bits}` : ""}
                            </span>
                            <span className="inline-flex items-center gap-0.5 font-mono text-zinc-700 dark:text-zinc-300" title={k.fingerprint}>
                              {shortFingerprint(k.fingerprint)}
                              <CopyButton text={k.fingerprint} label="Copy fingerprint" />
                            </span>
                          </div>
                          {ok ? (
                            <>
                              <input
                                className="field-input mt-1.5 h-8 font-mono text-[12.5px]"
                                value={comments[k.fingerprint] ?? ""}
                                maxLength={MAX_GRANT_COMMENT}
                                onChange={(e) => setComments((c) => ({ ...c, [k.fingerprint]: e.target.value }))}
                                placeholder="Comment, such as name@laptop"
                                aria-label="Comment for the added line"
                                spellCheck={false}
                              />
                              {issue && <p className="mt-1 text-[12px] text-rose-700 dark:text-rose-400">{issue}</p>}
                            </>
                          ) : (
                            <p className="mt-1 text-[12.5px] text-rose-700 dark:text-rose-400">{k.problem}</p>
                          )}
                        </div>
                      </li>
                    );
                  })}
                </ul>
              </section>
            )}
          </div>
        )}

        {step === "options" && (
          <div className="card divide-y divide-zinc-100 dark:divide-zinc-800">
            <Option
              checked={expiresOn}
              onToggle={() => setExpiresOn((v) => !v)}
              title="Expires"
              description="The key stops working at the start of this day, in each server's time zone. Servers older than OpenSSH 8.2 are skipped, so a temporary key is never added where it might not expire."
            >
              <input
                type="date"
                className="field-input h-9 w-48"
                value={expires}
                min={tomorrow(now)}
                onChange={(e) => setExpires(e.target.value)}
                aria-label="Expiry date"
              />
              {expiryProblem && <p className="mt-1 text-[12px] text-rose-700 dark:text-rose-400">{expiryProblem}</p>}
            </Option>
            <Option
              checked={fromOn}
              onToggle={() => setFromOn((v) => !v)}
              title="Only from these addresses"
              description='Comma-separated host names or addresses, with * and ? wildcards, a CIDR suffix or a leading ! to exclude (OpenSSH from="…").'
            >
              <input
                className="field-input h-9 font-mono text-[13px]"
                value={from}
                onChange={(e) => setFrom(e.target.value)}
                placeholder="10.0.0.0/8,*.example.com"
                spellCheck={false}
                aria-label="Allowed source addresses"
              />
              {fromProblem && <p className="mt-1 text-[12px] text-rose-700 dark:text-rose-400">{fromProblem}</p>}
            </Option>
            <div className="px-5 py-4">
              <label htmlFor="grant-label" className="field-label">
                Label <span className="font-normal text-zinc-400 dark:text-zinc-500">(optional)</span>
              </label>
              <input
                id="grant-label"
                className="field-input"
                value={label}
                maxLength={MAX_GRANT_LABEL}
                onChange={(e) => setLabel(e.target.value.slice(0, MAX_GRANT_LABEL))}
                placeholder="Who it is for, or a ticket number"
              />
              <p className="mt-1.5 text-[12px] text-zinc-400 dark:text-zinc-500">Recorded in History on this computer only, and shown in the Audit.</p>
            </div>
          </div>
        )}

        {step === "hosts" && (
          <HostPicker
            options={hostOptions}
            selected={selectedHosts}
            results={data.results}
            probing={data.probing}
            notes={data.notes}
            keyName={keys.length === 1 ? "this key" : "these keys"}
            trustLabel={{ has: "Already has it", lacks: "Not there yet" }}
            onToggle={(id) => setSelected((s) => (s.includes(id) ? s.filter((x) => x !== id) : [...s, id]))}
            onSelectAll={() => setSelected([...selectable])}
            onSelectNone={() => setSelected([])}
          />
        )}

        {step === "preview" && (
          <GrantPreviewStep
            loading={preview.loading}
            preview={preview.data}
            error={preview.error}
            probing={data.probing}
            onRescan={() => void data.rescan()}
          />
        )}

        {(step === "running" || step === "result") &&
          (job ? (
            <JobDetail job={job} refresh={refreshJob} />
          ) : (
            <div className="card flex items-center justify-center gap-2 py-16 text-[13px] text-zinc-500 dark:text-zinc-400">
              <LoaderCircle size={15} className="animate-spin" aria-hidden /> Preparing the grant…
            </div>
          ))}

        {startError && (
          <div className="mt-5">
            <Banner tone="error" icon={<CircleExclamationPoint size={18} aria-hidden />} title="The grant did not start">
              {startError}
            </Banner>
          </div>
        )}
      </div>

      {(step === "keys" || step === "options" || step === "hosts" || step === "preview") && (
        <div className="mt-6 flex items-center gap-3 border-t border-zinc-200/80 pt-5 dark:border-zinc-800">
          {step !== "keys" && (
            <button type="button" className="btn-ghost" onClick={back} disabled={starting}>
              <ArrowLeft size={14} aria-hidden />
              Back
            </button>
          )}
          <span className="ml-auto text-[12.5px] text-zinc-500 dark:text-zinc-400">
            {step === "keys"
              ? keys.length > 0
                ? `${plural(keys.length, "key")} selected`
                : "Read or import a key, then select it"
              : step === "hosts"
                ? selectedHosts.length > 0
                  ? `${plural(selectedHosts.length, "host")} selected`
                  : "Select at least one host"
                : step === "preview"
                  ? "Existing lines are never changed. Each host is backed up first."
                  : ""}
          </span>
          {step === "preview" ? (
            <button
              type="button"
              className="btn-primary min-w-36"
              onClick={() => void start()}
              disabled={starting || !preview.data || preview.loading}
            >
              {starting ? <LoaderCircle size={14} className="animate-spin" aria-hidden /> : <UserPlus size={14} aria-hidden />}
              {starting ? "Starting" : "Grant access"}
            </button>
          ) : (
            <button type="button" className="btn-primary min-w-28" onClick={next} disabled={!canAdvance}>
              {step === "hosts" ? "Preview changes" : "Continue"}
              <ArrowRight size={14} aria-hidden />
            </button>
          )}
        </div>
      )}

      {step === "result" && (
        <div className="mt-6 flex items-center justify-end gap-2">
          <button type="button" className="btn-secondary" onClick={() => navigate({ page: "audit" })}>
            Back to Audit
          </button>
        </div>
      )}
    </>
  );
}

function Stepper({ current }: { current: Step }) {
  const cur = STEPS.findIndex((s) => s.step === current);
  return (
    <ol className="flex items-center gap-2" aria-label="Steps">
      {STEPS.map(({ step, label }, i) => {
        const done = i < cur;
        const active = i === cur;
        return (
          <li key={step} className="flex flex-1 items-center gap-2 last:flex-none">
            <span
              aria-current={active ? "step" : undefined}
              className={`flex items-center gap-2 py-1 pr-3 pl-1 text-[13px] font-medium ${
                active ? "text-zinc-900 dark:text-zinc-50" : done ? "text-zinc-700 dark:text-zinc-300" : "text-zinc-400 dark:text-zinc-500"
              }`}
            >
              <span
                className={`flex h-6 w-6 items-center justify-center rounded-full text-[12px] font-semibold tabular-nums ring-1 ${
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
            </span>
            {i < STEPS.length - 1 && (
              <span className={`h-px flex-1 ${i < cur ? "bg-accent-300 dark:bg-accent-500/40" : "bg-zinc-200 dark:bg-zinc-800"}`} aria-hidden />
            )}
          </li>
        );
      })}
    </ol>
  );
}

function Option({
  checked,
  onToggle,
  title,
  description,
  children,
}: {
  checked: boolean;
  onToggle: () => void;
  title: string;
  description: string;
  children: ReactNode;
}) {
  return (
    <div className="px-5 py-4">
      <label className="flex cursor-pointer items-start gap-3">
        <input type="checkbox" className="sr-only" checked={checked} onChange={onToggle} />
        <span className="mt-0.5">
          <Checkbox checked={checked} disabled={false} />
        </span>
        <span className="min-w-0 flex-1">
          <span className="block font-medium text-zinc-900 dark:text-zinc-100">{title}</span>
          <span className="block text-[12.5px] text-zinc-500 dark:text-zinc-400">{description}</span>
        </span>
      </label>
      {checked && <div className="mt-3 ml-[30px]">{children}</div>}
    </div>
  );
}

function GrantPreviewStep({
  loading,
  preview,
  error,
  probing,
  onRescan,
}: {
  loading: boolean;
  preview: GrantPreview | null;
  error: string;
  probing: boolean;
  onRescan: () => void;
}) {
  if (error) {
    return (
      <Banner tone="error" icon={<CircleExclamationPoint size={18} aria-hidden />} title="Could not prepare the preview">
        {error}
      </Banner>
    );
  }
  if (!preview) {
    return (
      <div className="card flex items-center justify-center gap-2 py-16 text-[13px] text-zinc-500 dark:text-zinc-400">
        <LoaderCircle size={15} className="animate-spin" aria-hidden /> Preparing the preview…
      </div>
    );
  }
  const readAt = preview.readAt && new Date(preview.readAt).getUTCFullYear() > 1 ? formatDate(preview.readAt) : "";
  const adding = preview.hosts.filter((h) => h.outcome === "change");
  const order = [...adding, ...preview.hosts.filter((h) => h.outcome !== "change")];
  return (
    <div className={`space-y-5 transition-opacity ${loading ? "opacity-60" : ""}`}>
      <div className="flex items-center gap-3 rounded-lg border border-zinc-200/80 bg-zinc-50/70 px-4 py-2.5 text-[12.5px] text-zinc-600 dark:border-zinc-800 dark:bg-zinc-900/60 dark:text-zinc-400">
        <Info size={14} className="shrink-0" aria-hidden />
        <span className="flex-1">
          {readAt ? (
            <>
              Based on the state read at <span className="font-medium text-zinc-800 dark:text-zinc-200">{readAt}</span>.
            </>
          ) : probing ? (
            "Based on the scan that is still running."
          ) : (
            "Based on the latest scan."
          )}{" "}
          The grant reads every file and server version again when it runs.
        </span>
        <button type="button" className="btn-ghost h-7 px-2 text-[12.5px]" onClick={onRescan} disabled={probing}>
          <RefreshCw size={13} className={probing ? "animate-spin" : ""} aria-hidden />
          Rescan
        </button>
      </div>

      {preview.warnings.map((w) => (
        <Banner key={w} tone="muted" icon={<Info size={18} aria-hidden />} title="Good to know">
          {w}
        </Banner>
      ))}

      <section>
        <h2 className="mb-2 text-[13px] font-semibold tracking-wide text-zinc-500 uppercase dark:text-zinc-400">
          {preview.keys.length === 1 ? "The line" : "The lines"} added
        </h2>
        <ul className="card divide-y divide-zinc-100 overflow-hidden dark:divide-zinc-800/70">
          {preview.keys.map((k) => (
            <li key={k.fingerprint} className="flex items-start gap-2 px-4 py-2.5">
              <span className="selectable min-w-0 flex-1 font-mono text-[12px] break-all text-emerald-800 dark:text-emerald-300">{k.line}</span>
              <CopyButton text={k.line} label="Copy line" />
            </li>
          ))}
        </ul>
      </section>

      <section>
        <h2 className="mb-2.5 flex items-center gap-2 text-[13px] font-semibold tracking-wide text-zinc-500 uppercase dark:text-zinc-400">
          <FileKey size={14} aria-hidden /> authorized_keys on {plural(preview.hosts.length, "host")}
        </h2>
        <p className="mb-3 text-[12.5px] text-zinc-500 dark:text-zinc-400">
          {adding.length > 0
            ? `On ${plural(adding.length, "host")}, the line is appended after a backup, then a fresh sign-in with your own key must still work, or the line is taken out again. Other lines stay exactly as they are.`
            : "No selected host would change."}
        </p>
        <div className="space-y-2.5">
          {order.map((h) => (
            <HostPreview key={h.hostId} host={h} />
          ))}
        </div>
      </section>
    </div>
  );
}

function HostPreview({ host }: { host: GrantPreviewHost }) {
  const [open, setOpen] = useState(host.outcome === "change");
  const view = OUTCOMES[host.outcome] ?? OUTCOMES.unknown;
  const expandable = host.lines.length > 0;
  return (
    <div className="card overflow-hidden">
      <button
        type="button"
        className="flex w-full items-center gap-3 px-4 py-2.5 text-left disabled:cursor-default"
        onClick={() => setOpen((o) => !o)}
        disabled={!expandable}
        aria-expanded={expandable ? open : undefined}
      >
        <span className="w-4 shrink-0 text-zinc-400">{expandable && (open ? <ChevronDown size={15} /> : <ChevronRight size={15} />)}</span>
        <span className="min-w-0 flex-1 truncate font-medium text-zinc-900 dark:text-zinc-100">{host.alias}</span>
        {host.serverVersion && <span className="hidden truncate font-mono text-[11.5px] text-zinc-400 sm:inline dark:text-zinc-500">{host.serverVersion}</span>}
        {host.outcome === "change" && <span className="font-mono text-[12px] text-emerald-600 tabular-nums dark:text-emerald-400">+{host.added}</span>}
        <StatusBadge view={view} />
      </button>
      {host.reason && <p className="selectable -mt-1 px-11 pb-2.5 text-[12.5px] text-zinc-500 dark:text-zinc-400">{host.reason}</p>}
      {open && expandable && <LineDiff lines={host.lines} />}
    </div>
  );
}

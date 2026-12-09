import { useEffect, useState } from "react";
import { BellRing, CircleCheck, CircleExclamationPoint, LoaderCircle, SquareTerminal } from "lucide-react";
import * as api from "../lib/api";
import type { Settings as SettingsData } from "../lib/api";
import { useData } from "../lib/data";
import { PageHeader } from "../components/Layout";
import { Banner } from "../components/JobDetail";
import { SettingsSection } from "../components/SettingsSection";
import { AccountsSection } from "./SettingsAccounts";

const REMINDER_PRESETS = [
  { days: 90, label: "3 months" },
  { days: 180, label: "6 months" },
  { days: 365, label: "1 year" },
  { days: 730, label: "2 years" },
];

/**
 * Settings holds rossh's preferences. Each topic is its own section. Git
 * hosting and cloud accounts are saved on their own, outside the
 * preferences form.
 */
export function Settings() {
  const { settings, saveSettings } = useData();
  const [draft, setDraft] = useState<SettingsData>(settings);
  const [daysText, setDaysText] = useState(String(settings.reminderDays));
  const [saving, setSaving] = useState(false);
  const [status, setStatus] = useState<{ ok: boolean; text: string } | null>(null);

  // Follow the stored settings until the user starts editing.
  const [touched, setTouched] = useState(false);
  useEffect(() => {
    if (touched) return;
    setDraft(settings);
    setDaysText(String(settings.reminderDays));
  }, [settings, touched]);

  const edit = (patch: Partial<SettingsData>) => {
    setTouched(true);
    setStatus(null);
    setDraft((d) => ({ ...d, ...patch }));
  };

  const days = Number(daysText);
  const daysIssue =
    daysText.trim() === "" || !Number.isInteger(days) || days < 1 || days > api.MAX_REMINDER_DAYS
      ? `Enter a whole number of days between 1 and ${api.MAX_REMINDER_DAYS}.`
      : "";
  const templateIssue =
    draft.terminal === "custom" && !draft.terminalTemplate.includes("{ssh}") ? "The command must contain {ssh} where the ssh command goes." : "";
  const dirty =
    draft.reminderDays !== settings.reminderDays || draft.terminal !== settings.terminal || draft.terminalTemplate !== settings.terminalTemplate;

  const save = async () => {
    if (daysIssue || templateIssue) return;
    setSaving(true);
    setStatus(null);
    try {
      const saved = await saveSettings({ ...draft, reminderDays: days });
      setDraft(saved);
      setDaysText(String(saved.reminderDays));
      setTouched(false);
      setStatus({ ok: true, text: "Settings saved." });
    } catch (err) {
      setStatus({ ok: false, text: api.errorMessage(err) });
    } finally {
      setSaving(false);
    }
  };

  return (
    <>
      <PageHeader title="Settings" subtitle="Preferences are stored on this computer only." />

      <form
        className="max-w-3xl space-y-5"
        onSubmit={(e) => {
          e.preventDefault();
          void save();
        }}
      >
        <SettingsSection icon={BellRing} title="Rotation reminders" description="rossh reminds you on launch when a key is older than this, and flags it in the key health checks.">
          <div className="flex flex-wrap items-end gap-3">
            <div className="w-36">
              <label htmlFor="reminder-days" className="field-label">
                Remind after
              </label>
              <div className="relative">
                <input
                  id="reminder-days"
                  className={`field-input pr-12 tabular-nums ${daysIssue ? "border-rose-400 dark:border-rose-500/70" : ""}`}
                  inputMode="numeric"
                  value={daysText}
                  onChange={(e) => {
                    setDaysText(e.target.value);
                    const n = Number(e.target.value);
                    edit({ reminderDays: Number.isInteger(n) ? n : 0 });
                  }}
                  aria-invalid={!!daysIssue || undefined}
                />
                <span className="pointer-events-none absolute inset-y-0 right-3 flex items-center text-[12.5px] text-zinc-400">days</span>
              </div>
            </div>
            <div className="flex flex-wrap gap-1.5 pb-0.5">
              {REMINDER_PRESETS.map((p) => (
                <button
                  key={p.days}
                  type="button"
                  className={`btn h-8 border text-[12.5px] ${
                    days === p.days
                      ? "border-accent-500 bg-accent-50 text-accent-800 dark:border-accent-500 dark:bg-accent-500/10 dark:text-accent-200"
                      : "border-zinc-200 text-zinc-600 hover:bg-zinc-50 dark:border-zinc-700 dark:text-zinc-300 dark:hover:bg-zinc-800"
                  }`}
                  onClick={() => {
                    setDaysText(String(p.days));
                    edit({ reminderDays: p.days });
                  }}
                >
                  {p.label}
                </button>
              ))}
            </div>
          </div>
          {daysIssue && <p className="mt-2 text-[12.5px] text-rose-600 dark:text-rose-400">{daysIssue}</p>}
        </SettingsSection>

        <TerminalSection draft={draft} onChange={edit} issue={templateIssue} />

        {status && (
          <Banner
            tone={status.ok ? "ok" : "error"}
            icon={status.ok ? <CircleCheck size={18} aria-hidden /> : <CircleExclamationPoint size={18} aria-hidden />}
            title={status.ok ? "Saved" : "Could not save the settings"}
            onClose={() => setStatus(null)}
          >
            {status.text}
          </Banner>
        )}

        <div className="flex items-center justify-end gap-2 border-t border-zinc-200/80 pt-5 dark:border-zinc-800">
          {dirty && (
            <button
              type="button"
              className="btn-ghost"
              disabled={saving}
              onClick={() => {
                setDraft(settings);
                setDaysText(String(settings.reminderDays));
                setTouched(false);
                setStatus(null);
              }}
            >
              Discard changes
            </button>
          )}
          <button type="submit" className="btn-primary min-w-28" disabled={!dirty || saving || !!daysIssue || !!templateIssue}>
            {saving && <LoaderCircle size={14} className="animate-spin" aria-hidden />}
            Save changes
          </button>
        </div>
      </form>

      <div className="mt-8 max-w-3xl space-y-5">
        <AccountsSection kind="git" />
        <AccountsSection kind="cloud" />
      </div>
    </>
  );
}

function TerminalSection({ draft, onChange, issue }: { draft: SettingsData; onChange: (p: Partial<SettingsData>) => void; issue: string }) {
  const [named, setNamed] = useState<api.TerminalOption[]>([]);
  useEffect(() => {
    api.terminalOptions().then(setNamed, () => setNamed([]));
  }, []);
  const known = draft.terminal === "auto" || draft.terminal === "custom" || named.some((o) => o.id === draft.terminal);
  const options = [
    { id: "auto", label: "Automatic", description: "Use the system terminal.", disabled: false },
    ...named.map((o) => ({
      id: o.id,
      label: o.label,
      description: o.available ? "" : "Not found on this computer.",
      disabled: !o.available && draft.terminal !== o.id,
    })),
    ...(known || named.length === 0
      ? []
      : [{ id: draft.terminal, label: draft.terminal, description: "Not available on this system.", disabled: false }]),
    { id: "custom", label: "Custom command", description: "Run your own command. {ssh} is replaced by the quoted ssh command.", disabled: false },
  ];
  return (
    <SettingsSection icon={SquareTerminal} title="Terminal" description="Used by “Open in terminal” on the host lists. Hosts from ~/.ssh/config open as ssh <alias>, so your config and agent apply.">
      <div className="space-y-2" role="radiogroup" aria-label="Terminal">
        {options.map((o) => (
          <Choice
            key={o.id}
            active={draft.terminal === o.id}
            onSelect={() => onChange({ terminal: o.id })}
            label={o.label}
            description={o.description}
            disabled={o.disabled}
          />
        ))}
      </div>
      {draft.terminal === "custom" && (
        <div className="mt-3.5">
          <label htmlFor="terminal-template" className="field-label">
            Command
          </label>
          <input
            id="terminal-template"
            className={`field-input font-mono text-[13px] ${issue ? "border-rose-400 dark:border-rose-500/70" : ""}`}
            spellCheck={false}
            value={draft.terminalTemplate}
            placeholder="wezterm start -- {ssh}"
            onChange={(e) => onChange({ terminalTemplate: e.target.value })}
          />
          {issue ? (
            <p className="mt-2 text-[12.5px] text-rose-600 dark:text-rose-400">{issue}</p>
          ) : (
            <p className="mt-2 text-[12px] text-zinc-500 dark:text-zinc-400">
              The command runs directly, without a shell. A bare <span className="font-mono">{"{ssh}"}</span> becomes separate arguments; inside quotes,
              as in <span className="font-mono">{"sh -c '{ssh}'"}</span>, it becomes one quoted command line.
            </p>
          )}
        </div>
      )}
    </SettingsSection>
  );
}

export function Choice({ active, onSelect, label, description, disabled }: { active: boolean; onSelect: () => void; label: string; description?: string; disabled?: boolean }) {
  return (
    <button
      type="button"
      role="radio"
      aria-checked={active}
      disabled={disabled}
      onClick={onSelect}
      className={`flex w-full items-start gap-3 rounded-lg border px-3.5 py-2.5 text-left transition-colors disabled:cursor-not-allowed disabled:opacity-50 ${
        active
          ? "border-accent-500 bg-accent-50/50 ring-2 ring-accent-500/15 dark:border-accent-500 dark:bg-accent-500/[0.06]"
          : "border-zinc-200 hover:border-zinc-300 dark:border-zinc-700 dark:hover:border-zinc-600"
      }`}
    >
      <span
        aria-hidden
        className={`mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded-full border ${
          active ? "border-accent-600 bg-accent-600 dark:border-accent-500 dark:bg-accent-500" : "border-zinc-300 dark:border-zinc-600"
        }`}
      >
        {active && <span className="h-1.5 w-1.5 rounded-full bg-white" />}
      </span>
      <span className="min-w-0">
        <span className="block text-[13.5px] font-medium text-zinc-900 dark:text-zinc-100">{label}</span>
        {description && <span className="block text-[12.5px] text-zinc-500 dark:text-zinc-400">{description}</span>}
      </span>
    </button>
  );
}

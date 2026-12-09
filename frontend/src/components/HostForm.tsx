import { useMemo, useState } from "react";
import type { ChangeEvent, FormEvent, ReactNode } from "react";
import * as api from "../lib/api";
import type { Host, ManualHost } from "../lib/api";
import { Modal, ModalBody, ModalFooter } from "./Modal";

/** MANUAL_PREFIX starts the inventory ID of a host added in rossh ("manual:<ID>"). */
export const MANUAL_PREFIX = "manual:";

/** emptyHost is the starting value of the "Add host" form. */
export function emptyHost(): ManualHost {
  return { ID: "", Alias: "", HostName: "", User: "", Port: 0, IdentityFile: "", ProxyJump: "" };
}

// ---- add / edit ----

interface FormState {
  Alias: string;
  HostName: string;
  User: string;
  Port: string;
  IdentityFile: string;
  ProxyJump: string;
}

export function HostForm({
  initial,
  existingAliases,
  onClose,
  onSaved,
}: {
  initial: ManualHost;
  existingAliases: string[];
  onClose: () => void;
  onSaved: () => void;
}) {
  const isNew = initial.ID === "";
  const [f, setF] = useState<FormState>({
    Alias: initial.Alias,
    HostName: initial.HostName,
    User: initial.User,
    Port: initial.Port ? String(initial.Port) : "",
    IdentityFile: initial.IdentityFile,
    ProxyJump: initial.ProxyJump,
  });
  const [touched, setTouched] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");

  const errors = useMemo(() => validate(f, existingAliases), [f, existingAliases]);
  const set = (k: keyof FormState) => (e: ChangeEvent<HTMLInputElement>) => setF((s) => ({ ...s, [k]: e.target.value }));

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setTouched(true);
    if (Object.keys(errors).length > 0) return;
    setSaving(true);
    setError("");
    try {
      await api.saveManualHost({
        ID: initial.ID,
        Alias: f.Alias.trim(),
        HostName: f.HostName.trim(),
        User: f.User.trim(),
        Port: f.Port.trim() ? Number(f.Port.trim()) : 0,
        IdentityFile: f.IdentityFile.trim(),
        ProxyJump: f.ProxyJump.trim(),
      });
      onSaved();
    } catch (err) {
      setError(api.errorMessage(err));
      setSaving(false);
    }
  };

  const err = (k: keyof FormState) => (touched ? errors[k] : undefined);

  return (
    <Modal onClose={onClose} labelledBy="host-form-title" width="max-w-lg">
      <form onSubmit={submit} noValidate>
        <ModalBody>
          <h2 id="host-form-title" className="text-[15px] font-semibold text-zinc-900 dark:text-zinc-50">
            {isNew ? "Add host" : `Edit ${initial.Alias || initial.HostName}`}
          </h2>
          <p className="mt-1 text-[13px] text-zinc-500 dark:text-zinc-400">
            rossh stores this host on its own and does not change your SSH config.
          </p>

          <div className="mt-5 grid grid-cols-6 gap-x-3 gap-y-4">
            <Field className="col-span-6" id="hf-hostname" label="Host name" required error={err("HostName")}>
              <input id="hf-hostname" className="field-input font-mono" value={f.HostName} onChange={set("HostName")} placeholder="server.example.com" autoFocus spellCheck={false} />
            </Field>
            <Field className="col-span-3" id="hf-alias" label="Alias" error={err("Alias")} hint="Defaults to the host name">
              <input id="hf-alias" className="field-input font-mono" value={f.Alias} onChange={set("Alias")} placeholder="web-3" spellCheck={false} />
            </Field>
            <Field className="col-span-2" id="hf-user" label="User" error={err("User")}>
              <input id="hf-user" className="field-input font-mono" value={f.User} onChange={set("User")} placeholder="deploy" spellCheck={false} />
            </Field>
            <Field className="col-span-1" id="hf-port" label="Port" error={err("Port")}>
              <input id="hf-port" className="field-input font-mono" value={f.Port} onChange={set("Port")} placeholder="22" inputMode="numeric" />
            </Field>
            <Field className="col-span-6" id="hf-identity" label="Identity file" error={err("IdentityFile")}>
              <input id="hf-identity" className="field-input font-mono" value={f.IdentityFile} onChange={set("IdentityFile")} placeholder="~/.ssh/id_ed25519" spellCheck={false} />
            </Field>
            <Field className="col-span-6" id="hf-jump" label="ProxyJump" error={err("ProxyJump")} hint="A host alias or user@host:port to connect through">
              <input id="hf-jump" className="field-input font-mono" value={f.ProxyJump} onChange={set("ProxyJump")} placeholder="bastion" spellCheck={false} />
            </Field>
          </div>

          {error && (
            <p className="selectable mt-4 rounded-lg bg-rose-50 px-3 py-2 text-[12.5px] text-rose-700 dark:bg-rose-500/10 dark:text-rose-300">{error}</p>
          )}
        </ModalBody>
        <ModalFooter>
          <button type="button" className="btn-secondary" onClick={onClose}>
            Cancel
          </button>
          <button type="submit" className="btn-primary min-w-24" disabled={saving}>
            {isNew ? "Add host" : "Save changes"}
          </button>
        </ModalFooter>
      </form>
    </Modal>
  );
}

function validate(f: FormState, existingAliases: string[]): Partial<Record<keyof FormState, string>> {
  const e: Partial<Record<keyof FormState, string>> = {};
  const ws = /\s/;
  const host = f.HostName.trim();
  const alias = f.Alias.trim();
  if (!host) e.HostName = "Enter a host name or IP address.";
  else if (ws.test(host)) e.HostName = "The host name cannot contain spaces.";
  if (ws.test(alias)) e.Alias = "The alias cannot contain spaces.";
  else if ((alias || host) && existingAliases.includes(alias || host)) e.Alias = "Another host already uses this alias.";
  if (ws.test(f.User.trim())) e.User = "No spaces.";
  const port = f.Port.trim();
  if (port && (!/^\d+$/.test(port) || Number(port) < 1 || Number(port) > 65535)) e.Port = "1–65535";
  if (ws.test(f.ProxyJump.trim())) e.ProxyJump = "The ProxyJump value cannot contain spaces.";
  return e;
}

function Field({
  id,
  label,
  required,
  error,
  hint,
  className,
  children,
}: {
  id: string;
  label: string;
  required?: boolean;
  error?: string;
  hint?: string;
  className?: string;
  children: ReactNode;
}) {
  return (
    <div className={className}>
      <label htmlFor={id} className="field-label">
        {label}
        {required && <span className="ml-0.5 text-zinc-400">*</span>}
      </label>
      {children}
      {error ? (
        <p className="mt-1 text-[12px] text-rose-600 dark:text-rose-400">{error}</p>
      ) : (
        hint && <p className="mt-1 text-[12px] text-zinc-400 dark:text-zinc-500">{hint}</p>
      )}
    </div>
  );
}

// ---- delete ----

export function DeleteHost({ host, onClose, onDeleted }: { host: Host; onClose: () => void; onDeleted: () => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const confirm = async () => {
    setBusy(true);
    setError("");
    try {
      await api.deleteManualHost(host.id);
      onDeleted();
    } catch (err) {
      setError(api.errorMessage(err));
      setBusy(false);
    }
  };

  return (
    <Modal onClose={onClose} labelledBy="delete-host-title">
      <ModalBody>
        <h2 id="delete-host-title" className="text-[15px] font-semibold text-zinc-900 dark:text-zinc-50">
          Delete {host.alias}?
        </h2>
        <p className="mt-1.5 text-[13px] text-zinc-500 dark:text-zinc-400">
          This removes the host from rossh. Nothing changes on the server, and past rotations stay in History.
        </p>
        {error && <p className="selectable mt-3 text-[12.5px] text-rose-600 dark:text-rose-400">{error}</p>}
      </ModalBody>
      <ModalFooter>
        <button type="button" className="btn-secondary" onClick={onClose} autoFocus>
          Cancel
        </button>
        <button type="button" className="btn-danger" onClick={confirm} disabled={busy}>
          Delete host
        </button>
      </ModalFooter>
    </Modal>
  );
}

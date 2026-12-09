import { useState } from "react";
import type { KeyboardEvent } from "react";
import { Check, Pencil, X } from "lucide-react";
import * as api from "../lib/api";

/** NoteEditor shows a host note and edits it in place. */
export function NoteEditor({ alias, note, onSave }: { alias: string; note: string; onSave: (note: string) => Promise<void> }) {
  const [editing, setEditing] = useState(false);
  const [draft, setDraft] = useState(note);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");

  const start = () => {
    setDraft(note);
    setError("");
    setEditing(true);
  };
  const cancel = () => {
    setEditing(false);
    setError("");
  };
  const save = async () => {
    setSaving(true);
    setError("");
    try {
      await onSave(draft.trim());
      setEditing(false);
    } catch (err) {
      setError(api.errorMessage(err));
    } finally {
      setSaving(false);
    }
  };
  const onKey = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "Enter") {
      e.preventDefault();
      void save();
    } else if (e.key === "Escape") {
      e.preventDefault();
      e.stopPropagation();
      cancel();
    }
  };

  if (!editing) {
    return note ? (
      <div className="flex min-w-0 items-center gap-1">
        <span className="selectable min-w-0 truncate text-zinc-700 dark:text-zinc-300" title={note}>
          {note}
        </span>
        <button type="button" className="btn-icon -my-1 h-6 w-6 shrink-0" onClick={start} aria-label={`Edit the note for ${alias}`} title="Edit note">
          <Pencil size={12} />
        </button>
      </div>
    ) : (
      <button
        type="button"
        className="-my-0.5 text-[12.5px] text-zinc-400 transition-colors hover:text-zinc-700 dark:text-zinc-500 dark:hover:text-zinc-300"
        onClick={start}
      >
        Add a note
      </button>
    );
  }

  const left = api.MAX_NOTE_LENGTH - draft.length;
  return (
    <div className="min-w-0">
      <div className="flex items-center gap-1">
        <input
          className="field-input h-7 min-w-0 flex-1 py-0 text-[12.5px]"
          value={draft}
          maxLength={api.MAX_NOTE_LENGTH}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={onKey}
          placeholder="Requires VPN"
          aria-label={`Note for ${alias}`}
          autoFocus
          disabled={saving}
        />
        <button type="button" className="btn-icon h-7 w-7 shrink-0" onClick={() => void save()} disabled={saving} aria-label="Save note" title="Save">
          <Check size={14} />
        </button>
        <button type="button" className="btn-icon h-7 w-7 shrink-0" onClick={cancel} disabled={saving} aria-label="Cancel" title="Cancel">
          <X size={14} />
        </button>
      </div>
      {(left <= 40 || error) && (
        <p className={`mt-1 text-[11.5px] ${error ? "text-rose-600 dark:text-rose-400" : "text-zinc-400 tabular-nums dark:text-zinc-500"}`}>
          {error || `${left} characters left`}
        </p>
      )}
    </div>
  );
}

import { useState } from "react";
import { LoaderCircle, SquareTerminal } from "lucide-react";
import * as api from "../lib/api";
import { useToast } from "./Toasts";

/**
 * OpenTerminalButton opens an ssh session to a host in the user's terminal.
 * By default it is an icon button; with labelled it reads "Open in terminal".
 */
export function OpenTerminalButton({
  hostId,
  alias,
  className = "",
  labelled = false,
}: {
  hostId: string;
  alias: string;
  className?: string;
  labelled?: boolean;
}) {
  const toast = useToast();
  const [busy, setBusy] = useState(false);

  const open = async () => {
    setBusy(true);
    try {
      const r = await api.openTerminal(hostId);
      if (r.launched) {
        toast({ tone: "ok", title: `Opened ${alias} in ${r.terminal}`, body: r.command });
      } else {
        toast({ tone: "info", title: "Open in terminal", body: r.notice || r.command });
      }
    } catch (err) {
      toast({ tone: "error", title: `Could not open ${alias} in a terminal`, body: api.errorMessage(err) });
    } finally {
      setBusy(false);
    }
  };

  if (labelled) {
    return (
      <button type="button" className={`btn-secondary ${className}`} onClick={() => void open()} disabled={busy}>
        {busy ? <LoaderCircle size={14} className="animate-spin" aria-hidden /> : <SquareTerminal size={14} aria-hidden />}
        Open in terminal
      </button>
    );
  }

  return (
    <button
      type="button"
      className={`btn-icon ${className}`}
      onClick={() => void open()}
      disabled={busy}
      aria-label={`Open ${alias} in a terminal`}
      title="Open in terminal"
    >
      {busy ? <LoaderCircle size={14} className="animate-spin" /> : <SquareTerminal size={14} />}
    </button>
  );
}

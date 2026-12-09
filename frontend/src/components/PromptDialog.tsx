import { useCallback, useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { KeyRound, ShieldQuestionMark } from "lucide-react";
import * as api from "../lib/api";
import type { Prompt } from "../lib/api";
import { tildePath } from "../lib/format";
import { CopyButton } from "./KeyCard";
import { Modal, ModalBody, ModalFooter } from "./Modal";

/**
 * PromptDialog answers the backend's questions: key passphrases and unknown
 * host keys. It is mounted once for the whole app. Prompts queue up and are
 * shown one at a time; "prompt:done" closes a prompt that stopped waiting.
 */
export function PromptDialog() {
  const [queue, setQueue] = useState<Prompt[]>([]);

  useEffect(() => {
    const offPrompt = api.onEvent<Prompt>(api.EVENTS.prompt, (p) => {
      setQueue((q) => [...q.filter((x) => x.id !== p.id), p]);
    });
    const offDone = api.onEvent<string>(api.EVENTS.promptDone, (id) => {
      setQueue((q) => q.filter((x) => x.id !== id));
    });
    return () => {
      offPrompt();
      offDone();
    };
  }, []);

  const current = queue[0];
  const answer = useCallback(async (p: Prompt, accept: boolean, secret: string) => {
    setQueue((q) => q.filter((x) => x.id !== p.id));
    try {
      await api.answerPrompt(p.id, accept, secret);
    } catch {
      // The prompt already stopped waiting (for example, it was cancelled).
    }
  }, []);

  if (!current) return null;
  return current.kind === api.PromptKind.PromptHostKey ? (
    <HostKeyPrompt key={current.id} prompt={current} onAnswer={answer} />
  ) : (
    <PassphrasePrompt key={current.id} prompt={current} onAnswer={answer} />
  );
}

/** Mirrors keys.maxPassphraseAttempts in the backend. */
const MAX_PASSPHRASE_ATTEMPTS = 3;

type AnswerFn = (p: Prompt, accept: boolean, secret: string) => void;

function PassphrasePrompt({ prompt, onAnswer }: { prompt: Prompt; onAnswer: AnswerFn }) {
  const [secret, setSecret] = useState("");
  const input = useRef<HTMLInputElement>(null);
  const cancel = useCallback(() => onAnswer(prompt, false, ""), [onAnswer, prompt]);

  useEffect(() => input.current?.focus(), []);

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!secret) return;
    const s = secret;
    setSecret("");
    onAnswer(prompt, true, s);
  };

  const retry = prompt.attempt > 1;
  return (
    <Modal onClose={cancel} labelledBy="prompt-title">
      <form onSubmit={submit}>
        <ModalBody>
          <div className="flex items-start gap-4">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-accent-50 text-accent-600 ring-1 ring-accent-100 dark:bg-accent-500/10 dark:text-accent-400 dark:ring-accent-400/20">
              <KeyRound size={19} aria-hidden />
            </div>
            <div className="min-w-0 flex-1">
              <div className="flex items-center justify-between gap-3">
                <h2 id="prompt-title" className="text-[15px] font-semibold text-zinc-900 dark:text-zinc-50">
                  Unlock key
                </h2>
                <span className="rounded-full bg-zinc-100 px-2 py-0.5 text-[11.5px] font-medium text-zinc-600 tabular-nums dark:bg-zinc-800 dark:text-zinc-400">
                  Attempt {Math.max(1, prompt.attempt)} of {MAX_PASSPHRASE_ATTEMPTS}
                </span>
              </div>
              <p className="mt-1 text-[13px] text-zinc-500 dark:text-zinc-400">Enter the passphrase for this private key.</p>
              <p className="selectable mt-2 truncate font-mono text-[12.5px] text-zinc-700 dark:text-zinc-300" title={prompt.keyPath}>
                {tildePath(prompt.keyPath)}
              </p>
            </div>
          </div>
          <div className="mt-5">
            <label htmlFor="prompt-secret" className="field-label">
              Passphrase
            </label>
            <input
              ref={input}
              id="prompt-secret"
              type="password"
              autoComplete="off"
              spellCheck={false}
              className={`field-input ${retry ? "border-rose-400 dark:border-rose-500/70" : ""}`}
              value={secret}
              onChange={(e) => setSecret(e.target.value)}
              aria-invalid={retry || undefined}
              aria-describedby={retry ? "prompt-error" : undefined}
            />
            {retry && (
              <p id="prompt-error" className="mt-1.5 text-[12.5px] text-rose-600 dark:text-rose-400">
                That passphrase was incorrect. Try again.
              </p>
            )}
            <p className="mt-2 text-[12px] text-zinc-400 dark:text-zinc-500">
              The passphrase stays in memory for this session only and is never written to disk.
            </p>
          </div>
        </ModalBody>
        <ModalFooter>
          <button type="button" className="btn-secondary" onClick={cancel}>
            Cancel
          </button>
          <button type="submit" className="btn-primary min-w-20" disabled={!secret}>
            Unlock
          </button>
        </ModalFooter>
      </form>
    </Modal>
  );
}

function HostKeyPrompt({ prompt, onAnswer }: { prompt: Prompt; onAnswer: AnswerFn }) {
  const cancel = useCallback(() => onAnswer(prompt, false, ""), [onAnswer, prompt]);
  const [algo, hash] = prompt.fingerprint.startsWith("SHA256:")
    ? ["SHA256", prompt.fingerprint.slice("SHA256:".length)]
    : ["", prompt.fingerprint];

  return (
    <Modal onClose={cancel} labelledBy="prompt-title" width="max-w-lg">
      <ModalBody>
        <div className="flex items-start gap-4">
          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-amber-50 text-amber-600 ring-1 ring-amber-200 dark:bg-amber-500/10 dark:text-amber-400 dark:ring-amber-400/20">
            <ShieldQuestionMark size={19} aria-hidden />
          </div>
          <div className="min-w-0 flex-1">
            <h2 id="prompt-title" className="text-[15px] font-semibold text-zinc-900 dark:text-zinc-50">
              Unknown host key
            </h2>
            <p className="mt-1 text-[13px] text-zinc-500 dark:text-zinc-400">
              This server is not in your known_hosts file yet. Before you trust it, check that the fingerprint matches the one
              your server shows or your administrator gave you.
            </p>
          </div>
        </div>

        <dl className="mt-5 space-y-3 rounded-xl bg-zinc-50 p-4 ring-1 ring-zinc-200/70 dark:bg-zinc-950/40 dark:ring-zinc-800">
          <div>
            <dt className="text-[11.5px] font-medium text-zinc-500 dark:text-zinc-400">Host</dt>
            <dd className="selectable mt-0.5 font-mono text-[13px] text-zinc-900 dark:text-zinc-100">{prompt.host}</dd>
          </div>
          <div>
            <dt className="text-[11.5px] font-medium text-zinc-500 dark:text-zinc-400">{algo || "Fingerprint"} fingerprint</dt>
            <dd className="mt-0.5 flex items-center gap-2">
              <span className="selectable font-mono text-[13px] break-all text-zinc-900 dark:text-zinc-100">{hash}</span>
              <CopyButton text={prompt.fingerprint} label="Copy fingerprint" />
            </dd>
          </div>
        </dl>
        <p className="mt-3 text-[12px] text-zinc-400 dark:text-zinc-500">
          Trusting the host adds it to ~/.ssh/known_hosts. A key that later changes is always refused.
        </p>
      </ModalBody>
      <ModalFooter>
        <button type="button" className="btn-secondary" onClick={cancel}>
          Cancel
        </button>
        <button type="button" className="btn-primary" onClick={() => onAnswer(prompt, true, "")} autoFocus>
          Trust this host
        </button>
      </ModalFooter>
    </Modal>
  );
}

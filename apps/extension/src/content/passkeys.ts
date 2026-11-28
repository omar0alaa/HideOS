// The content script's side of passkeys (isolated world, document_start, all
// frames). It answers the page-world script's requests: asks the background
// whether HideOS should handle one, shows the prompt, and sends back the
// outcome. Requests are the page's own data (the page can post them itself),
// so nothing happens without the user's click in the prompt, and frames with
// a cross-origin ancestor are always left to the browser.

import type { ContentMessage, PasskeyBegin, PasskeyDone } from "../shared/messages";
import { CHANNEL, parsePageMessage, type BridgeMessage, type CreateRequest, type GetRequest, type Outcome } from "../shared/passkey";
import type { PasskeyCreated, PasskeySigned } from "../shared/protocol";
import { PasskeyPrompt, type PromptAction } from "./passkey-prompt";

export interface PasskeyEnv {
  win: Window;
  send(message: ContentMessage): Promise<unknown>;
  /** Whether this frame and all its ancestors are same-origin with the top page. */
  frameAllowed(): boolean;
  requireTrusted?: boolean;
  minDelayMs?: number;
  /** How often to ask whether HideOS was unlocked. */
  pollMs?: number;
  /** Tests: the prompt each flow uses, since its shadow root is closed. */
  onPrompt?: (prompt: PasskeyPrompt) => void;
}

export const POLL_MS = 1000;
/** How long "Waiting for HideOS…" lasts before Unlock HideOS can be pressed again. */
export const UNLOCK_WAIT_MS = 3 * 60_000;

const FALLBACK: Outcome = { type: "fallback" };

/** Thrown inside a flow when the page cancelled it. */
class Cancelled extends Error {}

export function startPasskeys(env: PasskeyEnv): () => void {
  const { win } = env;
  let active: { id: string; abort: AbortController } | null = null;

  const reply = (message: BridgeMessage) => win.postMessage(message, win.location.origin);

  const onMessage = (e: MessageEvent) => {
    if (e.source !== win) return;
    const msg = parsePageMessage(e.data);
    if (!msg) return;
    if (msg.dir === "cancel") {
      if (active?.id === msg.id) active.abort.abort();
      return;
    }
    reply({ channel: CHANNEL, dir: "ack", id: msg.id });
    const answer = (outcome: Outcome) => reply({ channel: CHANNEL, dir: "outcome", id: msg.id, outcome });
    if (!env.frameAllowed()) return answer(FALLBACK);
    if (active) return answer({ type: "error", name: "NotAllowedError", message: "Another passkey request is waiting in this page." });
    const abort = new AbortController();
    const flow = { id: msg.id, abort };
    active = flow;
    const run = msg.kind === "create" ? createFlow(env, msg.request, abort.signal) : getFlow(env, msg.request, abort.signal);
    void run.then((outcome) => {
      if (active === flow) active = null;
      if (!abort.signal.aborted) answer(outcome);
    });
  };

  win.addEventListener("message", onMessage);
  return () => {
    win.removeEventListener("message", onMessage);
    active?.abort.abort();
  };
}

function sleep(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    const t = setTimeout(done, ms);
    function done() {
      clearTimeout(t);
      signal.removeEventListener("abort", done);
      resolve();
    }
    signal.addEventListener("abort", done);
  });
}

/** The user's next click, or Cancelled when the page gives up. */
async function choice(prompt: PasskeyPrompt, signal: AbortSignal): Promise<PromptAction> {
  if (signal.aborted) throw new Cancelled();
  const cancelled = new Promise<never>((_, reject) => signal.addEventListener("abort", () => reject(new Cancelled()), { once: true }));
  return Promise.race([prompt.next(), cancelled]);
}

/** A flow's shared steps: asking the background, and the locked state. */
class Flow {
  readonly prompt: PasskeyPrompt;

  constructor(
    readonly env: PasskeyEnv,
    readonly signal: AbortSignal,
  ) {
    this.prompt = new PasskeyPrompt(env.win, {
      ...(env.requireTrusted === undefined ? {} : { requireTrusted: env.requireTrusted }),
      ...(env.minDelayMs === undefined ? {} : { minDelayMs: env.minDelayMs }),
    });
    env.onPrompt?.(this.prompt);
  }

  async send<T>(message: ContentMessage): Promise<T> {
    const answer = (await this.env.send(message)) as T;
    if (this.signal.aborted) throw new Cancelled();
    return answer;
  }

  /** Anything but a well-formed answer (the background refused this frame, say) is "fallback". */
  async begin(message: Extract<ContentMessage, { type: "passkey_begin" }>): Promise<PasskeyBegin> {
    const b = await this.send<Partial<PasskeyBegin> | null | undefined>(message);
    switch (b?.state) {
      case "locked":
        return typeof b.rpId === "string" ? { state: "locked", rpId: b.rpId } : { state: "fallback" };
      case "ready":
        return typeof b.rpId === "string" && Array.isArray(b.passkeys) ? { state: "ready", rpId: b.rpId, passkeys: b.passkeys } : { state: "fallback" };
      case "error":
        return { state: "error", name: b.name === "SecurityError" ? "SecurityError" : "NotAllowedError", message: String(b.message ?? "") };
      default:
        return { state: "fallback" };
    }
  }

  /** The answer to a create or get, made safe to pass to the page. */
  async finish<T>(message: ContentMessage): Promise<PasskeyDone<T>> {
    const d = await this.send<Partial<{ ok: boolean; result: T; code: string; name: string; message: string }> | null | undefined>(message);
    if (d?.ok === true && d.result) return { ok: true, result: d.result };
    const name = d?.name === "InvalidStateError" || d?.name === "SecurityError" ? d.name : "NotAllowedError";
    const text = typeof d?.message === "string" && d.message ? d.message : "HideOS couldn't finish this.";
    return { ok: false, code: typeof d?.code === "string" ? d.code : "internal", name, message: text };
  }

  /**
   * HideOS is locked: offer to unlock it, then wait until it is. Resolves
   * with the next state, or null if the user chose this device.
   */
  async unlock(begin: () => Promise<PasskeyBegin>, rpId: string, purpose: "create" | "get"): Promise<PasskeyBegin | null> {
    for (;;) {
      this.prompt.show({ kind: "locked", rpId, purpose, waiting: false });
      if ((await choice(this.prompt, this.signal)).type === "device") return null;
      // The app comes forward so the user can unlock it there.
      void this.env.send({ type: "open_app" }).catch(() => undefined);
      this.prompt.show({ kind: "locked", rpId, purpose, waiting: true });
      const clicked = choice(this.prompt, this.signal);
      let picked: PromptAction | null = null;
      clicked.then((a) => (picked = a)).catch(() => undefined);
      const until = Date.now() + UNLOCK_WAIT_MS;
      while (Date.now() < until) {
        await sleep(this.env.pollMs ?? POLL_MS, this.signal);
        if (this.signal.aborted) throw new Cancelled();
        if ((picked as PromptAction | null)?.type === "device") return null;
        const next = await begin();
        if ((picked as PromptAction | null)?.type === "device") return null;
        if (next.state !== "locked") return next;
      }
    }
  }
}

/** Runs a flow; anything unexpected before the user agreed leaves the request to the browser. */
async function guarded(flow: Flow, body: (agreed: () => void) => Promise<Outcome>): Promise<Outcome> {
  let agreed = false;
  try {
    return await body(() => (agreed = true));
  } catch (e) {
    if (e instanceof Cancelled || !agreed) return FALLBACK;
    return { type: "error", name: "NotAllowedError", message: "HideOS couldn't finish this." };
  } finally {
    flow.prompt.close();
  }
}

export function createFlow(env: PasskeyEnv, request: CreateRequest, signal: AbortSignal): Promise<Outcome> {
  const flow = new Flow(env, signal);
  const begin = () => flow.begin({ type: "passkey_begin", kind: "create", request });
  return guarded(flow, async (agreed) => {
    let state: PasskeyBegin | null = await begin();
    for (;;) {
      if (!state || state.state === "fallback") return FALLBACK;
      if (state.state === "error") return { type: "error", name: state.name, message: state.message };
      if (state.state === "locked") {
        state = await flow.unlock(begin, state.rpId, "create");
        continue;
      }
      flow.prompt.show({ kind: "save", rpName: request.rp.name, rpId: state.rpId, userName: request.user.name || request.user.displayName });
      const action = await choice(flow.prompt, signal);
      if (action.type !== "save") return FALLBACK;
      agreed();
      flow.prompt.show({ kind: "working", text: "Saving the passkey…" });
      const done = await flow.finish<PasskeyCreated>({ type: "passkey_create", request });
      if (done.ok) return { type: "created", result: done.result };
      // Locked in the meantime: unlock, then the user saves again.
      if (done.code === "locked") {
        state = { state: "locked", rpId: state.rpId };
        continue;
      }
      return { type: "error", name: done.name, message: done.message };
    }
  });
}

export function getFlow(env: PasskeyEnv, request: GetRequest, signal: AbortSignal): Promise<Outcome> {
  const flow = new Flow(env, signal);
  const begin = () => flow.begin({ type: "passkey_begin", kind: "get", request });
  return guarded(flow, async (agreed) => {
    let state: PasskeyBegin | null = await begin();
    for (;;) {
      if (!state || state.state === "fallback") return FALLBACK;
      if (state.state === "error") return { type: "error", name: state.name, message: state.message };
      if (state.state === "locked") {
        state = await flow.unlock(begin, state.rpId, "get");
        continue;
      }
      flow.prompt.show({ kind: "pick", rpId: state.rpId, passkeys: state.passkeys });
      const action = await choice(flow.prompt, signal);
      if (action.type !== "pick" || !state.passkeys.some((p) => p.id === action.id)) return FALLBACK;
      agreed();
      flow.prompt.show({ kind: "working", text: "Signing in…" });
      const done = await flow.finish<PasskeySigned>({ type: "passkey_get", id: action.id, request });
      if (done.ok) return { type: "signed", result: done.result };
      if (done.code === "locked") {
        state = { state: "locked", rpId: state.rpId };
        continue;
      }
      return { type: "error", name: done.name, message: done.message };
    }
  });
}

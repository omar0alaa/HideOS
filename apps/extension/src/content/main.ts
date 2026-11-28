// The content script's wiring, with the extension APIs injected so the whole
// thing can run under jsdom in tests. Runs in every http(s) frame, but does
// nothing at all in frames that aren't same-origin with the top page.

import type { ContentMessage, FillValue, ListValue, Reply, SaveBarInfo, TabMessage } from "../shared/messages";
import { installCapture } from "./capture";
import { formFields, type LoginForm } from "./detect";
import { fillForm } from "./fill";
import { frameAllowed, isTopFrame, type FrameLike } from "./frames";
import { InlineUi } from "./inline";
import { SaveBar, type BarAction } from "./savebar";
import { Scanner } from "./scanner";
import { isVisible } from "./visibility";

export interface ContentEnv {
  win: Window;
  send(message: ContentMessage): Promise<unknown>;
  /** Registers the handler for background -> content messages; returns an unsubscribe. */
  listen(handler: (message: TabMessage) => Promise<unknown> | unknown): () => void;
  requireTrusted?: boolean;
  scanIntervalMs?: number;
}

export interface ContentInstance {
  stop(): void;
  scanner: Scanner;
  ui: InlineUi;
  bar: SaveBar | null;
}

const FILLABLE = new Set(["login", "password_only", "username_only"]);

function fillable(form: LoginForm): boolean {
  return FILLABLE.has(form.step) && formFields(form).some((f) => isVisible(f));
}

/** The form to fill for the popup / shortcut: the focused one, else the first fillable one. */
export function chooseForm(forms: LoginForm[], active: Element | null): LoginForm | null {
  const candidates = forms.filter(fillable);
  if (active) {
    const focused = candidates.find((f) => f.container.contains(active) || formFields(f).includes(active as HTMLInputElement));
    if (focused) return focused;
  }
  return candidates.find((f) => f.step === "login") ?? candidates[0] ?? null;
}

export function startContent(env: ContentEnv): ContentInstance | null {
  const { win } = env;
  if (!frameAllowed(win as unknown as FrameLike)) return null;
  const doc = win.document;
  const top = isTopFrame(win as unknown as FrameLike);
  let stopped = false;
  const cleanups: (() => void)[] = [];

  const send = async <T>(message: ContentMessage): Promise<T> => {
    try {
      return (await env.send(message)) as T;
    } catch (e) {
      // The extension was reloaded or removed: this script is orphaned.
      if (/context invalidated/i.test(String(e))) instance.stop();
      throw e;
    }
  };

  const failReply = (message: string): Extract<Reply<never>, { ok: false }> => ({
    ok: false,
    error: { code: "internal", message },
    status: { kind: "checking" },
  });

  const ui = new InlineUi(doc, {
    list: () => send<Reply<ListValue>>({ type: "list" }).catch(() => failReply("the extension was reloaded")),
    pick: async (form, id) => {
      const reply = await send<Reply<FillValue>>({ type: "fill", id }).catch(() => null);
      if (!reply) return { ok: false, code: "internal", message: "the extension was reloaded" };
      if (!reply.ok) return { ok: false, code: String(reply.error.code), message: reply.error.message };
      return { ok: true, filled: fillForm(form, reply.value) };
    },
    openApp: () => void send({ type: "open_app" }).catch(() => undefined),
    requireTrusted: env.requireTrusted ?? true,
  });

  const bar = top
    ? new SaveBar(
        doc,
        async (action: BarAction) => {
          const reply = await send<Reply<unknown>>({ type: "save_bar", action }).catch(() => null);
          if (!reply) return { ok: false, message: "The extension was reloaded." };
          return reply.ok ? { ok: true } : { ok: false, message: reply.error.message };
        },
        env.requireTrusted ?? true,
      )
    : null;

  // Starts false so that pages without a login form send nothing at all.
  let reportedHasLogin = false;
  const report = (forms: LoginForm[], focused: boolean) => {
    const hasLogin = forms.some(fillable);
    if (!focused && hasLogin === reportedHasLogin) return;
    reportedHasLogin = hasLogin;
    void send({ type: "frame_state", hasLogin, focused }).catch(() => undefined);
  };

  const scanner = new Scanner(doc, {
    intervalMs: env.scanIntervalMs,
    isOwnNode: (n) => ui.isOwnNode(n) || (bar?.isOwnNode(n) ?? false),
    onChange: (forms) => {
      ui.setForms(forms);
      report(forms, false);
    },
  });

  const currentForms = () => {
    const forms = scanner.forms;
    return forms.length > 0 && forms.every((f) => f.container.isConnected) ? forms : scanner.scanNow();
  };

  cleanups.push(
    installCapture(doc, {
      forms: currentForms,
      requireTrusted: env.requireTrusted ?? true,
      emit: (event) => {
        if (event.kind === "capture") {
          void send({ type: "capture", ...event.login }).catch(() => undefined);
        } else {
          void send({ type: "remember_username", username: event.username }).catch(() => undefined);
        }
      },
    }),
  );

  let lastFocusReport = 0;
  const onFocus = (e: Event) => {
    const t = e.target;
    if (!(t instanceof HTMLInputElement)) return;
    if (!scanner.forms.some((f) => formFields(f).includes(t))) {
      if (t.type === "password" || t.type === "email" || t.type === "text") scanner.schedule();
      return;
    }
    const now = Date.now();
    if (now - lastFocusReport < 1000) return;
    lastFocusReport = now;
    report(scanner.forms, true);
  };
  doc.addEventListener("focusin", onFocus, true);
  cleanups.push(() => doc.removeEventListener("focusin", onFocus, true));

  cleanups.push(
    env.listen((message) => {
      switch (message.type) {
        case "do_fill": {
          if (message.origin !== win.location.origin) return { filled: false };
          const form = chooseForm(scanner.scanNow(), doc.activeElement);
          return { filled: form ? fillForm(form, message) : false };
        }
        case "show_save_bar":
          bar?.show(message.info);
          return { shown: bar !== null };
        case "hide_save_bar":
          bar?.hide();
          return { hidden: true };
        default:
          return undefined;
      }
    }),
  );

  scanner.start();

  if (top) {
    // A login submitted on the previous page: offer the save bar here.
    void send<SaveBarInfo | null>({ type: "pending_save" })
      .then((info) => {
        if (info && !stopped) bar?.show(info);
      })
      .catch(() => undefined);
  }

  const instance: ContentInstance = {
    scanner,
    ui,
    bar,
    stop() {
      if (stopped) return;
      stopped = true;
      scanner.stop();
      ui.destroy();
      bar?.hide();
      for (const c of cleanups) c();
    },
  };
  return instance;
}

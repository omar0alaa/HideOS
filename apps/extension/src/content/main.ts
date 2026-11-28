// The content script's wiring, with the extension APIs injected so the whole
// thing can run under jsdom in tests. Runs in every http(s) frame, but does
// nothing at all in frames that aren't same-origin with the top page.

import type {
  CardListValue,
  CardValues,
  ContentMessage,
  Features,
  FillValue,
  IdentityListValue,
  IdentityValues,
  ListValue,
  Reply,
  SaveBarInfo,
  TabMessage,
} from "../shared/messages";
import { installCapture } from "./capture";
import { formFields, type LoginForm } from "./detect";
import { fillForm } from "./fill";
import { fillCard, fillIdentity, fillNewPassword, fillOtp } from "./formfill";
import type { PageForms } from "./forms";
import { frameAllowed, isTopFrame, type FrameLike } from "./frames";
import { InlineUi, loginTargets, type IconTarget, type PickResult } from "./inline";
import { SaveBar, type BarAction } from "./savebar";
import { Scanner } from "./scanner";
import { isVisible } from "./visibility";

/** What the in-page UI says after a login fill when HideOS copied the 2FA code. */
export const CODE_COPIED = "2FA code copied";
/** How often to ask again what the app fills, after it said "nothing" (it may have been updated or started). */
const FEATURES_RETRY_MS = 15_000;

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

  const listOf = <T>(message: ContentMessage) => send<Reply<T>>(message).catch(() => failReply("the extension was reloaded"));
  /** Asks the background for values, then fills them with `use`, which says whether anything was filled. */
  const fillWith = async <T>(message: ContentMessage, use: (value: T) => boolean, notice?: (value: T) => string | undefined): Promise<PickResult> => {
    const reply = await send<Reply<T>>(message).catch(() => null);
    if (!reply) return { ok: false, code: "internal", message: "the extension was reloaded" };
    if (!reply.ok) return { ok: false, code: String(reply.error.code), message: reply.error.message };
    const filled = use(reply.value);
    const said = filled ? notice?.(reply.value) : undefined;
    return said ? { ok: true, filled, notice: said } : { ok: true, filled };
  };

  const ui = new InlineUi(doc, {
    list: () => listOf<ListValue>({ type: "list" }),
    pick: (form, id) =>
      fillWith<FillValue>(
        { type: "fill", id },
        (v) => fillForm(form, v),
        (v) => (v.totpCopied ? CODE_COPIED : undefined),
      ),
    openApp: () => void send({ type: "open_app" }).catch(() => undefined),
    generate: (form) => fillWith<{ password: string }>({ type: "generate" }, (v) => fillNewPassword(form, v.password)),
    totpList: () => listOf<ListValue>({ type: "totp_list" }),
    totpPick: (otp, id) => fillWith<{ code: string }>({ type: "totp_fill", id }, (v) => fillOtp(otp, v.code)),
    cardList: () => listOf<CardListValue>({ type: "card_list" }),
    cardPick: (form, id) => fillWith<CardValues>({ type: "card_fill", id }, (v) => fillCard(form, v) > 0),
    identityList: () => listOf<IdentityListValue>({ type: "identity_list" }),
    identityPick: (form, id) => fillWith<IdentityValues>({ type: "identity_fill", id }, (v) => fillIdentity(form, v) > 0),
    requireTrusted: env.requireTrusted ?? true,
  });

  // What the app fills besides logins: asked once a page has something for it.
  let features: Features | null = null;
  let featuresAt = 0;
  let asking = false;
  const https = win.location.protocol === "https:";
  const wanted = (page: PageForms) => page.otp.length > 0 || (https && page.cards.length > 0) || page.identities.length > 0;
  const askFeatures = (page: PageForms) => {
    if (asking || !wanted(page)) return;
    const none = features !== null && !features.totp && !features.cards && !features.identities;
    if (features !== null && !(none && Date.now() - featuresAt > FEATURES_RETRY_MS)) return;
    asking = true;
    featuresAt = Date.now();
    void send<Features | null>({ type: "features" })
      .then((f) => {
        features = { totp: f?.totp === true, cards: f?.cards === true, identities: f?.identities === true };
        if (!stopped) applyTargets();
      })
      .catch(() => undefined)
      .finally(() => (asking = false));
  };

  /** Icons for logins, sign-up passwords, and whatever else the app fills. */
  const applyTargets = () => {
    const targets = loginTargets(scanner.forms);
    for (const form of scanner.forms) {
      if ((form.step === "signup" || form.step === "change") && form.password && !targets.has(form.password)) {
        targets.set(form.password, { kind: "new_password", form });
      }
    }
    const page = scanner.page;
    const add = (el: Element, target: IconTarget) => {
      if (el instanceof (win as typeof window).HTMLInputElement && !targets.has(el)) targets.set(el, target);
    };
    if (features?.totp) for (const otp of page.otp) add(otp.field, { kind: "otp", otp });
    // Cards only on https pages (the background and the app check again).
    if (features?.cards && https) for (const form of page.cards) for (const f of form.fields) add(f.el, { kind: "card", form });
    if (features?.identities) for (const form of page.identities) for (const f of form.fields) add(f.el, { kind: "identity", form });
    ui.setTargets(targets);
    askFeatures(page);
  };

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
      applyTargets();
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
          const filled = form ? fillForm(form, message) : false;
          const field = form?.password ?? form?.username;
          if (filled && message.notice && field) ui.flash(field, message.notice);
          return { filled };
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

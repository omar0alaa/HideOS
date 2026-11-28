// HideOS's in-page passkey prompt: "Save a passkey for GitHub (github.com) in
// HideOS?", the list of passkeys to sign in with, or "Unlock HideOS". It is
// the user's consent, so it lives in a closed shadow root (the page can't
// read the user names in it or reach its buttons), and a click only counts
// if the browser marks it trusted, the page isn't covering or fading the
// prompt (clickguard.ts), and the prompt has been on screen long enough that
// a click meant for the page can't land on it.

import { logo as logoMark } from "../shared/logo";
import type { PasskeyMatch } from "../shared/protocol";
import { uiIntact } from "./clickguard";
import { PASSKEY_CSS } from "./ui-style";

export type PromptView =
  | { kind: "save"; rpName: string; rpId: string; userName: string }
  | { kind: "pick"; rpId: string; passkeys: PasskeyMatch[] }
  | { kind: "locked"; rpId: string; purpose: "create" | "get"; waiting: boolean }
  | { kind: "working"; text: string };

export type PromptAction = { type: "save" } | { type: "pick"; id: string } | { type: "unlock" } | { type: "device" };

export interface PromptOptions {
  /** Tests turn this off; jsdom events are never trusted and have no layout. */
  requireTrusted?: boolean;
  /** Clicks this soon after the prompt (or its content) appears are ignored. */
  minDelayMs?: number;
  now?: () => number;
}

/** Long enough that a click aimed at the page can't land on a prompt that just appeared. */
export const MIN_DELAY_MS = 500;
const DEVICE = "Use this device instead";

const HOST_STYLE = [
  "all: initial",
  "position: fixed",
  "top: 0",
  "left: 0",
  "width: 0",
  "height: 0",
  "margin: 0",
  "padding: 0",
  "border: 0",
  "display: block",
  "visibility: visible",
  "opacity: 1",
  "overflow: visible",
  "pointer-events: none",
  "z-index: 2147483647",
  "transform: none",
]
  .map((d) => `${d} !important`)
  .join("; ");

/** The prompt's question for a view. */
export function promptQuestion(view: PromptView): string {
  switch (view.kind) {
    case "save": {
      const site = view.rpName && view.rpName.toLowerCase() !== view.rpId ? `${view.rpName} (${view.rpId})` : view.rpId;
      return `Save a passkey for ${site} in HideOS?`;
    }
    case "pick":
      return "Sign in with a passkey from HideOS?";
    case "locked":
      return "HideOS is locked";
    case "working":
      return view.text;
  }
}

export class PasskeyPrompt {
  private host: HTMLElement | null = null;
  private card: HTMLDivElement | null = null;
  private shownAt = 0;
  private waiter: ((action: PromptAction) => void) | null = null;
  private pending: Promise<PromptAction> | null = null;
  private observer: MutationObserver | null = null;
  private readonly now: () => number;

  constructor(
    private readonly win: Window,
    private readonly opts: PromptOptions = {},
  ) {
    this.now = opts.now ?? (() => Date.now());
  }

  private get doc(): Document {
    return this.win.document;
  }

  get open(): boolean {
    return this.host !== null && this.host.isConnected;
  }

  /** The next button the user clicks, for as long as the prompt is open. */
  next(): Promise<PromptAction> {
    this.pending ??= new Promise<PromptAction>((resolve) => {
      this.waiter = resolve;
    });
    return this.pending;
  }

  show(view: PromptView): void {
    const d = this.doc;
    this.ensureHost();
    const card = this.card!;
    card.replaceChildren();
    this.shownAt = this.now();

    const logo = d.createElement("div");
    logo.className = "logo";
    logo.append(logoMark(d, 28, "pk"));
    const text = d.createElement("div");
    text.className = "text";
    const q = d.createElement("div");
    q.className = "q";
    q.textContent = promptQuestion(view);
    text.append(q);
    const sub = d.createElement("div");
    sub.className = "sub";
    card.append(logo, text);
    const actions = d.createElement("div");
    actions.className = "actions";

    switch (view.kind) {
      case "save":
        sub.textContent = view.userName;
        actions.append(this.button("Save", "btn primary", { type: "save" }), this.button(DEVICE, "btn ghost", { type: "device" }));
        break;
      case "pick": {
        sub.textContent = view.rpId;
        const list = d.createElement("div");
        list.className = "list";
        list.setAttribute("role", "list");
        for (const p of view.passkeys) list.append(this.item(p));
        card.append(list);
        actions.append(this.button(DEVICE, "btn link", { type: "device" }));
        break;
      }
      case "locked": {
        sub.textContent = view.purpose === "create" ? `Unlock it to save a passkey for ${view.rpId}.` : `Unlock it to sign in to ${view.rpId}.`;
        const unlock = this.button(view.waiting ? "Waiting for HideOS…" : "Unlock HideOS", "btn primary", { type: "unlock" });
        unlock.disabled = view.waiting;
        actions.append(unlock, this.button(DEVICE, "btn ghost", { type: "device" }));
        break;
      }
      case "working":
        break;
    }
    if (sub.textContent) text.append(sub);
    if (actions.childElementCount) card.append(actions);
  }

  /** A line under the buttons, e.g. why HideOS couldn't do it. */
  error(message: string): void {
    if (!this.card) return;
    let err = this.card.querySelector<HTMLDivElement>(".err");
    if (!err) {
      err = this.doc.createElement("div");
      err.className = "err";
      err.setAttribute("role", "alert");
      this.card.append(err);
    }
    err.textContent = message;
  }

  close(): void {
    this.observer?.disconnect();
    this.observer = null;
    this.host?.remove();
    this.host = null;
    this.card = null;
  }

  /** For tests: click a button by its label. The shadow root is closed, so this is the only way in. */
  clickForTest(label: string): void {
    const b = [...(this.card?.querySelectorAll("button") ?? [])].find((x) => x.textContent === label || x.dataset.label === label);
    b?.click();
  }

  /** For tests: the prompt's text. */
  textForTest(): string {
    return this.card?.textContent ?? "";
  }

  private ensureHost(): void {
    if (this.host?.isConnected) return;
    const d = this.doc;
    if (!this.host) {
      const host = d.createElement("hideos-passkey");
      host.setAttribute("style", HOST_STYLE);
      const root = host.attachShadow({ mode: "closed" });
      const style = d.createElement("style");
      style.textContent = PASSKEY_CSS;
      const card = d.createElement("div");
      card.className = "bar theme";
      card.setAttribute("role", "dialog");
      card.setAttribute("aria-label", "HideOS passkey");
      root.append(style, card);
      this.host = host;
      this.card = card;
    }
    // On <html>, and the last thing in it: later elements would paint on top.
    d.documentElement.append(this.host);
    if (typeof MutationObserver === "function" && !this.observer) {
      this.observer = new MutationObserver(() => {
        if (this.host?.isConnected && this.host.nextElementSibling) d.documentElement.append(this.host);
      });
      this.observer.observe(d.documentElement, { childList: true });
    }
  }

  private button(label: string, cls: string, action: PromptAction): HTMLButtonElement {
    const b = this.doc.createElement("button");
    b.type = "button";
    b.className = cls;
    b.textContent = label;
    b.addEventListener("click", (e) => this.act(e, b, action));
    return b;
  }

  private item(p: PasskeyMatch): HTMLButtonElement {
    const d = this.doc;
    const b = d.createElement("button");
    b.type = "button";
    b.className = "item";
    b.setAttribute("role", "listitem");
    b.dataset.label = p.userName;
    const avatar = d.createElement("span");
    avatar.className = "avatar";
    avatar.textContent = (p.userName || p.userDisplayName || "?").trim().charAt(0).toUpperCase() || "?";
    const lines = d.createElement("span");
    lines.className = "lines";
    const title = d.createElement("span");
    title.className = "title";
    title.textContent = p.userName || p.userDisplayName || "Passkey";
    lines.append(title);
    if (p.userDisplayName && p.userDisplayName !== p.userName) {
      const user = d.createElement("span");
      user.className = "user";
      user.textContent = p.userDisplayName;
      lines.append(user);
    }
    b.append(avatar, lines);
    b.addEventListener("click", (e) => this.act(e, b, { type: "pick", id: p.id }));
    return b;
  }

  /** A click counts only if it's the user's own, on a prompt the page can't be hiding. */
  private act(e: Event, target: Element, action: PromptAction): void {
    const strict = this.opts.requireTrusted !== false;
    if (strict && !e.isTrusted) return;
    if (this.now() - this.shownAt < (this.opts.minDelayMs ?? MIN_DELAY_MS)) return;
    if (strict && !uiIntact(this.win, this.doc, this.host, target)) return;
    const waiter = this.waiter;
    this.waiter = null;
    this.pending = null;
    waiter?.(action);
  }
}

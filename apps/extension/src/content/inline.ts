// The inline HideOS icon in form fields and its dropdown: matching logins in
// login fields, "Use a strong password" in sign-up fields, 2FA codes in
// one-time-code fields, cards in payment forms and identities in address
// forms.
//
// Everything lives in one host element attached to <html> with a *closed*
// shadow root: the page can't read what's listed in it, restyle it, or
// reach its buttons to click them programmatically (and clicks must be
// trusted anyway). The host is a zero-size fixed layer; icons are positioned
// over the right edge of each field and follow it on scroll and resize.
// Filling happens only when the user picks something here.

import type { CardListValue, IdentityListValue, ListValue, Reply } from "../shared/messages";
import { logo } from "../shared/logo";
import { uiIntact } from "./clickguard";
import { iconFields, type LoginForm } from "./detect";
import type { CardForm, IdentityForm, OtpField } from "./forms";
import { brandName } from "./split";
import { INLINE_CSS } from "./ui-style";
import { isVisible } from "./visibility";

/** How a pick ended: filled (or nothing to fill), or HideOS's error. `notice`: say this before closing. */
export type PickResult = { ok: true; filled: boolean; notice?: string } | { ok: false; code: string; message: string };

/** What a field's icon offers. */
export type IconTarget =
  | { kind: "login"; form: LoginForm }
  /** A sign-up or change-password form's new password. */
  | { kind: "new_password"; form: LoginForm }
  | { kind: "otp"; otp: OtpField }
  | { kind: "card"; form: CardForm }
  | { kind: "identity"; form: IdentityForm };

export interface InlineCallbacks {
  list(): Promise<Reply<ListValue>>;
  pick(form: LoginForm, id: string): Promise<PickResult>;
  openApp(): void;
  generate?(form: LoginForm): Promise<PickResult>;
  totpList?(): Promise<Reply<ListValue>>;
  totpPick?(otp: OtpField, id: string): Promise<PickResult>;
  cardList?(): Promise<Reply<CardListValue>>;
  cardPick?(form: CardForm, id: string): Promise<PickResult>;
  identityList?(): Promise<Reply<IdentityListValue>>;
  identityPick?(form: IdentityForm, id: string): Promise<PickResult>;
  /** Tests turn this off; jsdom events are never trusted. */
  requireTrusted?: boolean;
}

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

const ICON = 18;
const MIN_FIELD_WIDTH = 90;
/** A fill that takes longer than this is probably waiting for approval in HideOS. */
const APPROVAL_HINT_MS = 700;
/** How long a notice ("2FA code copied") stays. */
const NOTICE_MS = 2500;

interface IconEntry {
  button: HTMLButtonElement;
  target: IconTarget;
  /** Sits just right of the field (the last box of a split code field). */
  outside: boolean;
}

/** One row of the dropdown. */
interface MenuItem {
  id: string;
  title: string;
  sub: string;
  avatar: string;
  needsApproval?: boolean;
}

type Loaded = { ok: true; items: MenuItem[]; empty: string } | { ok: false; reply: Extract<Reply<unknown>, { ok: false }> };

/** What the dropdown does for one kind of field. */
interface MenuSpec {
  /** "login", "card", …: for messages. */
  noun: string;
  loading: string;
  load(): Promise<Loaded>;
  pick(id: string): Promise<PickResult>;
  /** Shown while HideOS may be asking the user; null where it never asks. */
  waiting: string | null;
}

export function errorText(reply: Extract<Reply<unknown>, { ok: false }>, noun = "login"): { text: string; openApp: boolean } {
  switch (reply.error.code) {
    case "locked":
      return { text: `HideOS is locked. Unlock it to fill this ${noun}.`, openApp: true };
    case "unpaired":
      return { text: "This browser isn't paired with HideOS yet. Click the HideOS button in the toolbar to pair it.", openApp: false };
    case "disabled":
      return { text: "The browser extension is turned off in HideOS (Settings, Browser).", openApp: true };
    case "app_not_running":
      return reply.error.detail === "host_missing"
        ? { text: "The HideOS browser helper isn't set up. In HideOS, open Settings, Browser, Repair.", openApp: false }
        : { text: "HideOS isn't running. Start it, then try again.", openApp: false };
    default:
      return { text: `Couldn't get ${noun === "2FA code" ? "2FA codes" : `${noun}s`} from HideOS (${reply.error.message}).`, openApp: false };
  }
}

/** What the menu says when a pick wasn't filled. */
export function pickErrorText(code: string, message: string, noun = "login"): { text: string; openApp: boolean } {
  switch (code) {
    case "denied":
      return { text: "Filling was denied in HideOS.", openApp: false };
    case "timeout":
      return { text: "Nobody answered in HideOS in time. Try again.", openApp: false };
    case "locked":
    case "unpaired":
    case "disabled":
    case "app_not_running":
      return errorText({ ok: false, error: { code, message }, status: { kind: "checking" } }, noun);
    default:
      return { text: `Couldn't fill this ${noun} (${message}).`, openApp: false };
  }
}

const initial = (s: string) => (s || "?").trim().charAt(0).toUpperCase() || "?";

export class InlineUi {
  private host: HTMLElement | null = null;
  private root: ShadowRoot | null = null;
  private layer: HTMLDivElement | null = null;
  private readonly icons = new Map<HTMLInputElement, IconEntry>();
  private menu: { el: HTMLDivElement; field: HTMLInputElement } | null = null;
  private frame = 0;
  private interval: ReturnType<typeof setInterval> | null = null;
  private readonly resizeObserver: ResizeObserver | null;
  private readonly win: Window;

  constructor(
    private readonly doc: Document,
    private readonly cb: InlineCallbacks,
  ) {
    this.win = doc.defaultView!;
    this.resizeObserver = typeof ResizeObserver === "function" ? new ResizeObserver(() => this.schedule()) : null;
    this.win.addEventListener("scroll", this.schedule, { capture: true, passive: true });
    this.win.addEventListener("resize", this.schedule, { passive: true });
    doc.addEventListener("mousedown", this.onOutside, true);
    doc.addEventListener("keydown", this.onKey, true);
  }

  /** True for our host element (so the scanner can ignore our own mutations). */
  isOwnNode = (node: Node): boolean => node === this.host || (this.host !== null && this.host.contains(node));

  /** The host element, for tests. Its shadow root is closed: host.shadowRoot is null. */
  get hostElement(): HTMLElement | null {
    return this.host;
  }

  /** Icons for login forms only. */
  setForms(forms: LoginForm[]): void {
    this.setTargets(loginTargets(forms));
  }

  /** Puts an icon in each field of `targets` and removes the others. */
  setTargets(targets: Map<HTMLInputElement, IconTarget>): void {
    for (const [field, entry] of this.icons) {
      if (!targets.has(field)) {
        entry.button.remove();
        this.resizeObserver?.unobserve(field);
        this.icons.delete(field);
        if (this.menu?.field === field) this.closeMenu();
      }
    }
    for (const [field, target] of targets) {
      const outside = target.kind === "otp" && target.otp.boxes.length > 1;
      const existing = this.icons.get(field);
      if (existing) {
        existing.target = target;
        existing.outside = outside;
        continue;
      }
      this.ensureHost();
      const button = this.doc.createElement("button");
      button.className = "icon";
      button.type = "button";
      button.tabIndex = -1;
      button.title = "Fill with HideOS";
      button.setAttribute("aria-label", "Fill with HideOS");
      button.append(logo(this.doc, ICON, `g${this.icons.size}`));
      // Keep focus in the field when the icon is pressed.
      button.addEventListener("mousedown", (e) => e.preventDefault());
      button.addEventListener("click", (e) => {
        if (!this.trusted(e)) return;
        e.preventDefault();
        e.stopPropagation();
        const entry = this.icons.get(field);
        if (!entry || !this.uiIntact(button)) return;
        if (this.menu?.field === field) this.closeMenu();
        else void this.openMenu(field, entry.target);
      });
      this.layer!.append(button);
      this.icons.set(field, { button, target, outside });
      this.resizeObserver?.observe(field);
    }

    if (this.icons.size > 0 && !this.interval) {
      // Fallback for layout shifts that fire no scroll/resize/mutation.
      this.interval = setInterval(() => {
        if (this.doc.visibilityState !== "hidden") this.schedule();
      }, 1000);
    } else if (this.icons.size === 0 && this.interval) {
      clearInterval(this.interval);
      this.interval = null;
    }
    this.position();
  }

  destroy(): void {
    this.win.removeEventListener("scroll", this.schedule, { capture: true });
    this.win.removeEventListener("resize", this.schedule);
    this.doc.removeEventListener("mousedown", this.onOutside, true);
    this.doc.removeEventListener("keydown", this.onKey, true);
    this.resizeObserver?.disconnect();
    if (this.interval) clearInterval(this.interval);
    if (this.frame && typeof this.win.cancelAnimationFrame === "function") this.win.cancelAnimationFrame(this.frame);
    this.icons.clear();
    this.menu = null;
    this.host?.remove();
    this.host = null;
    this.root = null;
    this.layer = null;
  }

  /** What the dropdown lists and does for a target. */
  private spec(target: IconTarget): MenuSpec {
    const cb = this.cb;
    const unsupported = (noun: string): MenuSpec => ({
      noun,
      loading: "",
      load: async () => ({ ok: true, items: [], empty: "Update HideOS to fill this from the browser." }),
      pick: async () => ({ ok: false, code: "invalid", message: "not supported" }),
      waiting: null,
    });
    switch (target.kind) {
      case "login":
        return {
          noun: "login",
          loading: "Looking for logins…",
          load: async () => {
            const reply = await cb.list();
            if (!reply.ok) return { ok: false, reply };
            return {
              ok: true,
              empty: `No saved logins for ${reply.value.host || "this site"}.`,
              items: reply.value.logins.map((l) => ({
                id: l.id,
                title: l.title || reply.value.host,
                sub: l.username || "(no username)",
                avatar: initial(l.title || l.username),
                needsApproval: l.needsApproval === true,
              })),
            };
          },
          pick: (id) => cb.pick(target.form, id),
          waiting: "Approve in HideOS. It's asking whether this browser may fill this login.",
        };
      case "new_password": {
        const generate = cb.generate;
        if (!generate) return unsupported("password");
        return {
          noun: "password",
          loading: "",
          load: async () => ({
            ok: true,
            empty: "",
            items: [{ id: "generate", title: "Use a strong password", sub: "HideOS makes one and fills it in", avatar: "*" }],
          }),
          pick: () => generate(target.form),
          waiting: null,
        };
      }
      case "otp": {
        const { totpList, totpPick } = cb;
        if (!totpList || !totpPick) return unsupported("2FA code");
        return {
          noun: "2FA code",
          loading: "Looking for 2FA codes…",
          load: async () => {
            const reply = await totpList();
            if (!reply.ok) return { ok: false, reply };
            return {
              ok: true,
              empty: `No saved 2FA codes for ${reply.value.host || "this site"}.`,
              items: reply.value.logins.map((l) => ({
                id: l.id,
                title: `2FA code for ${l.title || reply.value.host}`,
                sub: l.username || "(no username)",
                avatar: initial(l.title || l.username),
                needsApproval: l.needsApproval === true,
              })),
            };
          },
          pick: (id) => totpPick(target.otp, id),
          waiting: "Approve in HideOS. It's asking whether this browser may fill this 2FA code.",
        };
      }
      case "card": {
        const { cardList, cardPick } = cb;
        if (!cardList || !cardPick) return unsupported("card");
        return {
          noun: "card",
          loading: "Looking for cards…",
          load: async () => {
            const reply = await cardList();
            if (!reply.ok) return { ok: false, reply };
            return {
              ok: true,
              empty: "No cards in HideOS yet.",
              // Brand, last 4 digits and holder: nothing else until one is picked.
              items: reply.value.cards.map((c) => ({
                id: c.id,
                title: `${brandName(c.brand)} •••• ${c.last4}`,
                sub: c.holder || "(no name on card)",
                avatar: initial(brandName(c.brand)),
                needsApproval: c.needsApproval === true,
              })),
            };
          },
          pick: (id) => cardPick(target.form, id),
          waiting: "Approve in HideOS. It's asking whether this browser may fill this card.",
        };
      }
      case "identity": {
        const { identityList, identityPick } = cb;
        if (!identityList || !identityPick) return unsupported("identity");
        return {
          noun: "identity",
          loading: "Looking for identities…",
          load: async () => {
            const reply = await identityList();
            if (!reply.ok) return { ok: false, reply };
            return {
              ok: true,
              empty: "No identities in HideOS yet.",
              items: reply.value.identities.map((i) => ({ id: i.id, title: i.label, sub: "Identity", avatar: initial(i.label) })),
            };
          },
          pick: (id) => identityPick(target.form, id),
          waiting: null,
        };
      }
    }
  }

  /** Opens the dropdown for a field (also used by tests, with a login form or a target). */
  async openMenu(field: HTMLInputElement, target: LoginForm | IconTarget): Promise<void> {
    const t: IconTarget = "kind" in target ? target : { kind: "login", form: target };
    const spec = this.spec(t);
    const el = this.newMenu(field);
    const msg = spec.loading ? this.message(spec.loading) : null;
    if (msg) el.append(msg);
    this.position();

    const loaded = await spec.load();
    if (this.menu?.el !== el) return; // closed or replaced meanwhile
    msg?.remove();
    if (!loaded.ok) {
      el.append(this.withOpenApp(errorText(loaded.reply, spec.noun)));
    } else if (loaded.items.length === 0) {
      el.append(this.message(loaded.empty));
    } else {
      for (const entry of loaded.items) {
        const item = this.doc.createElement("button");
        item.type = "button";
        item.className = "item";
        item.setAttribute("role", "option");
        const avatar = this.doc.createElement("span");
        avatar.className = "avatar";
        avatar.textContent = entry.avatar;
        const lines = this.doc.createElement("span");
        lines.className = "lines";
        const title = this.doc.createElement("span");
        title.className = "title";
        title.textContent = entry.title;
        const sub = this.doc.createElement("span");
        sub.className = "user";
        sub.textContent = entry.sub;
        lines.append(title, sub);
        item.append(avatar, lines);
        item.addEventListener("mousedown", (e) => e.preventDefault());
        item.addEventListener("click", (e) => {
          if (!this.trusted(e)) return;
          e.preventDefault();
          if (!this.uiIntact(el)) {
            this.closeMenu();
            return;
          }
          if (this.menu?.el === el) void this.pick(el, spec, entry);
        });
        el.append(item);
      }
    }
    this.position();
  }

  /**
   * Fills the picked entry. The menu stays open until HideOS answers: a first
   * fill on a site waits for the user to approve it in the app, which the
   * menu says (right away when the list said so, else after a moment).
   */
  private async pick(el: HTMLDivElement, spec: MenuSpec, item: MenuItem): Promise<void> {
    let waiting = false;
    const showWaiting = () => {
      if (waiting || !spec.waiting || this.menu?.el !== el) return;
      waiting = true;
      this.replaceBody(el, this.message(spec.waiting));
    };
    if (item.needsApproval) showWaiting();
    const timer = setTimeout(showWaiting, APPROVAL_HINT_MS);
    const result = await spec.pick(item.id);
    clearTimeout(timer);
    if (this.menu?.el !== el) return; // closed meanwhile
    if (result.ok) {
      if (result.notice) this.showNotice(el, result.notice);
      else this.closeMenu();
      return;
    }
    this.replaceBody(el, this.withOpenApp(pickErrorText(result.code, result.message, spec.noun)));
  }

  /** Says something by a field for a moment, e.g. "2FA code copied" after a popup fill. */
  flash(field: HTMLInputElement, text: string): void {
    this.showNotice(this.newMenu(field), text);
  }

  private showNotice(el: HTMLDivElement, text: string): void {
    const m = this.message(text);
    m.classList.add("notice");
    this.replaceBody(el, m);
    setTimeout(() => {
      if (this.menu?.el === el) this.closeMenu();
    }, NOTICE_MS);
  }

  private newMenu(field: HTMLInputElement): HTMLDivElement {
    this.closeMenu();
    this.ensureHost();
    const el = this.doc.createElement("div");
    el.className = "menu";
    el.setAttribute("role", "listbox");
    const head = this.doc.createElement("div");
    head.className = "head";
    head.append(logo(this.doc, 16, "gm"), "HideOS");
    el.append(head);
    this.layer!.append(el);
    this.menu = { el, field };
    return el;
  }

  private withOpenApp({ text, openApp }: { text: string; openApp: boolean }): HTMLDivElement {
    const m = this.message(text);
    if (openApp) {
      const b = this.button("Open HideOS", "btn primary");
      b.addEventListener("click", (e) => {
        if (!this.trusted(e)) return;
        this.cb.openApp();
        this.closeMenu();
      });
      m.append(this.doc.createElement("br"), b);
    }
    return m;
  }

  /** Keeps the menu's header, replacing the rest with `content`. */
  private replaceBody(el: HTMLDivElement, content: HTMLElement): void {
    for (const child of [...el.children]) if (!child.classList.contains("head")) child.remove();
    el.append(content);
    this.position();
  }

  closeMenu(): void {
    this.menu?.el.remove();
    this.menu = null;
  }

  get menuOpen(): boolean {
    return this.menu !== null;
  }

  private trusted(e: Event): boolean {
    return e.isTrusted || this.cb.requireTrusted === false;
  }

  /**
   * Clickjacking guard before opening the menu or filling: the page must not
   * have made our UI invisible (opacity / filter on <html>), moved our host
   * down the stack, or put anything of its own over `target` (the icon or the
   * menu), even an element that lets clicks through. See clickguard.ts.
   */
  private uiIntact(target: Element): boolean {
    if (this.cb.requireTrusted === false) return true; // tests: jsdom has no layout
    return uiIntact(this.win, this.doc, this.host, target);
  }

  private message(text: string): HTMLDivElement {
    const m = this.doc.createElement("div");
    m.className = "msg";
    m.textContent = text;
    return m;
  }

  private button(text: string, cls: string): HTMLButtonElement {
    const b = this.doc.createElement("button");
    b.type = "button";
    b.className = cls;
    b.textContent = text;
    return b;
  }

  private ensureHost(): void {
    if (this.host?.isConnected) return;
    if (!this.host) {
      this.host = this.doc.createElement("hideos-overlay");
      this.host.setAttribute("style", HOST_STYLE);
      this.root = this.host.attachShadow({ mode: "closed" });
      const style = this.doc.createElement("style");
      style.textContent = INLINE_CSS;
      this.layer = this.doc.createElement("div");
      this.layer.className = "layer theme";
      this.root.append(style, this.layer);
    }
    this.doc.documentElement.append(this.host);
  }

  private readonly onOutside = (e: Event) => {
    if (!this.menu) return;
    const path = e.composedPath();
    if (this.host && path.includes(this.host)) return;
    if (path.includes(this.menu.field)) return;
    this.closeMenu();
  };

  private readonly onKey = (e: KeyboardEvent) => {
    if (e.key === "Escape" && this.menu) this.closeMenu();
  };

  private readonly schedule = () => {
    if (this.frame) return;
    const run = () => {
      this.frame = 0;
      this.position();
    };
    this.frame = typeof this.win.requestAnimationFrame === "function" ? this.win.requestAnimationFrame(run) : (setTimeout(run, 16) as unknown as number);
  };

  private position(): void {
    if (this.host && !this.host.isConnected && this.icons.size > 0) this.ensureHost();
    // Stay the last thing in <html>: anything after us would paint on top.
    if (this.host?.isConnected && this.host.nextElementSibling) this.doc.documentElement.append(this.host);
    const vw = this.win.innerWidth;
    const vh = this.win.innerHeight;
    const size = ICON + 4;
    for (const [field, { button, outside }] of this.icons) {
      const r = field.getBoundingClientRect();
      const wide = outside || r.width >= MIN_FIELD_WIDTH;
      const left = outside ? r.right + 6 : 0;
      const show = isVisible(field) && wide && r.bottom > 0 && r.top < vh && r.right > 0 && (outside ? left + size < vw : r.left < vw);
      if (!show) {
        button.style.display = "none";
        continue;
      }
      button.style.display = "grid";
      if (outside) {
        button.style.left = `${Math.round(left)}px`;
      } else {
        const style = this.win.getComputedStyle(field);
        const padRight = Number.parseFloat(style.paddingRight) || 0;
        // If the page reserved room on the right (its own eye icon), sit left of it.
        const inset = padRight > 24 ? padRight + 2 : 6;
        button.style.left = `${Math.round(r.right - inset - size)}px`;
      }
      button.style.top = `${Math.round(r.top + (r.height - size) / 2)}px`;
    }
    if (this.menu) {
      const r = this.menu.field.getBoundingClientRect();
      const width = Math.min(360, Math.max(250, r.width));
      const left = Math.max(8, Math.min(r.left, vw - width - 8));
      const below = r.bottom + 6;
      const menuHeight = this.menu.el.offsetHeight || 120;
      const top = below + menuHeight > vh && r.top - menuHeight - 6 > 0 ? r.top - menuHeight - 6 : below;
      this.menu.el.style.left = `${Math.round(left)}px`;
      this.menu.el.style.top = `${Math.round(top)}px`;
      this.menu.el.style.width = `${Math.round(width)}px`;
    }
  }
}

/** Login icons: username and password fields of login forms. */
export function loginTargets(forms: LoginForm[]): Map<HTMLInputElement, IconTarget> {
  const targets = new Map<HTMLInputElement, IconTarget>();
  for (const form of forms) for (const field of iconFields(form)) targets.set(field, { kind: "login", form });
  return targets;
}

// The inline HideOS icon in login fields and its dropdown of matching logins.
//
// Everything lives in one host element attached to <html> with a *closed*
// shadow root: the page can't read the logins listed in it, restyle it, or
// reach its buttons to click them programmatically (and clicks must be
// trusted anyway). The host is a zero-size fixed layer; icons are positioned
// over the right edge of each field and follow it on scroll and resize.
// Filling happens only when the user picks a login here.

import type { ListValue, Reply } from "../shared/messages";
import { logo } from "../shared/logo";
import type { LoginMatch } from "../shared/protocol";
import { pageCovers } from "./clickguard";
import { iconFields, type LoginForm } from "./detect";
import { INLINE_CSS } from "./ui-style";
import { isVisible } from "./visibility";

/** How a pick ended: filled (or no form to fill), or HideOS's error. */
export type PickResult = { ok: true; filled: boolean } | { ok: false; code: string; message: string };

export interface InlineCallbacks {
  list(): Promise<Reply<ListValue>>;
  pick(form: LoginForm, id: string): Promise<PickResult>;
  openApp(): void;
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

interface IconEntry {
  button: HTMLButtonElement;
  form: LoginForm;
}

export function errorText(reply: Extract<Reply<unknown>, { ok: false }>): { text: string; openApp: boolean } {
  switch (reply.error.code) {
    case "locked":
      return { text: "HideOS is locked. Unlock it to fill this login.", openApp: true };
    case "unpaired":
      return { text: "This browser isn't paired with HideOS yet. Click the HideOS button in the toolbar to pair it.", openApp: false };
    case "disabled":
      return { text: "The browser extension is turned off in HideOS (Settings, Browser).", openApp: true };
    case "app_not_running":
      return reply.error.detail === "host_missing"
        ? { text: "The HideOS browser helper isn't set up. In HideOS, open Settings, Browser, Repair.", openApp: false }
        : { text: "HideOS isn't running. Start it, then try again.", openApp: false };
    default:
      return { text: `Couldn't get logins from HideOS (${reply.error.message}).`, openApp: false };
  }
}

/** What the menu says when a picked login wasn't filled. */
export function pickErrorText(code: string, message: string): { text: string; openApp: boolean } {
  switch (code) {
    case "denied":
      return { text: "Filling was denied in HideOS.", openApp: false };
    case "timeout":
      return { text: "Nobody answered in HideOS in time. Try again.", openApp: false };
    case "locked":
    case "unpaired":
    case "disabled":
    case "app_not_running":
      return errorText({ ok: false, error: { code, message }, status: { kind: "checking" } });
    default:
      return { text: `Couldn't fill this login (${message}).`, openApp: false };
  }
}

export class InlineUi {
  private host: HTMLElement | null = null;
  private root: ShadowRoot | null = null;
  private layer: HTMLDivElement | null = null;
  private readonly icons = new Map<HTMLInputElement, IconEntry>();
  private menu: { el: HTMLDivElement; field: HTMLInputElement; form: LoginForm } | null = null;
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

  setForms(forms: LoginForm[]): void {
    const wanted = new Map<HTMLInputElement, LoginForm>();
    for (const form of forms) for (const field of iconFields(form)) wanted.set(field, form);

    for (const [field, entry] of this.icons) {
      if (!wanted.has(field)) {
        entry.button.remove();
        this.resizeObserver?.unobserve(field);
        this.icons.delete(field);
        if (this.menu?.field === field) this.closeMenu();
      }
    }
    for (const [field, form] of wanted) {
      const existing = this.icons.get(field);
      if (existing) {
        existing.form = form;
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
        else void this.openMenu(field, entry.form);
      });
      this.layer!.append(button);
      this.icons.set(field, { button, form });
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

  /** Opens the dropdown for a field (also used by tests). */
  async openMenu(field: HTMLInputElement, form: LoginForm): Promise<void> {
    this.closeMenu();
    this.ensureHost();
    const el = this.doc.createElement("div");
    el.className = "menu";
    el.setAttribute("role", "listbox");
    const head = this.doc.createElement("div");
    head.className = "head";
    head.append(logo(this.doc, 16, "gm"), "HideOS");
    el.append(head);
    const msg = this.message("Looking for logins…");
    el.append(msg);
    this.layer!.append(el);
    this.menu = { el, field, form };
    this.position();

    const reply = await this.cb.list();
    if (this.menu?.el !== el) return; // closed or replaced meanwhile
    msg.remove();
    if (!reply.ok) {
      const { text, openApp } = errorText(reply);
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
      el.append(m);
    } else if (reply.value.logins.length === 0) {
      el.append(this.message(`No saved logins for ${reply.value.host || "this site"}.`));
    } else {
      for (const login of reply.value.logins) {
        const item = this.doc.createElement("button");
        item.type = "button";
        item.className = "item";
        item.setAttribute("role", "option");
        const avatar = this.doc.createElement("span");
        avatar.className = "avatar";
        avatar.textContent = (login.title || login.username || "?").trim().charAt(0).toUpperCase();
        const lines = this.doc.createElement("span");
        lines.className = "lines";
        const title = this.doc.createElement("span");
        title.className = "title";
        title.textContent = login.title || reply.value.host;
        const user = this.doc.createElement("span");
        user.className = "user";
        user.textContent = login.username || "(no username)";
        lines.append(title, user);
        item.append(avatar, lines);
        item.addEventListener("mousedown", (e) => e.preventDefault());
        item.addEventListener("click", (e) => {
          if (!this.trusted(e)) return;
          e.preventDefault();
          if (!this.uiIntact(el)) {
            this.closeMenu();
            return;
          }
          const current = this.menu;
          if (current?.el === el) void this.pick(current, login);
        });
        el.append(item);
      }
    }
    this.position();
  }

  /**
   * Fills the picked login. The menu stays open until HideOS answers: a first
   * fill on a site waits for the user to approve it in the app, which the
   * menu says (right away when the list said so, else after a moment).
   */
  private async pick(menu: { el: HTMLDivElement; form: LoginForm }, login: LoginMatch): Promise<void> {
    const { el } = menu;
    let waiting = false;
    const showWaiting = () => {
      if (waiting || this.menu?.el !== el) return;
      waiting = true;
      this.replaceBody(el, this.message("Approve in HideOS. It's asking whether this browser may fill this login."));
    };
    if (login.needsApproval) showWaiting();
    const timer = setTimeout(showWaiting, APPROVAL_HINT_MS);
    const result = await this.cb.pick(menu.form, login.id);
    clearTimeout(timer);
    if (this.menu?.el !== el) return; // closed meanwhile
    if (result.ok) {
      this.closeMenu();
      return;
    }
    const { text, openApp } = pickErrorText(result.code, result.message);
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
    this.replaceBody(el, m);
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
    if (this.doc.visibilityState === "hidden" || !this.host) return false;
    // The host hangs off <html>, so only <html> and the host itself can fade it.
    // (Colour filters such as dark-mode inverters are fine; fading/blurring isn't.)
    for (const el of [this.doc.documentElement, this.host]) {
      const s = this.win.getComputedStyle(el);
      if (Number.parseFloat(s.opacity) < 0.9 || /opacity|blur/.test(s.filter ?? "") || s.visibility === "hidden") return false;
      const mask = s.maskImage || (s as CSSStyleDeclaration & { webkitMaskImage?: string }).webkitMaskImage;
      if ((s.clipPath && s.clipPath !== "none") || (mask && mask !== "none")) return false;
    }
    const hostStyle = this.win.getComputedStyle(this.host);
    if (hostStyle.position !== "fixed" || hostStyle.zIndex !== "2147483647") return false;
    return !pageCovers(this.doc, this.host, target.getBoundingClientRect());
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
    for (const [field, { button }] of this.icons) {
      const r = field.getBoundingClientRect();
      const show = isVisible(field) && r.width >= MIN_FIELD_WIDTH && r.bottom > 0 && r.top < vh && r.right > 0 && r.left < vw;
      if (!show) {
        button.style.display = "none";
        continue;
      }
      const style = this.win.getComputedStyle(field);
      const padRight = Number.parseFloat(style.paddingRight) || 0;
      // If the page reserved room on the right (its own eye icon), sit left of it.
      const inset = padRight > 24 ? padRight + 2 : 6;
      const size = ICON + 4;
      button.style.display = "grid";
      button.style.left = `${Math.round(r.right - inset - size)}px`;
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

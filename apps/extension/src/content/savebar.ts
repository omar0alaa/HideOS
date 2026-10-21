// The save / update bar, shown in the top frame only, in a closed shadow root.
// It never sees the password: the background keeps the captured login and
// only sends the kind, the username and the site here.

import type { SaveBarInfo } from "../shared/messages";
import { logo as logoMark } from "../shared/logo";
import { BAR_CSS } from "./ui-style";

export type BarAction = "save" | "not_now" | "never";

const HOST_STYLE =
  "all: initial !important; position: fixed !important; top: 0 !important; left: 0 !important; width: 0 !important; height: 0 !important; display: block !important; visibility: visible !important; opacity: 1 !important; pointer-events: none !important; z-index: 2147483647 !important; transform: none !important;";

export function barQuestion(info: SaveBarInfo): string {
  return info.kind === "new"
    ? "Save this login to HideOS?"
    : `Update the password for ${info.username || "this login"}?`;
}

export class SaveBar {
  private host: HTMLElement | null = null;
  private bar: HTMLDivElement | null = null;

  constructor(
    private readonly doc: Document,
    private readonly onAction: (action: BarAction) => Promise<{ ok: boolean; message?: string }>,
    private readonly requireTrusted = true,
  ) {}

  get visible(): boolean {
    return this.host !== null && this.host.isConnected;
  }

  get hostElement(): HTMLElement | null {
    return this.host;
  }

  isOwnNode = (node: Node): boolean => node === this.host || (this.host !== null && this.host.contains(node));

  show(info: SaveBarInfo): void {
    this.hide();
    const d = this.doc;
    const host = d.createElement("hideos-save-bar");
    host.setAttribute("style", HOST_STYLE);
    const root = host.attachShadow({ mode: "closed" });
    const style = d.createElement("style");
    style.textContent = BAR_CSS;

    const bar = d.createElement("div");
    bar.className = "bar theme";
    bar.setAttribute("role", "dialog");
    bar.setAttribute("aria-label", "HideOS");

    const logo = d.createElement("div");
    logo.className = "logo";
    logo.append(logoMark(d, 28, "gb"));

    const text = d.createElement("div");
    text.className = "text";
    const q = d.createElement("div");
    q.className = "q";
    q.textContent = barQuestion(info);
    const sub = d.createElement("div");
    sub.className = "sub";
    sub.textContent = info.username ? `${info.username} · ${info.host}` : info.host;
    text.append(q, sub);

    const close = d.createElement("button");
    close.className = "x";
    close.type = "button";
    close.setAttribute("aria-label", "Not now");
    close.textContent = "×";

    const actions = d.createElement("div");
    actions.className = "actions";
    const primary = this.btn(info.kind === "new" ? "Save" : "Update", "btn primary");
    const later = this.btn("Not now", "btn ghost");
    const spacer = d.createElement("span");
    spacer.className = "spacer";
    const never = this.btn("Never for this site", "btn link");
    actions.append(primary, later, spacer, never);

    bar.append(logo, text, close, actions);
    root.append(style, bar);

    const run = (action: BarAction) => async (e: Event) => {
      if (this.requireTrusted && !e.isTrusted) return;
      for (const b of [primary, later, never, close]) b.disabled = true;
      const result = await this.onAction(action);
      if (result.ok || action !== "save") {
        this.hide();
      } else {
        for (const b of [primary, later, never, close]) b.disabled = false;
        let err = bar.querySelector<HTMLDivElement>(".err");
        if (!err) {
          err = d.createElement("div");
          err.className = "err";
          bar.append(err);
        }
        err.textContent = result.message ?? "Couldn't save the login.";
      }
    };
    primary.addEventListener("click", run("save"));
    later.addEventListener("click", run("not_now"));
    close.addEventListener("click", run("not_now"));
    never.addEventListener("click", run("never"));

    // On <html>, not <body>: SPAs that replace the body won't take the bar with it.
    d.documentElement.append(host);
    this.host = host;
    this.bar = bar;
  }

  hide(): void {
    this.host?.remove();
    this.host = null;
    this.bar = null;
  }

  /** For tests: click a button by its label. The shadow root is closed, so this is the only way in. */
  clickForTest(label: string): void {
    const b = [...(this.bar?.querySelectorAll("button") ?? [])].find((x) => x.textContent === label || x.getAttribute("aria-label") === label);
    b?.click();
  }

  /** For tests: the text the bar shows. */
  textForTest(): string {
    return this.bar?.querySelector(".q")?.textContent ?? "";
  }

  private btn(label: string, cls: string): HTMLButtonElement {
    const b = this.doc.createElement("button");
    b.type = "button";
    b.className = cls;
    b.textContent = label;
    return b;
  }
}

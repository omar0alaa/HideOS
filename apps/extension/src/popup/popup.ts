// The toolbar popup: HideOS status, logins for the current tab, a password
// generator and "Open HideOS". All requests go through the background.

import { ext } from "../shared/api";
import { logo, svg, type SvgNode } from "../shared/logo";
import type { BroadcastMessage, ListValue, PopupMessage, Reply, Status } from "../shared/messages";
import type { LoginMatch } from "../shared/protocol";
import { displayHost, formatCode, isWebUrl } from "../shared/url";

const app = document.getElementById("app")!;
const toastEl = document.getElementById("toast")!;

let status: Status = { kind: "checking" };
let tab: chrome.tabs.Tab | undefined;
let poll: ReturnType<typeof setInterval> | null = null;
let genLength = 20;

// Stroke icons in the desktop app's style (24px grid, 1.8 stroke).
const STROKE = { fill: "none", stroke: "currentColor", "stroke-width": "1.8", "stroke-linecap": "round", "stroke-linejoin": "round" };
const ICONS: Record<string, SvgNode[]> = {
  copy: [
    ["path", { d: "M9 9h10v10H9z", ...STROKE }],
    ["path", { d: "M5 15V5h10", ...STROKE }],
  ],
  refresh: [["path", { d: "M19 12a7 7 0 1 1-2.05-4.95M19 4v4h-4", ...STROKE }]],
  lock: [
    ["rect", { x: "5", y: "10.5", width: "14", height: "10", rx: "3", ...STROKE }],
    ["path", { d: "M8.5 10.5V8a3.5 3.5 0 0 1 7 0v2.5", ...STROKE }],
  ],
  plug: [["path", { d: "M9 3v5M15 3v5M6 8h12v3a6 6 0 0 1-12 0zM12 17v4", ...STROKE }]],
  link: [["path", { d: "M10 14a4 4 0 0 0 5.66 0l3-3a4 4 0 0 0-5.66-5.66l-1 1M14 10a4 4 0 0 0-5.66 0l-3 3a4 4 0 0 0 5.66 5.66l1-1", ...STROKE }]],
  off: [
    ["circle", { cx: "12", cy: "12", r: "8.5", ...STROKE }],
    ["path", { d: "M6 6l12 12", ...STROKE }],
  ],
};

function icon(name: keyof typeof ICONS, size = 18): SVGSVGElement {
  return svg(document, "0 0 24 24", size, ICONS[name] ?? []);
}

type Child = Node | string | null | undefined | false;

function h<K extends keyof HTMLElementTagNameMap>(tag: K, props: Record<string, unknown> = {}, ...children: Child[]): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") el.className = String(v);
    else if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2), v as EventListener);
    else el.setAttribute(k, v === true ? "" : String(v));
  }
  for (const c of children) if (c !== null && c !== undefined && c !== false) el.append(c);
  return el;
}

function send<T>(message: PopupMessage): Promise<T> {
  return ext.runtime.sendMessage(message) as Promise<T>;
}

let toastTimer: ReturnType<typeof setTimeout> | null = null;
function toast(text: string): void {
  toastEl.textContent = text;
  toastEl.hidden = false;
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (toastEl.hidden = true), 1800);
}

async function copy(text: string, what: string): Promise<void> {
  try {
    await navigator.clipboard.writeText(text);
    toast(`${what} copied`);
  } catch {
    toast("Couldn't copy");
  }
}

function openApp(): void {
  void send<Reply<unknown>>({ type: "open_app" }).then((r) => {
    if (r.ok) window.close();
    else toast(r.error.code === "app_not_running" ? "HideOS isn't running" : r.error.message);
  });
}

// ------------------------------------------------------------ header

function chip(): HTMLElement {
  const map: Record<Status["kind"], [string, string]> = {
    checking: ["", "Connecting"],
    app_not_running: ["bad", "Not running"],
    disabled: ["warn", "Turned off"],
    unpaired: ["warn", "Not paired"],
    pairing: ["warn", "Pairing"],
    locked: ["warn", "Locked"],
    unlocked: ["ok", "Unlocked"],
  };
  const [cls, label] = map[status.kind];
  return h("span", { class: `chip ${cls}` }, label);
}

function header(): HTMLElement {
  const host = displayHost(tab?.url);
  return h(
    "header",
    { class: "top" },
    h("span", {}, logo(document, 30, "gp")),
    h("div", { class: "names" }, h("span", { class: "brand" }, "HideOS"), host ? h("span", { class: "site" }, host) : null),
    chip(),
  );
}

function stateCard(opts: { icon: Node; title: string; text: string; actions?: Child[]; error?: string; extra?: Child }): HTMLElement {
  return h(
    "section",
    { class: "card state" },
    h("div", { class: "tile" }, opts.icon),
    h("h1", {}, opts.title),
    h("p", {}, opts.text),
    opts.extra,
    opts.error ? h("div", { class: "error" }, opts.error) : null,
    opts.actions?.length ? h("div", { class: "actions" }, ...opts.actions) : null,
  );
}

function button(label: string, onclick: () => void, cls = "btn"): HTMLButtonElement {
  return h("button", { class: cls, type: "button", onclick }, label);
}

const retry = () => button("Try again", () => void refresh(true));

// ------------------------------------------------------------ screens

function screen(): Child[] {
  switch (status.kind) {
    case "checking":
      return [
        h("section", { class: "card state" }, h("div", { class: "waiting" }, h("span", { class: "spinner" }), "Connecting to HideOS…")),
      ];
    case "app_not_running":
      return status.hostMissing
        ? [
            stateCard({
              icon: icon("plug", 22),
              title: "Browser helper not found",
              text: "The browser can't reach HideOS. In the HideOS app, open Settings, Browser and click Repair, then restart the browser.",
              actions: [retry()],
            }),
          ]
        : [
            stateCard({
              icon: icon("plug", 22),
              title: "HideOS isn't running",
              text: "Start the HideOS app on this computer, then try again.",
              actions: [retry()],
            }),
          ];
    case "disabled":
      return [
        stateCard({
          icon: icon("off", 22),
          title: "The extension is turned off",
          text: "Turn on “Allow the browser extension” in HideOS, under Settings, Browser.",
          actions: [button("Open HideOS", openApp, "btn primary"), retry()],
        }),
      ];
    case "unpaired": {
      const err = status.lastError;
      return [
        stateCard({
          icon: icon("link", 22),
          title: "Pair this browser",
          text: "HideOS will ask you to approve. Your logins stay in the vault; the browser never stores them.",
          error: err,
          actions: [button("Pair with HideOS", () => void startPairing(), "btn primary")],
        }),
      ];
    }
    case "pairing":
      return [
        stateCard({
          icon: logo(document, 26, "gpair"),
          title: "Approve it in the HideOS app",
          text: "Check that HideOS shows the same code, then click Pair.",
          extra: h(
            "div",
            {},
            h("div", { class: "code", "aria-label": `Pairing code ${status.code.split("").join(" ")}` }, formatCode(status.code)),
            h("div", { class: "waiting" }, h("span", { class: "spinner" }), "Waiting for approval"),
          ),
          actions: [button("Cancel", () => void send({ type: "cancel_pairing" }).then(() => refresh(false)), "btn ghost")],
        }),
      ];
    case "locked":
      return [
        stateCard({
          icon: icon("lock", 22),
          title: "HideOS is locked",
          text: "Unlock it to fill and save logins.",
          actions: [button("Open HideOS", openApp, "btn primary"), retry()],
        }),
        generatorCard(),
      ];
    case "unlocked":
      return [loginsCard(), generatorCard(), footer()];
  }
}

function loginsCard(): HTMLElement {
  const host = displayHost(tab?.url);
  const list = h("ul", { class: "logins" });
  const card = h(
    "section",
    { class: "card" },
    h("div", { class: "card-head" }, h("h2", {}, host ? `Logins for ${host}` : "Logins")),
    list,
  );
  if (!tab || typeof tab.id !== "number" || !isWebUrl(tab.url)) {
    list.replaceWith(h("div", { class: "empty" }, "Open a website to see its logins."));
    return card;
  }
  const tabId = tab.id;
  list.append(h("li", { class: "empty" }, h("span", { class: "waiting" }, h("span", { class: "spinner" }), "Looking for logins…")));
  void send<Reply<ListValue>>({ type: "popup_list", tabId }).then((r) => {
    list.textContent = "";
    if (!r.ok) {
      list.append(h("li", { class: "empty" }, r.error.message));
      if (r.status.kind !== status.kind) setStatus(r.status);
      return;
    }
    if (r.value.logins.length === 0) {
      list.append(h("li", { class: "empty" }, "No saved logins for this site."));
      return;
    }
    for (const login of r.value.logins) list.append(loginRow(tabId, login));
  });
  return card;
}

function loginRow(tabId: number, login: LoginMatch): HTMLElement {
  const fill = button("Fill", () => {
    fill.disabled = true;
    // A first fill on a site waits for approval in HideOS.
    const waiting = () => {
      if (fill.disabled) fill.textContent = "Approve in HideOS";
    };
    if (login.needsApproval) waiting();
    const timer = setTimeout(waiting, 700);
    void send<Reply<{ filled: boolean }>>({ type: "popup_fill", tabId, id: login.id }).then((r) => {
      clearTimeout(timer);
      fill.disabled = false;
      fill.textContent = "Fill";
      if (r.ok && r.value.filled) window.close();
      else if (r.ok) toast("No login form found on this page");
      else if (r.error.code === "denied") toast("Filling was denied in HideOS");
      else toast(r.error.message);
    });
  }, "btn primary small");
  const copyUser = h("button", {
    class: "btn icon",
    type: "button",
    title: "Copy username",
    "aria-label": `Copy username for ${login.title}`,
    onclick: () => void copy(login.username, "Username"),
  }, icon("copy", 16));
  if (!login.username) copyUser.disabled = true;
  return h(
    "li",
    { class: "login" },
    h("span", { class: "avatar" }, (login.title || login.username || "?").trim().charAt(0).toUpperCase()),
    h(
      "span",
      { class: "lines" },
      h("span", { class: "title" }, login.title || displayHost(tab?.url), login.hasTotp ? h("span", { class: "badge" }, "2FA") : null),
      h("span", { class: "user" }, login.username || "(no username)"),
    ),
    copyUser,
    fill,
  );
}

function generatorCard(): HTMLElement {
  const out = h("code", {}, "…");
  const lengthOut = h("output", {}, String(genLength));
  let current = "";
  const generate = () => {
    void send<Reply<{ password: string }>>({ type: "generate", length: genLength }).then((r) => {
      if (r.ok) {
        current = r.value.password;
        out.textContent = current;
      } else {
        current = "";
        out.textContent = r.error.message;
      }
    });
  };
  const slider = h("input", { type: "range", min: "8", max: "64", value: String(genLength), "aria-label": "Password length" });
  slider.addEventListener("input", () => {
    genLength = Number(slider.value);
    lengthOut.textContent = slider.value;
  });
  slider.addEventListener("change", generate);
  const card = h(
    "section",
    { class: "card" },
    h("div", { class: "card-head" }, h("h2", {}, "Password generator"), h("span", { class: "hint" }, "Made by HideOS")),
    h(
      "div",
      { class: "generated" },
      out,
      h("button", { class: "btn icon", type: "button", title: "New password", "aria-label": "New password", onclick: generate }, icon("refresh", 16)),
      h("button", {
        class: "btn icon",
        type: "button",
        title: "Copy password",
        "aria-label": "Copy password",
        onclick: () => current && void copy(current, "Password"),
      }, icon("copy", 16)),
    ),
    h("label", { class: "length" }, "Length", slider, lengthOut),
  );
  generate();
  return card;
}

function footer(): HTMLElement {
  return h(
    "footer",
    { class: "foot" },
    button("Open HideOS", openApp, "btn small"),
    h(
      "span",
      { class: "meta" },
      h("span", { class: "hint", title: "Fills the first match into the focused form" }, h("kbd", {}, "Ctrl+Shift+L"), " fills"),
      // Only shown when unlocked: unpair needs the vault unlocked, like every token op.
      unpairButton(),
    ),
  );
}

// ------------------------------------------------------------ state

function render(): void {
  app.textContent = "";
  app.append(header(), ...(screen().filter(Boolean) as Node[]));
}

function setStatus(next: Status): void {
  const changed = JSON.stringify(next) !== JSON.stringify(status);
  status = next;
  if (changed) render();
  // Poll while waiting for something the user does in the app.
  const waiting = status.kind === "locked" || status.kind === "app_not_running" || status.kind === "disabled";
  if (waiting && !poll) poll = setInterval(() => void refresh(true), 3000);
  if (!waiting && poll) {
    clearInterval(poll);
    poll = null;
  }
}

async function refresh(ask: boolean): Promise<void> {
  try {
    setStatus(await send<Status>({ type: "status", refresh: ask }));
  } catch {
    setStatus({ kind: "app_not_running", hostMissing: false });
  }
}

async function startPairing(): Promise<void> {
  setStatus(await send<Status>({ type: "start_pairing" }));
}

/** Two clicks to unpair: confirm() dialogs close popups in some browsers. */
function unpairButton(): HTMLButtonElement {
  let armed = false;
  const b: HTMLButtonElement = h("button", { class: "link", type: "button", title: "Forget this browser's pairing with HideOS" }, "Unpair");
  b.addEventListener("click", () => {
    if (!armed) {
      armed = true;
      b.textContent = "Click again to unpair";
      setTimeout(() => {
        armed = false;
        b.textContent = "Unpair";
      }, 3000);
      return;
    }
    void send<Status>({ type: "unpair" }).then(setStatus);
  });
  return b;
}

ext.runtime.onMessage.addListener((message: unknown) => {
  const m = message as BroadcastMessage;
  if (m && m.type === "status_changed") setStatus(m.status);
  return false;
});

void (async () => {
  [tab] = await ext.tabs.query({ active: true, currentWindow: true });
  render();
  await refresh(true);
})();

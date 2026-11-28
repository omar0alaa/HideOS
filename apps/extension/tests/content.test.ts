import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { startContent, type ContentInstance } from "../src/content/main";
import type { ContentMessage, TabMessage } from "../src/shared/messages";
import { loadFixture } from "./setup";

// Our UI uses closed shadow roots, so pages (and tests) can't reach inside.
// To drive the UI in tests we record the roots as they are attached.
const roots: ShadowRoot[] = [];
const realAttach = Element.prototype.attachShadow;
beforeEach(() => {
  roots.length = 0;
  Element.prototype.attachShadow = function (init: ShadowRootInit) {
    const root = realAttach.call(this, init);
    roots.push(root);
    return root;
  };
});

let instance: ContentInstance | null = null;
let sent: ContentMessage[];
let handler: ((m: TabMessage) => unknown) | null;
let replies: Partial<Record<ContentMessage["type"], unknown>>;

function start() {
  sent = [];
  handler = null;
  instance = startContent({
    win: window,
    send: async (m) => {
      sent.push(m);
      return replies[m.type] ?? null;
    },
    listen: (h) => {
      handler = h;
      return () => (handler = null);
    },
    requireTrusted: false,
    scanIntervalMs: 50,
  });
  if (!instance) throw new Error("content script did not start");
  return instance;
}

const input = (name: string) => document.querySelector<HTMLInputElement>(`[name="${name}"]`)!;
const flush = () => new Promise((r) => setTimeout(r, 0));

afterEach(() => {
  instance?.stop();
  instance = null;
  Element.prototype.attachShadow = realAttach;
  document.body.innerHTML = "";
});

describe("content script", () => {
  beforeEach(() => {
    replies = {};
  });

  it("does nothing in a frame that isn't same-origin with the top page", () => {
    const crossOrigin = {
      location: { href: "https://widget.example/", origin: "https://widget.example" },
      get top(): unknown {
        return {
          get location(): never {
            throw new DOMException("cross-origin", "SecurityError");
          },
        };
      },
      document,
    } as unknown as Window;
    const sends: unknown[] = [];
    const r = startContent({ win: crossOrigin, send: async (m) => sends.push(m), listen: () => () => undefined });
    expect(r).toBeNull();
    expect(sends).toEqual([]);
  });

  it("reports the login form, asks for a pending save bar, and adds icons in a closed shadow root", async () => {
    loadFixture("classic.html");
    const c = start();
    await flush();
    expect(sent).toContainEqual({ type: "frame_state", hasLogin: true, focused: false });
    expect(sent).toContainEqual({ type: "pending_save" });
    const host = c.ui.hostElement!;
    expect(host.tagName.toLowerCase()).toBe("hideos-overlay");
    expect(host.shadowRoot).toBeNull(); // closed: the page can't look inside
    expect(roots[0]!.querySelectorAll("button.icon")).toHaveLength(2);
  });

  it("dropdown lists matches; picking one asks the background and fills the form", async () => {
    loadFixture("classic.html");
    replies.list = { ok: true, value: { host: "localhost:3000", logins: [{ id: "gh-1", title: "GitHub", username: "omar0alaa", hasTotp: false }] } };
    replies.fill = { ok: true, value: { username: "omar0alaa", password: "pw-from-vault" } };
    const c = start();
    const form = c.scanner.forms[0]!;
    await c.ui.openMenu(form.password!, form);
    const items = roots[0]!.querySelectorAll<HTMLButtonElement>(".item");
    expect(items).toHaveLength(1);
    expect(items[0]!.textContent).toContain("omar0alaa");
    expect(input("password").value).toBe(""); // nothing filled before the user picks
    items[0]!.click();
    await flush();
    expect(sent).toContainEqual({ type: "fill", id: "gh-1" });
    expect(input("login").value).toBe("omar0alaa");
    expect(input("password").value).toBe("pw-from-vault");
    expect(c.ui.menuOpen).toBe(false);
  });

  it("a first fill on a site says Approve in HideOS while it waits, then fills", async () => {
    loadFixture("classic.html");
    replies.list = {
      ok: true,
      value: { host: "localhost:3000", logins: [{ id: "gh-1", title: "GitHub", username: "omar0alaa", hasTotp: false, needsApproval: true }] },
    };
    let answer!: (r: unknown) => void;
    replies.fill = new Promise((r) => (answer = r));
    const c = start();
    const form = c.scanner.forms[0]!;
    await c.ui.openMenu(form.password!, form);
    roots[0]!.querySelector<HTMLButtonElement>(".item")!.click();
    await flush();
    const menu = roots[0]!.querySelector(".menu")!;
    expect(c.ui.menuOpen).toBe(true);
    expect(menu.textContent).toContain("Approve in HideOS");
    expect(menu.querySelector(".item")).toBeNull();
    expect(input("password").value).toBe("");
    answer({ ok: true, value: { username: "omar0alaa", password: "pw-from-vault" } });
    await flush();
    await flush();
    expect(input("password").value).toBe("pw-from-vault");
    expect(c.ui.menuOpen).toBe(false);
  });

  it("a denied fill says so in the dropdown and fills nothing", async () => {
    loadFixture("classic.html");
    replies.list = {
      ok: true,
      value: { host: "localhost:3000", logins: [{ id: "gh-1", title: "GitHub", username: "omar0alaa", hasTotp: false, needsApproval: true }] },
    };
    replies.fill = { ok: false, error: { code: "denied", message: "Filling was denied in HideOS." }, status: { kind: "unlocked", appVersion: "" } };
    const c = start();
    const form = c.scanner.forms[0]!;
    await c.ui.openMenu(form.password!, form);
    roots[0]!.querySelector<HTMLButtonElement>(".item")!.click();
    await flush();
    await flush();
    const menu = roots[0]!.querySelector(".menu")!;
    expect(c.ui.menuOpen).toBe(true);
    expect(menu.textContent).toContain("Filling was denied in HideOS.");
    expect(menu.textContent).not.toContain("Approve in HideOS");
    expect(input("password").value).toBe("");
  });

  it("an older app (no needsApproval) that takes a while still gets the approval hint", async () => {
    vi.useFakeTimers();
    try {
      loadFixture("classic.html");
      replies.list = { ok: true, value: { host: "localhost:3000", logins: [{ id: "gh-1", title: "GitHub", username: "omar0alaa", hasTotp: false }] } };
      replies.fill = new Promise(() => undefined);
      const c = start();
      const form = c.scanner.forms[0]!;
      await c.ui.openMenu(form.password!, form);
      roots[0]!.querySelector<HTMLButtonElement>(".item")!.click();
      await Promise.resolve();
      const menu = roots[0]!.querySelector(".menu")!;
      expect(menu.textContent).not.toContain("Approve in HideOS");
      vi.advanceTimersByTime(800);
      expect(menu.textContent).toContain("Approve in HideOS");
    } finally {
      vi.useRealTimers();
    }
  });

  it("locked vault: the dropdown says so and offers Open HideOS", async () => {
    loadFixture("classic.html");
    replies.list = { ok: false, error: { code: "locked", message: "HideOS is locked." }, status: { kind: "locked" } };
    const c = start();
    const form = c.scanner.forms[0]!;
    await c.ui.openMenu(form.username!, form);
    const menu = roots[0]!.querySelector(".menu")!;
    expect(menu.textContent).toContain("HideOS is locked");
    menu.querySelector<HTMLButtonElement>(".btn.primary")!.click();
    expect(sent).toContainEqual({ type: "open_app" });
  });

  it("do_fill (popup / shortcut) fills the focused form, but not after the page changed origin", async () => {
    loadFixture("classic.html");
    start();
    expect(handler!({ type: "do_fill", username: "u", password: "p", origin: "https://elsewhere.example" })).toEqual({ filled: false });
    expect(input("password").value).toBe("");
    expect(handler!({ type: "do_fill", username: "u", password: "p", origin: location.origin })).toEqual({ filled: true });
    expect(input("login").value).toBe("u");
    expect(input("password").value).toBe("p");
  });

  it("captures a submitted login and sends it to the background", async () => {
    loadFixture("classic.html");
    start();
    input("login").value = "omar0alaa";
    input("password").value = "typed-pw";
    const form = document.getElementById("login") as HTMLFormElement;
    form.addEventListener("submit", (e) => e.preventDefault());
    form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
    expect(sent).toContainEqual({ type: "capture", username: "omar0alaa", password: "typed-pw", step: "login" });
  });

  it("save bar: shown on request in the top frame, without the password, and Save goes to the background", async () => {
    loadFixture("classic.html");
    replies.save_bar = { ok: true, value: { id: "e1", outcome: "created" } };
    const c = start();
    handler!({ type: "show_save_bar", info: { kind: "changed", username: "omar0alaa", host: "github.com" } });
    expect(c.bar!.visible).toBe(true);
    expect(c.bar!.hostElement!.shadowRoot).toBeNull();
    const barRoot = roots.find((r) => r.querySelector(".bar"))!;
    expect(barRoot.querySelector(".q")!.textContent).toBe("Update the password for omar0alaa?");
    expect(barRoot.textContent).toContain("Never for this site");
    [...barRoot.querySelectorAll("button")].find((b) => b.textContent === "Update")!.click();
    await flush();
    expect(sent).toContainEqual({ type: "save_bar", action: "save" });
    expect(c.bar!.visible).toBe(false);
  });

  it("a pending save from the previous page shows the bar on load", async () => {
    loadFixture("email-password.html");
    replies.pending_save = { kind: "new", username: "me@example.com", host: "example.com" };
    const c = start();
    await flush();
    expect(c.bar!.visible).toBe(true);
    expect(c.bar!.textForTest()).toBe("Save this login to HideOS?");
    c.bar!.clickForTest("Not now");
    await flush();
    expect(sent).toContainEqual({ type: "save_bar", action: "not_now" });
    expect(c.bar!.visible).toBe(false);
  });

  it("no card icons on an http page, even when the app fills cards", async () => {
    loadFixture("card-split.html");
    replies.features = { totp: true, cards: true, identities: true };
    const c = start();
    await flush();
    await flush();
    expect(c.scanner.page.cards).toHaveLength(1);
    expect(sent.some((m) => m.type === "features")).toBe(false);
    expect(c.ui.hostElement).toBeNull();
  });

  it("our own UI mutations don't trigger rescans", async () => {
    vi.useFakeTimers();
    try {
      loadFixture("classic.html");
      const c = start();
      const spy = vi.spyOn(c.scanner, "scanNow");
      handler!({ type: "show_save_bar", info: { kind: "new", username: "a", host: "b" } });
      await Promise.resolve();
      vi.advanceTimersByTime(500);
      expect(spy).not.toHaveBeenCalled();
    } finally {
      vi.useRealTimers();
    }
  });
});

// @vitest-environment-options {"url": "https://shop.example.com/checkout"}
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { CODE_COPIED, startContent, type ContentInstance } from "../src/content/main";
import type { ContentMessage, TabMessage } from "../src/shared/messages";
import { loadFixture } from "./setup";

// The in-page flows for 2FA codes, sign-up passwords, cards and identities,
// on an https page. Our UI uses closed shadow roots, so the roots are
// recorded as they are attached.
const roots: ShadowRoot[] = [];
const realAttach = Element.prototype.attachShadow;
let instance: ContentInstance | null = null;
let sent: ContentMessage[];
let handler: ((m: TabMessage) => unknown) | null;
let replies: Partial<Record<ContentMessage["type"], unknown>>;

beforeEach(() => {
  roots.length = 0;
  replies = { features: { totp: true, cards: true, identities: true } };
  Element.prototype.attachShadow = function (init: ShadowRootInit) {
    const root = realAttach.call(this, init);
    roots.push(root);
    return root;
  };
});

afterEach(() => {
  instance?.stop();
  instance = null;
  Element.prototype.attachShadow = realAttach;
  document.body.innerHTML = "";
});

function start(): ContentInstance {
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

const flush = async () => {
  for (let i = 0; i < 4; i++) await new Promise((r) => setTimeout(r, 0));
};
const field = (name: string) => document.querySelector<HTMLInputElement & HTMLSelectElement>(`[name="${name}"]`)!;
const ok = <T>(value: T) => ({ ok: true, value });
const menu = () => roots[0]!.querySelector(".menu");
const items = () => [...roots[0]!.querySelectorAll<HTMLButtonElement>(".item")];
const icons = () => roots[0]?.querySelectorAll("button.icon").length ?? 0;

describe("2FA codes", () => {
  it("a login fill whose code HideOS copied says so in the page", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      loadFixture("classic.html");
      replies.list = ok({ host: "shop.example.com", logins: [{ id: "gh-1", title: "GitHub", username: "omar", hasTotp: true }] });
      replies.fill = ok({ username: "omar", password: "pw", totpCopied: true });
      const c = start();
      const form = c.scanner.forms[0]!;
      await c.ui.openMenu(form.password!, form);
      items()[0]!.click();
      await flush();
      expect(field("password").value).toBe("pw");
      expect(menu()!.textContent).toContain(CODE_COPIED);
      expect(items()).toHaveLength(0);
      vi.advanceTimersByTime(3000);
      expect(c.ui.menuOpen).toBe(false);
    } finally {
      vi.useRealTimers();
    }
  });

  it("the popup's or shortcut's fill says so too", async () => {
    loadFixture("classic.html");
    const c = start();
    expect(handler!({ type: "do_fill", username: "u", password: "p", origin: location.origin, notice: CODE_COPIED })).toEqual({ filled: true });
    expect(c.ui.menuOpen).toBe(true);
    expect(menu()!.textContent).toContain(CODE_COPIED);
  });

  it("a one-time-code field offers the site's codes and fills the one picked", async () => {
    loadFixture("otp-github.html");
    replies.totp_list = ok({ host: "github.com", logins: [{ id: "gh-1", title: "GitHub", username: "omar", hasTotp: true }] });
    replies.totp_fill = ok({ code: "314159" });
    const c = start();
    await flush();
    expect(sent).toContainEqual({ type: "features" });
    expect(icons()).toBe(1);
    await c.ui.openMenu(field("app_otp"), { kind: "otp", otp: c.scanner.page.otp[0]! });
    expect(items()[0]!.textContent).toContain("2FA code for GitHub");
    expect(field("app_otp").value).toBe(""); // nothing before the click
    items()[0]!.click();
    await flush();
    expect(sent).toContainEqual({ type: "totp_fill", id: "gh-1" });
    expect(field("app_otp").value).toBe("314159");
  });

  it("an app before 0.10 gets no code icons, and nothing is filled on load", async () => {
    loadFixture("otp-github.html");
    replies.features = null;
    start();
    await flush();
    expect(icons()).toBe(0);
    expect(field("app_otp").value).toBe("");
    expect(sent.some((m) => m.type === "totp_list" || m.type === "totp_fill")).toBe(false);
  });
});

describe("sign-up", () => {
  it("Use a strong password fills the password and its confirmation; saving waits for the bar", async () => {
    loadFixture("signup.html");
    replies.generate = ok({ password: "Str0ng&Long-Generated" });
    const c = start();
    await flush();
    const form = c.scanner.forms[0]!;
    expect(icons()).toBe(1);
    await c.ui.openMenu(form.password!, { kind: "new_password", form });
    expect(items()[0]!.textContent).toContain("Use a strong password");
    items()[0]!.click();
    await flush();
    expect(sent).toContainEqual({ type: "generate" });
    expect(field("password").value).toBe("Str0ng&Long-Generated");
    expect(field("password_confirmation").value).toBe("Str0ng&Long-Generated");
    // Nothing is saved by the fill itself.
    expect(sent.some((m) => m.type === "capture")).toBe(false);
  });
});

describe("cards", () => {
  it("the icon lists brand, last 4 digits and holder; a pick fills the form", async () => {
    loadFixture("card-split.html");
    replies.card_list = ok({ host: "shop.example.com", cards: [{ id: "c1", brand: "visa", last4: "4242", holder: "Omar Khater", needsApproval: false }] });
    replies.card_fill = ok({ holder: "Omar Khater", number: "4242424242424242", expiry: "04/29", cvv: "123", brand: "visa" });
    const c = start();
    await flush();
    expect(icons()).toBeGreaterThan(0);
    const form = c.scanner.page.cards[0]!;
    await c.ui.openMenu(field("payment[number]"), { kind: "card", form });
    expect(items()).toHaveLength(1);
    expect(items()[0]!.textContent).toBe("VVisa •••• 4242Omar Khater");
    expect(field("payment[number]").value).toBe("");
    items()[0]!.click();
    await flush();
    expect(sent).toContainEqual({ type: "card_fill", id: "c1" });
    expect(field("payment[number]").value).toBe("4242424242424242");
    expect(field("payment[month]").value).toBe("04");
    expect(field("payment[year]").value).toBe("2029");
    expect(field("payment[cvv]").value).toBe("123");
  });

  it("a first card fill on a site says Approve in HideOS while it waits; a denial fills nothing", async () => {
    loadFixture("card-split.html");
    replies.card_list = ok({ host: "shop.example.com", cards: [{ id: "c1", brand: "", last4: "1111", holder: "", needsApproval: true }] });
    let answer!: (r: unknown) => void;
    replies.card_fill = new Promise((r) => (answer = r));
    const c = start();
    await flush();
    await c.ui.openMenu(field("payment[number]"), { kind: "card", form: c.scanner.page.cards[0]! });
    expect(items()[0]!.textContent).toContain("Card •••• 1111");
    items()[0]!.click();
    await flush();
    expect(menu()!.textContent).toContain("may fill this card");
    answer({ ok: false, error: { code: "denied", message: "Filling was denied in HideOS." }, status: { kind: "unlocked", appVersion: "" } });
    await flush();
    expect(menu()!.textContent).toContain("Filling was denied in HideOS.");
    expect(field("payment[number]").value).toBe("");
  });

  it("an app that doesn't know cards: the menu says to update", async () => {
    loadFixture("card-split.html");
    replies.card_list = { ok: false, error: { code: "invalid", message: 'This version of HideOS doesn\'t know "card_list". Update HideOS.' }, status: { kind: "unlocked", appVersion: "" } };
    const c = start();
    await flush();
    await c.ui.openMenu(field("payment[number]"), { kind: "card", form: c.scanner.page.cards[0]! });
    expect(menu()!.textContent).toContain("Update HideOS");
  });
});

describe("identities", () => {
  it("lists identities by label and fills the address form", async () => {
    loadFixture("address.html");
    replies.identity_list = ok({ host: "shop.example.com", identities: [{ id: "i1", label: "Home" }] });
    replies.identity_fill = ok({
      fullName: "Omar Khater",
      email: "omar@example.com",
      phone: "+966 55 123 4567",
      company: "",
      address1: "12 King Fahd Road",
      address2: "",
      city: "Riyadh",
      region: "",
      postalCode: "12345",
      country: "SA",
    });
    const c = start();
    await flush();
    expect(icons()).toBeGreaterThan(0);
    await c.ui.openMenu(field("firstName"), { kind: "identity", form: c.scanner.page.identities[0]! });
    expect(items()[0]!.textContent).toContain("Home");
    items()[0]!.click();
    await flush();
    expect(field("firstName").value).toBe("Omar");
    expect(field("lastName").value).toBe("Khater");
    expect(field("countryCode").value).toBe("SA");
    expect(field("province").value).toBe(""); // no region stored: left alone
    expect(c.ui.menuOpen).toBe(false);
  });
});

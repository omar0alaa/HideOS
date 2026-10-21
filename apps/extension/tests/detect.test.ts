import { afterEach, describe, expect, it, vi } from "vitest";
import { findLoginForms, iconFields, type LoginForm } from "../src/content/detect";
import { isVisible } from "../src/content/visibility";
import { Scanner } from "../src/content/scanner";
import { loadFixture } from "./setup";

const byName = (name: string) => document.querySelector<HTMLInputElement>(`[name="${name}"]`);

function only(forms: LoginForm[]): LoginForm {
  expect(forms).toHaveLength(1);
  return forms[0]!;
}

afterEach(() => {
  document.body.innerHTML = "";
});

describe("login form detection", () => {
  it("classic form: username + current password, search box ignored", () => {
    loadFixture("classic.html");
    const f = only(findLoginForms(document));
    expect(f.step).toBe("login");
    expect(f.formElement).toBe(document.getElementById("login"));
    expect(f.username).toBe(byName("login"));
    expect(f.password).toBe(byName("password"));
    expect(f.submit).toBe(byName("commit"));
    expect(iconFields(f)).toEqual([byName("login"), byName("password")]);
  });

  it("email + password, and the newsletter form below is not a login", () => {
    loadFixture("email-password.html");
    const f = only(findLoginForms(document));
    expect(f.step).toBe("login");
    expect(f.username).toBe(byName("email"));
    expect(f.password).toBe(byName("pass"));
    expect(f.submit?.textContent).toBe("Log in");
  });

  it("two-step login, step 1: a lone username field with Next", () => {
    loadFixture("step1.html");
    const f = only(findLoginForms(document));
    expect(f.step).toBe("username_only");
    expect(f.username?.id).toBe("identifierId");
    expect(f.password).toBeNull();
    expect(f.submit?.textContent).toBe("Next");
    expect(iconFields(f)).toEqual([f.username]);
  });

  it("two-step login, step 2: password only, hidden username remembered for capture", () => {
    loadFixture("step2.html");
    const f = only(findLoginForms(document));
    expect(f.step).toBe("password_only");
    expect(f.username).toBeNull();
    expect(f.password).toBe(byName("Passwd"));
    expect(f.hiddenUsername).toBe(byName("identifier"));
    expect(f.submit?.textContent).toBe("Next"); // not the Show button
    expect(iconFields(f)).toEqual([f.password]);
  });

  it("sign-up form with confirm password: one form to save, not two logins, no fill icons", () => {
    loadFixture("signup.html");
    const f = only(findLoginForms(document));
    expect(f.step).toBe("signup");
    expect(f.username).toBe(byName("email"));
    expect(f.password).toBe(byName("password"));
    expect(f.confirm).toBe(byName("password_confirmation"));
    expect(iconFields(f)).toEqual([]);
  });

  it("change-password form: current, new, confirm", () => {
    loadFixture("change-password.html");
    const f = only(findLoginForms(document));
    expect(f.step).toBe("change");
    expect(f.currentPassword).toBe(byName("old_password"));
    expect(f.password).toBe(byName("new_password"));
    expect(f.confirm).toBe(byName("confirm_new_password"));
    expect(f.hiddenUsername).toBe(byName("username"));
  });

  it("ignores hidden honeypot fields", () => {
    loadFixture("honeypot.html");
    for (const n of ["hp_user", "hp_pass", "website", "trap_pw", "email_confirm", "hidden_pw"]) {
      expect(isVisible(byName(n)!), n).toBe(false);
    }
    const f = only(findLoginForms(document));
    expect(f.step).toBe("login");
    expect(f.username?.id).toBe("real_email");
    expect(f.password?.id).toBe("real_pw");
  });

  it("finds nothing on pages without a login (search, contact, newsletter)", () => {
    loadFixture("no-login.html");
    expect(findLoginForms(document)).toEqual([]);
  });

  it("SPA fields without a <form>, rendered after load, are picked up by the scanner", async () => {
    vi.useFakeTimers();
    try {
      loadFixture("spa.html");
      const changes: LoginForm[][] = [];
      const scanner = new Scanner(document, { intervalMs: 300, onChange: (f) => changes.push(f) });
      scanner.start();
      expect(scanner.forms).toEqual([]);

      // The app renders its login card later, without a <form>.
      document.getElementById("root")!.innerHTML = `
        <div class="card">
          <h2>Welcome back</h2>
          <div class="field"><input type="email" placeholder="Email address" /></div>
          <div class="field"><input type="password" placeholder="Password" /><span role="button" aria-label="Show password">o</span></div>
          <div role="button" tabindex="0" class="btn">Sign in</div>
        </div>`;
      await Promise.resolve(); // MutationObserver callback
      expect(scanner.forms).toEqual([]); // throttled, not yet
      vi.advanceTimersByTime(300);

      const f = only(scanner.forms);
      expect(f.formElement).toBeNull();
      expect(f.container).toBe(document.querySelector(".card"));
      expect(f.step).toBe("login");
      expect(f.username?.type).toBe("email");
      expect(f.password?.type).toBe("password");
      expect(f.submit?.textContent).toBe("Sign in");
      expect(changes.at(-1)).toBe(scanner.forms);
      scanner.stop();
    } finally {
      vi.useRealTimers();
    }
  });

  it("the scanner throttles a page that mutates constantly", async () => {
    vi.useFakeTimers();
    try {
      document.body.innerHTML = `<div id="ticker"></div>`;
      const scanner = new Scanner(document, { intervalMs: 400, onChange: () => undefined });
      const spy = vi.spyOn(scanner, "scanNow");
      scanner.start();
      spy.mockClear();
      for (let i = 0; i < 50; i++) {
        document.getElementById("ticker")!.textContent = String(i);
        await Promise.resolve();
        vi.advanceTimersByTime(20); // 1 second in total
      }
      vi.advanceTimersByTime(400);
      expect(spy.mock.calls.length).toBeLessThanOrEqual(4);
      expect(spy.mock.calls.length).toBeGreaterThanOrEqual(2);
      scanner.stop();
    } finally {
      vi.useRealTimers();
    }
  });

  it("a hidden login that becomes visible is detected on the next scan", async () => {
    vi.useFakeTimers();
    try {
      document.body.innerHTML = `<div id="modal" style="display:none"><form><input name="user" /><input type="password" name="pw" /><button>Sign in</button></form></div>`;
      const scanner = new Scanner(document, { intervalMs: 100, onChange: () => undefined });
      scanner.start();
      expect(scanner.forms).toEqual([]);
      document.getElementById("modal")!.style.display = "block";
      await Promise.resolve();
      vi.advanceTimersByTime(100);
      expect(only(scanner.forms).username).toBe(byName("user"));
      scanner.stop();
    } finally {
      vi.useRealTimers();
    }
  });
});

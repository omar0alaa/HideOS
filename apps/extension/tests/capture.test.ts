import { afterEach, describe, expect, it } from "vitest";
import { installCapture, readForm, type CaptureEvent } from "../src/content/capture";
import { findLoginForms } from "../src/content/detect";
import { loadFixture } from "./setup";

const input = (name: string) => document.querySelector<HTMLInputElement>(`[name="${name}"]`)!;

let cleanup: (() => void) | null = null;
afterEach(() => {
  cleanup?.();
  cleanup = null;
  document.body.innerHTML = "";
});

function capture(): CaptureEvent[] {
  const events: CaptureEvent[] = [];
  cleanup = installCapture(document, { forms: () => findLoginForms(document), emit: (e) => events.push(e), requireTrusted: false });
  return events;
}

function submit(form: HTMLFormElement) {
  form.addEventListener("submit", (e) => e.preventDefault(), { once: true });
  form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
}

describe("save capture", () => {
  it("captures username and password on submit", () => {
    loadFixture("classic.html");
    const events = capture();
    input("login").value = "omar0alaa";
    input("password").value = "hunter2";
    submit(document.getElementById("login") as HTMLFormElement);
    expect(events).toEqual([{ kind: "capture", login: { username: "omar0alaa", password: "hunter2", step: "login" } }]);
  });

  it("captures on a click of the submit button, and doesn't double-capture the following submit", () => {
    loadFixture("email-password.html");
    const events = capture();
    input("email").value = "me@example.com";
    input("pass").value = "pw-1";
    const button = document.querySelector<HTMLButtonElement>(".login button")!;
    button.addEventListener("click", (e) => e.preventDefault(), { once: true });
    button.click();
    submit(document.querySelector("form.login")!);
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({ kind: "capture", login: { username: "me@example.com", password: "pw-1" } });
  });

  it("captures on Enter in the password field (form-less SPA)", () => {
    document.body.innerHTML = `<div class="card"><input type="email" name="e" /><input type="password" name="p" /><div role="button">Sign in</div></div>`;
    const events = capture();
    input("e").value = "spa@example.com";
    input("p").value = "spa-pw";
    input("p").dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true }));
    expect(events).toEqual([{ kind: "capture", login: { username: "spa@example.com", password: "spa-pw", step: "login" } }]);
  });

  it("a click on a role=button sign-in in a form-less SPA captures", () => {
    document.body.innerHTML = `<div class="card"><input type="email" name="e" /><input type="password" name="p" /><div role="button" id="go">Sign in</div></div>`;
    const events = capture();
    input("e").value = "spa@example.com";
    input("p").value = "spa-pw";
    document.getElementById("go")!.click();
    expect(events).toHaveLength(1);
  });

  it("the show-password toggle isn't a submit", () => {
    loadFixture("step2.html");
    const events = capture();
    input("Passwd").value = "pw";
    document.querySelector<HTMLButtonElement>('[aria-label="Show password"]')!.click();
    expect(events).toEqual([]);
  });

  it("step 1 remembers the username; step 2 uses the hidden username field", () => {
    loadFixture("step1.html");
    let events = capture();
    document.getElementById("identifierId")!.setAttribute("value", "");
    (document.getElementById("identifierId") as HTMLInputElement).value = "omar@example.com";
    submit(document.querySelector("form")!);
    expect(events).toEqual([{ kind: "username", username: "omar@example.com" }]);
    cleanup!();

    loadFixture("step2.html");
    events = capture();
    input("Passwd").value = "step2-pw";
    submit(document.querySelector("form")!);
    expect(events).toEqual([{ kind: "capture", login: { username: "omar@example.com", password: "step2-pw", step: "password_only" } }]);
  });

  it("sign-up: one login with the new password, offered for saving", () => {
    loadFixture("signup.html");
    const events = capture();
    input("first_name").value = "Omar";
    input("email").value = "new@example.com";
    input("password").value = "brand-new";
    input("password_confirmation").value = "brand-new";
    submit(document.querySelector("form")!);
    expect(events).toEqual([{ kind: "capture", login: { username: "new@example.com", password: "brand-new", step: "signup" } }]);
  });

  it("sign-up with mismatched confirmation isn't captured", () => {
    loadFixture("signup.html");
    input("email").value = "new@example.com";
    input("password").value = "one";
    input("password_confirmation").value = "two";
    expect(readForm(findLoginForms(document)[0]!)).toBeNull();
  });

  it("change password: the new one is captured, with the hidden username", () => {
    loadFixture("change-password.html");
    input("old_password").value = "old";
    input("new_password").value = "newer";
    input("confirm_new_password").value = "newer";
    expect(readForm(findLoginForms(document)[0]!)).toEqual({ kind: "capture", login: { username: "omar0alaa", password: "newer", step: "change" } });
  });

  it("nothing is captured from an empty password, or from honeypots", () => {
    loadFixture("honeypot.html");
    const events = capture();
    input("hp_pass").value = "bot-filled";
    input("email").value = "me@example.com";
    submit(document.querySelector("form")!);
    expect(events).toEqual([]);
    input("password").value = "real";
    submit(document.querySelector("form")!);
    expect(events).toEqual([{ kind: "capture", login: { username: "me@example.com", password: "real", step: "login" } }]);
  });

  it("ignores untrusted (page-synthesised) events by default", () => {
    loadFixture("classic.html");
    const events: CaptureEvent[] = [];
    cleanup = installCapture(document, { forms: () => findLoginForms(document), emit: (e) => events.push(e) });
    input("login").value = "x";
    input("password").value = "y";
    submit(document.getElementById("login") as HTMLFormElement);
    expect(events).toEqual([]);
  });
});
